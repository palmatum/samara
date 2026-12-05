// SPDX-License-Identifier: AGPL-3.0-or-later
//! Windows sign-ins from the Security event log.
//!
//! The audit events (`Microsoft-Windows-Security-Auditing`) only reach the
//! event log service, not a private ETW session, so the agent reads the
//! log: every [`POLL`] it runs `wevtutil qe Security` for the sign-in event
//! ids newer than the last record it saw, through the hardened runner
//! (absolute path, no shell, cleared environment, timeout, capped output;
//! boundary B6). The query is a constant plus that record number, which the
//! agent parsed itself. No `unsafe`, no Win32 calls: the parser below is
//! plain Rust over untrusted XML, tested on every platform.
//!
//! | Event | Becomes |
//! |---|---|
//! | 4624 logon type 2, 11 (console), 10 (remote desktop) | logon |
//! | 4624 logon type 7 | unlock (remote desktop when from another address) |
//! | 4624 logon type 3 by `sshd` | logon via ssh |
//! | 4625 (all but batch and service logons) | logon failed |
//! | 4647 | logoff |
//! | 4800 | lock (needs "Other Logon/Logoff Events" auditing) |
//!
//! Windows logs one interactive sign-in several times (an elevated and a
//! filtered token, and a credential-provider logon by `lsass`): only the
//! `User32` logon of the unelevated token (or the only one) is kept. System,
//! virtual (`DWM-*`, `UMFD-*`, `sshd_*`) and machine (`NAME$`) accounts are
//! skipped. Other network logons (file shares) are left out: there are too
//! many of them to be useful as sign-ins.

use samara_proto::v1::SessionEvent;
use samara_proto::v1::session_event::Kind;

use super::sensor;

/// How often the log is read.
pub const POLL: std::time::Duration = std::time::Duration::from_secs(10);
/// Most events read per query: at most a few KiB each, well inside the
/// runner's 1 MiB output cap.
pub const BATCH: u32 = 100;
/// The sign-in event ids read.
pub const EVENT_IDS: [u32; 4] = [4624, 4625, 4647, 4800];

/// The `wevtutil` arguments for sign-in events after record `after`.
pub fn query_args(after: u64) -> Vec<String> {
    let ids = EVENT_IDS
        .iter()
        .map(|id| format!("EventID={id}"))
        .collect::<Vec<_>>()
        .join(" or ");
    vec![
        "qe".into(),
        "Security".into(),
        format!("/q:*[System[({ids}) and EventRecordID>{after}]]"),
        format!("/c:{BATCH}"),
        "/rd:false".into(),
        "/f:xml".into(),
    ]
}

/// The `wevtutil` arguments for the newest record of any kind.
pub fn latest_args() -> Vec<String> {
    ["qe", "Security", "/c:1", "/rd:true", "/f:xml"]
        .map(String::from)
        .to_vec()
}

/// One event read from the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub record_id: u64,
    /// The sign-in, if the event is one worth reporting.
    pub sign_in: Option<SessionEvent>,
    /// The account's SID, for resolving a name that didn't survive decoding.
    pub sid: String,
    /// For an OpenSSH sign-in, the `sshd` process and account, and when
    /// Windows logged it (ms). OpenSSH logs on twice per connection, from
    /// that connection's own process, tens of milliseconds apart.
    pub connection: Option<(String, i64)>,
    /// When Windows logged it (ms), which is when it happened: the agent
    /// may read it much later, after the device wakes from sleep.
    pub at: Option<i64>,
}

/// How long after the first (by the log's own clock, not when the agent
/// reads them) the second logon of one OpenSSH connection may be logged.
const SAME_CONNECTION_MS: i64 = 2_000;

/// Recent OpenSSH connections, by when they were logged.
#[derive(Default)]
struct Connections(std::collections::HashMap<String, i64>);

impl Connections {
    /// Whether this is a connection's first sign-in. Only ones logged
    /// within [`SAME_CONNECTION_MS`] of it match, so a process ID reused
    /// later is a new connection, however late the agent reads either.
    fn first(&mut self, key: &str, at: i64) -> bool {
        self.0
            .retain(|_, t| at.saturating_sub(*t).abs() < SAME_CONNECTION_MS);
        if self.0.contains_key(key) {
            return false;
        }
        // At most a burst's worth: an older entry is just forgotten early,
        // which can only report a connection twice.
        if self.0.len() >= 1_000 {
            self.0.clear();
        }
        self.0.insert(key.to_string(), at);
        true
    }
}

/// `TimeCreated/@SystemTime` (`2026-12-04T12:36:31.7876179Z`) as ms since
/// 1970; `None` unless it is exactly that shape.
fn logged_at(t: &str) -> Option<i64> {
    let b = t.as_bytes();
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let d = b.get(r)?;
        if d.is_empty() || !d.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(d).ok()?.parse().ok()
    };
    let shape = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')];
    if !shape.iter().all(|&(i, c)| b.get(i) == Some(&c)) || b.last() != Some(&b'Z') {
        return None;
    }
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let ms = match b.get(19) {
        Some(b'Z') if b.len() == 20 => 0,
        Some(b'.') => {
            let frac = b.get(20..b.len() - 1)?;
            if frac.is_empty() || !frac.iter().all(u8::is_ascii_digit) {
                return None;
            }
            // Milliseconds: the first three digits, padded.
            frac.iter()
                .chain(b"000")
                .take(3)
                .fold(0, |n, d| n * 10 + i64::from(d - b'0'))
        }
        _ => return None,
    };
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    // Days from the civil date (H. Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(((days * 24 + h) * 60 + mi) * 60_000 + sec * 1_000 + ms)
}

/// Parse `wevtutil /f:xml` output: one `<Event>` element after another.
/// Each is parsed on its own. One cut off by the output cap has no end
/// tag yet, so it is read again next time; see [`parse_counted`] for
/// ones that are complete but unreadable.
pub fn parse(output: &str) -> Vec<Record> {
    parse_counted(output).0
}

/// [`parse`], and how many complete events couldn't be read (skipped).
pub fn parse_counted(output: &str) -> (Vec<Record>, usize) {
    let mut out = Vec::new();
    let mut unreadable = 0;
    let mut rest = output;
    while let Some(end) = rest.find("</Event>") {
        let (chunk, tail) = rest.split_at(end + "</Event>".len());
        rest = tail;
        match chunk
            .find("<Event")
            .and_then(|start| record(&chunk[start..]))
        {
            Some(r) => out.push(r),
            None => unreadable += 1,
        }
    }
    (out, unreadable)
}

fn record(xml: &str) -> Option<Record> {
    let opts = roxmltree::ParsingOptions {
        allow_dtd: false,
        nodes_limit: 1_000,
        ..Default::default()
    };
    let xml = legal(xml);
    let doc = roxmltree::Document::parse_with_options(&xml, opts).ok()?;
    let event = doc.root_element();
    if event.tag_name().name() != "Event" {
        return None;
    }
    let system = child(event, "System")?;
    let record_id = child(system, "EventRecordID")?
        .text()?
        .trim()
        .parse()
        .ok()?;
    let event_id: u32 = child(system, "EventID")?.text()?.trim().parse().ok()?;
    let provider = child(system, "Provider").and_then(|p| p.attribute("Name"));
    let mut data = Data::default();
    if let Some(d) = child(event, "EventData") {
        for n in d.children().filter(|n| n.is_element()) {
            if let Some(name) = n.attribute("Name") {
                data.0
                    .push((name.to_string(), n.text().unwrap_or("").to_string()));
            }
        }
    }
    let sign_in = if provider == Some("Microsoft-Windows-Security-Auditing") {
        sign_in(event_id, &data)
    } else {
        None
    };
    let (pid, sid) = (data.get("ProcessId"), data.get("TargetUserSid"));
    let at = child(system, "TimeCreated")
        .and_then(|t| t.attribute("SystemTime"))
        .and_then(logged_at);
    // Without all three, nothing to match on: report it.
    let connection = sign_in
        .as_ref()
        .filter(|s| s.kind == Kind::Logon as i32 && s.method == "ssh")
        .filter(|_| !pid.is_empty() && pid != "0x0" && !sid.is_empty())
        .and(at)
        .map(|at| (format!("{pid}|{sid}"), at));
    Some(Record {
        record_id,
        sign_in,
        connection,
        sid: data.get("TargetUserSid").to_string(),
        at,
    })
}

/// XML 1.0 has no control characters, not even escaped, but a user name
/// typed at a remote prompt can hold them. Replace them (raw, or as `&#..;`)
/// with U+FFFD so the event parses, rather than letting one character hide
/// a failed sign-in.
fn legal(xml: &str) -> std::borrow::Cow<'_, str> {
    let bad = |c: u32| c < 0x20 && !matches!(c, 0x9 | 0xA | 0xD) || matches!(c, 0xFFFE | 0xFFFF);
    if !xml.contains("&#") && !xml.chars().any(|c| bad(c as u32)) {
        return xml.into();
    }
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(i) = rest.find(|c: char| c == '&' || bad(c as u32)) {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        if !rest.starts_with('&') {
            out.push('\u{fffd}');
            rest = &rest[rest.chars().next().map_or(1, char::len_utf8)..];
            continue;
        }
        // A character reference: `&#123;` or `&#x7b;`.
        let reference = rest.strip_prefix("&#").and_then(|r| {
            let end = r.find(';')?;
            let n = match r[..end].strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => r[..end].parse().ok()?,
            };
            Some((end + 3, n))
        });
        match reference {
            Some((len, n)) if bad(n) || char::from_u32(n).is_none() => {
                out.push('\u{fffd}');
                rest = &rest[len..];
            }
            _ => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out.into()
}

/// The first child element called `name`.
fn child<'a, 'i>(parent: roxmltree::Node<'a, 'i>, name: &str) -> Option<roxmltree::Node<'a, 'i>> {
    parent
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == name)
}

#[derive(Default)]
struct Data(Vec<(String, String)>);

impl Data {
    /// A field's value, "" when missing or Windows' "-" placeholder.
    fn get(&self, name: &str) -> &str {
        self.0
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.trim())
            .filter(|v| *v != "-")
            .unwrap_or("")
    }
}

const YES: &str = "%%1842";

fn sign_in(event_id: u32, d: &Data) -> Option<SessionEvent> {
    let user = account(d)?;
    let logon_type: u32 = d.get("LogonType").parse().unwrap_or(0);
    let source = remote(d.get("IpAddress"));
    let by_sshd = d.get("LogonProcessName").eq_ignore_ascii_case("sshd")
        || d.get("ProcessName")
            .to_ascii_lowercase()
            .ends_with(r"\sshd.exe");
    let ev = |kind: Kind, method: &str, source: &str, detail: String| SessionEvent {
        kind: kind as i32,
        user: user.clone(),
        method: method.into(),
        source: sensor::field(source),
        detail: sensor::field(&detail),
        session_id: sensor::field(d.get("TargetLogonId")),
    };
    match event_id {
        4624 => {
            if d.get("VirtualAccount") == YES {
                return None;
            }
            // The elevated half of a linked pair: its twin is reported.
            if d.get("ElevatedToken") == YES && !matches!(d.get("TargetLinkedLogonId"), "" | "0x0")
            {
                return None;
            }
            let user32 = d.get("LogonProcessName") == "User32";
            match logon_type {
                2 | 11 if user32 => Some(ev(Kind::Logon, "console", "", String::new())),
                10 if user32 => Some(ev(Kind::Logon, "remote_desktop", source, String::new())),
                7 if user32 => {
                    let method = if source.is_empty() {
                        "console"
                    } else {
                        "remote_desktop"
                    };
                    Some(ev(Kind::Unlock, method, source, String::new()))
                }
                3 if by_sshd => Some(ev(Kind::Logon, "ssh", source, String::new())),
                _ => None,
            }
        }
        4625 => {
            let method = match logon_type {
                2 | 11 => "console",
                7 if source.is_empty() => "console",
                7 | 10 => "remote_desktop",
                3 | 8 if by_sshd => "ssh",
                3 | 8 => "network",
                // Batch and service logons started by the service manager
                // or task scheduler: a misconfigured service, not a person.
                // Any user can ask for one for another account, though,
                // so other callers' failures count (password guessing).
                4 | 5 if by_system(d) => return None,
                _ => "other",
            };
            let status = match d.get("SubStatus") {
                "" | "0x0" => d.get("Status"),
                s => s,
            };
            Some(ev(Kind::LogonFailed, method, source, failure(status)))
        }
        4647 => Some(ev(Kind::Logoff, "other", "", String::new())),
        4800 => Some(SessionEvent {
            session_id: sensor::field(d.get("SessionId")),
            ..ev(Kind::Lock, "console", "", String::new())
        }),
        _ => None,
    }
}

/// Whether the system itself (the service manager or a service host, as
/// LocalSystem) asked for the logon.
fn by_system(d: &Data) -> bool {
    let process = d.get("ProcessName").to_ascii_lowercase();
    d.get("SubjectUserSid") == "S-1-5-18"
        && [
            r"\windows\system32\services.exe",
            r"\windows\system32\svchost.exe",
        ]
        .iter()
        .any(|p| process.ends_with(p))
}

/// `DOMAIN\user` for a person's account; `None` for system, virtual and
/// machine accounts.
fn account(d: &Data) -> Option<String> {
    let sid = d.get("TargetUserSid");
    // LocalSystem, LocalService, NetworkService; Window Manager (DWM-*),
    // Font Driver Host (UMFD-*), and other virtual accounts.
    if matches!(sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20")
        || sid.starts_with("S-1-5-90-")
        || sid.starts_with("S-1-5-96-")
        || sid.starts_with("S-1-5-111-")
    {
        return None;
    }
    let name = d.get("TargetUserName");
    if name.ends_with('$') {
        return None;
    }
    let domain = d.get("TargetDomainName");
    let user = match (domain, name) {
        (_, "") if sid.is_empty() => return Some(String::new()),
        (_, "") => sid.to_string(),
        ("", n) => n.to_string(),
        (dom, n) => format!(r"{dom}\{n}"),
    };
    Some(sensor::field(&user))
}

/// The address a sign-in came from, "" when it was local.
fn remote(ip: &str) -> &str {
    match ip {
        "" | "127.0.0.1" | "::1" => "",
        ip => ip,
    }
}

/// Why a sign-in failed, from its NTSTATUS code.
fn failure(status: &str) -> String {
    let why = match status.to_ascii_lowercase().as_str() {
        "0xc000006a" => "wrong password",
        "0xc0000064" => "unknown user",
        "0xc000006d" => "wrong user name or password",
        "0xc0000234" => "account locked out",
        "0xc0000072" => "account disabled",
        "0xc0000193" => "account expired",
        "0xc0000071" => "password expired",
        "0xc0000224" => "password must be changed",
        "0xc000006f" => "outside allowed hours",
        "0xc0000070" => "not allowed from this workstation",
        "0xc000015b" => "sign-in type not allowed",
        "0xc0000133" => "clock out of sync",
        "0xc000005e" => "no sign-in servers available",
        "" => return String::new(),
        _ => return format!("status {status}"),
    };
    why.into()
}

/// Reads the log until the agent shuts down. Failures are logged and
/// retried at the next poll; reading needs the agent's SYSTEM account.
#[cfg(windows)]
pub async fn run(sink: super::EventSink, status: sensor::SensorStatus) {
    let wevtutil = crate::posture::exec::windows_root()
        .join("System32")
        .join("wevtutil.exe");
    // Each query's future owns what it uses, so the task stays `Send`.
    let read = move |args: Vec<String>| {
        let wevtutil = wevtutil.clone();
        async move {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            match crate::posture::exec::run(&wevtutil, &args, std::time::Duration::from_secs(30))
                .await
            {
                Ok(o) if o.success => Some(o.stdout),
                Ok(o) => {
                    tracing::warn!(error = %sensor::field(o.stderr.trim()), "reading the Security log failed");
                    None
                }
                Err(e) => {
                    tracing::warn!("reading the Security log failed: {e:#}");
                    None
                }
            }
        }
    };
    follow(read, sink, status).await;
}

/// The polling loop, over any way of running a `wevtutil` query (`read`
/// returns its output, or `None` if it failed).
pub async fn follow<F: Future<Output = Option<String>>>(
    mut read: impl FnMut(Vec<String>) -> F,
    sink: super::EventSink,
    status: sensor::SensorStatus,
) {
    use tracing::{info, warn};
    // Start from now: what happened before the agent started was either
    // reported by its last run or predates it.
    // An empty log (or unreadable output) gives no record: try again
    // rather than read the whole log from the start.
    let mut after = loop {
        if let Some(n) = latest(&mut read).await {
            break n;
        }
        if sink.is_closed() {
            return;
        }
        tokio::time::sleep(POLL * 6).await;
    };
    info!(after, "sign-ins: reading the Security log");
    let mut emitter = sensor::Emitter::new(sink, status);
    let mut names = sensor::UserNames::default();
    let mut connections = Connections::default();
    let mut quiet = 0u32;
    loop {
        tokio::time::sleep(POLL).await;
        // A full batch means more are waiting: read on, a bounded number
        // of times per poll.
        for _ in 0..10 {
            let Some(out) = read(query_args(after)).await else {
                break;
            };
            let (records, unreadable) = parse_counted(&out);
            if unreadable > 0 {
                warn!(
                    unreadable,
                    after, "skipped Security log events that couldn't be read"
                );
            }
            for r in &records {
                after = after.max(r.record_id);
                if let Some((c, at)) = &r.connection
                    && !connections.first(c, *at)
                {
                    continue;
                }
                if let Some(mut s) = r.sign_in.clone() {
                    // A name that didn't survive the output's code page:
                    // the account's SID names it (not the NULL SID of a
                    // failure, whose typed name is kept).
                    if s.user.contains('\u{fffd}') && r.sid.starts_with("S-1-5-21-") {
                        s.user = names.name(&r.sid);
                    }
                    if !emitter.emit_session_at(s, r.at) {
                        return;
                    }
                }
            }
            quiet = if records.is_empty() { quiet + 1 } else { 0 };
            if records.len() + unreadable < BATCH as usize {
                break;
            }
        }
        // A cleared log starts numbering again: notice within a minute.
        if quiet >= 6 {
            quiet = 0;
            if let Some(n) = latest(&mut read).await
                && n < after
            {
                warn!(
                    was = after,
                    now = n,
                    "the Security log was cleared; reading from its start"
                );
                after = 0;
            }
        }
        if emitter.is_closed() {
            return;
        }
    }
}

/// The newest record number, if the query worked and returned one.
async fn latest<F: Future<Output = Option<String>>>(
    read: &mut impl FnMut(Vec<String>) -> F,
) -> Option<u64> {
    let out = read(latest_args()).await?;
    parse(&out).last().map(|r| r.record_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECURITY: &str = "Microsoft-Windows-Security-Auditing";

    fn event(id: u32, record: u64, data: &[(&str, &str)]) -> String {
        let data: String = data
            .iter()
            .map(|(k, v)| format!("<Data Name='{k}'>{v}</Data>"))
            .collect();
        format!(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>\
             <Provider Name='{SECURITY}' Guid='{{54849625-5478-4994-a5ba-3e3b0328c30d}}'/>\
             <EventID>{id}</EventID><Version>3</Version><Level>0</Level>\
             <TimeCreated SystemTime='2026-12-04T12:36:31.7876179Z'/>\
             <EventRecordID>{record}</EventRecordID><Channel>Security</Channel>\
             <Computer>host</Computer><Security/></System><EventData>{data}</EventData></Event>"
        )
    }

    const USER_SID: &str = "S-1-5-21-1-2-3-1001";

    /// A 4624 like the ones captured on Windows 11, with overrides.
    fn logon(record: u64, over: &[(&str, &str)]) -> String {
        let mut d = vec![
            ("SubjectUserSid", "S-1-5-18"),
            ("SubjectUserName", "HOST$"),
            ("TargetUserSid", USER_SID),
            ("TargetUserName", "alice@example.com"),
            ("TargetDomainName", "MicrosoftAccount"),
            ("TargetLogonId", "0x1a2b3c4d"),
            ("LogonType", "7"),
            ("LogonProcessName", "User32 "),
            ("AuthenticationPackageName", "Negotiate"),
            ("ProcessName", r"C:\Windows\System32\svchost.exe"),
            ("IpAddress", "-"),
            ("IpPort", "-"),
            ("VirtualAccount", "%%1843"),
            ("TargetLinkedLogonId", "0x1a2b3c11"),
            ("ElevatedToken", "%%1843"),
        ];
        for (k, v) in over {
            match d.iter_mut().find(|(n, _)| n == k) {
                Some(e) => e.1 = v,
                None => d.push((k, v)),
            }
        }
        event(4624, record, &d)
    }

    fn one(xml: &str) -> Option<SessionEvent> {
        let r = parse(xml);
        assert_eq!(r.len(), 1, "{}", &xml[..xml.len().min(300)]);
        r.into_iter().next().unwrap().sign_in
    }

    fn kind(s: &SessionEvent) -> Kind {
        Kind::try_from(s.kind).unwrap()
    }

    #[test]
    fn an_unlock_is_reported_once() {
        // As captured: one unlock is four 4624s, the User32 pair (filtered
        // and elevated token) and lsass's Negotiate pair.
        let four = [
            logon(1, &[]),
            logon(
                2,
                &[
                    ("TargetLogonId", "0x1a2b3c11"),
                    ("TargetLinkedLogonId", "0x1a2b3c4d"),
                    ("ElevatedToken", "%%1842"),
                ],
            ),
            logon(
                3,
                &[
                    ("LogonProcessName", "Negotiat"),
                    ("ProcessName", r"C:\Windows\System32\lsass.exe"),
                ],
            ),
            logon(
                4,
                &[
                    ("LogonProcessName", "Negotiat"),
                    ("ElevatedToken", "%%1842"),
                ],
            ),
        ]
        .concat();
        let records = parse(&four);
        assert_eq!(
            records.iter().map(|r| r.record_id).collect::<Vec<_>>(),
            [1, 2, 3, 4]
        );
        let kept: Vec<_> = records.iter().filter_map(|r| r.sign_in.clone()).collect();
        assert_eq!(kept.len(), 1, "{kept:?}");
        let s = &kept[0];
        assert_eq!(kind(s), Kind::Unlock);
        assert_eq!(s.user, r"MicrosoftAccount\alice@example.com");
        assert_eq!((s.method.as_str(), s.source.as_str()), ("console", ""));
        assert_eq!(s.session_id, "0x1a2b3c4d");
        // From another address: unlocking a remote desktop session.
        let rdp = one(&logon(5, &[("IpAddress", "192.0.2.104")])).unwrap();
        assert_eq!(
            (rdp.method.as_str(), rdp.source.as_str()),
            ("remote_desktop", "192.0.2.104")
        );
        // A non-admin's sign-in has one token, unlinked.
        let plain = one(&logon(
            6,
            &[("LogonType", "2"), ("TargetLinkedLogonId", "0x0")],
        ))
        .unwrap();
        assert_eq!(
            (kind(&plain), plain.method.as_str()),
            (Kind::Logon, "console")
        );
        let rd = one(&logon(
            7,
            &[("LogonType", "10"), ("IpAddress", "203.0.113.5")],
        ))
        .unwrap();
        assert_eq!(
            (kind(&rd), rd.method.as_str(), rd.source.as_str()),
            (Kind::Logon, "remote_desktop", "203.0.113.5")
        );
        let cached = one(&logon(8, &[("LogonType", "11")])).unwrap();
        assert_eq!(kind(&cached), Kind::Logon);
    }

    #[test]
    fn ssh_sign_ins_are_reported_and_other_network_logons_are_not() {
        // As captured from Windows OpenSSH: type 3, elevated, unlinked.
        let ssh = logon(
            1,
            &[
                ("TargetUserName", "bob"),
                ("TargetDomainName", "HOST"),
                ("LogonType", "3"),
                ("LogonProcessName", "sshd"),
                (
                    "AuthenticationPackageName",
                    "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0",
                ),
                ("ProcessName", r"C:\Windows\System32\OpenSSH\sshd.exe"),
                ("TargetLinkedLogonId", "0x0"),
                ("ElevatedToken", "%%1842"),
            ],
        );
        let s = one(&ssh).unwrap();
        assert_eq!(
            (kind(&s), s.method.as_str(), s.user.as_str()),
            (Kind::Logon, "ssh", r"HOST\bob")
        );
        // A file share.
        let smb = logon(
            2,
            &[
                ("LogonType", "3"),
                ("LogonProcessName", "NtLmSsp "),
                ("IpAddress", "10.0.0.9"),
            ],
        );
        assert!(one(&smb).is_none());
        // Service, batch, unlock by lsass: not sign-ins.
        for t in ["4", "5", "8", "9"] {
            assert!(one(&logon(3, &[("LogonType", t)])).is_none(), "{t}");
        }
    }

    #[test]
    fn system_virtual_and_machine_accounts_are_skipped() {
        for (sid, name) in [
            ("S-1-5-18", "SYSTEM"),
            ("S-1-5-19", "LOCAL SERVICE"),
            ("S-1-5-20", "NETWORK SERVICE"),
            ("S-1-5-90-0-2", "DWM-2"),
            ("S-1-5-96-0-2", "UMFD-2"),
            (
                "S-1-5-111-3847866527-469524349-687026318-516638107-1125189541-19484",
                "sshd_19484",
            ),
            ("S-1-5-21-1-2-3-1000", "HOST$"),
        ] {
            let x = logon(
                1,
                &[
                    ("TargetUserSid", sid),
                    ("TargetUserName", name),
                    ("LogonType", "2"),
                ],
            );
            assert!(one(&x).is_none(), "{name}");
        }
        let virt = logon(1, &[("LogonType", "2"), ("VirtualAccount", "%%1842")]);
        assert!(one(&virt).is_none());
    }

    fn failed(over: &[(&str, &str)]) -> String {
        let mut d = vec![
            ("SubjectUserSid", "S-1-5-18"),
            ("TargetUserSid", "S-1-0-0"),
            ("TargetUserName", "administrator"),
            ("TargetDomainName", "HOST"),
            ("Status", "0xc000006d"),
            ("FailureReason", "%%2313"),
            ("SubStatus", "0xc000006a"),
            ("LogonType", "3"),
            ("LogonProcessName", "NtLmSsp "),
            ("ProcessName", "-"),
            ("IpAddress", "203.0.113.7"),
        ];
        for (k, v) in over {
            match d.iter_mut().find(|(n, _)| n == k) {
                Some(e) => e.1 = v,
                None => d.push((k, v)),
            }
        }
        event(4625, 9, &d)
    }

    #[test]
    fn failed_sign_ins_say_how_and_why() {
        let s = one(&failed(&[])).unwrap();
        assert_eq!(kind(&s), Kind::LogonFailed);
        assert_eq!(s.user, r"HOST\administrator");
        assert_eq!(
            (s.method.as_str(), s.source.as_str()),
            ("network", "203.0.113.7")
        );
        assert_eq!(s.detail, "wrong password");
        let by = |over: &[(&str, &str)]| one(&failed(over)).unwrap();
        assert_eq!(by(&[("SubStatus", "0xC0000064")]).detail, "unknown user");
        assert_eq!(
            by(&[("SubStatus", "0x0"), ("Status", "0xc0000234")]).detail,
            "account locked out"
        );
        assert_eq!(
            by(&[("SubStatus", "0xdeadbeef")]).detail,
            "status 0xdeadbeef"
        );
        assert_eq!(by(&[("LogonType", "10")]).method, "remote_desktop");
        assert_eq!(
            by(&[("LogonType", "2"), ("IpAddress", "127.0.0.1")]).method,
            "console"
        );
        assert_eq!(
            by(&[("LogonType", "7"), ("IpAddress", "-")]).method,
            "console"
        );
        assert_eq!(
            by(&[("ProcessName", r"C:\Windows\System32\OpenSSH\sshd.exe")]).method,
            "ssh"
        );
        // An unknown name typed at the prompt still counts.
        let anon = by(&[("TargetUserName", ""), ("TargetDomainName", "")]);
        assert_eq!(anon.user, "S-1-0-0");
        // A misconfigured service retrying isn't a person...
        let services = [
            ("SubjectUserSid", "S-1-5-18"),
            ("ProcessName", r"C:\Windows\System32\services.exe"),
        ];
        let tasks = [
            ("SubjectUserSid", "S-1-5-18"),
            ("ProcessName", r"C:\Windows\System32\svchost.exe"),
        ];
        assert!(one(&failed(&[&services[..], &[("LogonType", "5")]].concat())).is_none());
        assert!(one(&failed(&[&tasks[..], &[("LogonType", "4")]].concat())).is_none());
        // ...but any user can ask for such a logon for another account
        // (LogonUser with a batch or service type) to guess its password.
        for t in ["4", "5"] {
            let guess = by(&[
                ("LogonType", t),
                ("SubjectUserSid", USER_SID),
                ("ProcessName", r"C:\Users\mallory\guess.exe"),
                ("IpAddress", "-"),
            ]);
            assert_eq!(
                (kind(&guess), guess.method.as_str()),
                (Kind::LogonFailed, "other")
            );
            assert_eq!(guess.detail, "wrong password");
            // Not even by naming itself like a system program.
            let lookalike = by(&[
                ("LogonType", t),
                ("SubjectUserSid", USER_SID),
                ("ProcessName", r"C:\Windows\System32\services.exe"),
            ]);
            assert_eq!(kind(&lookalike), Kind::LogonFailed);
            let elsewhere = by(&[
                ("LogonType", t),
                ("SubjectUserSid", "S-1-5-18"),
                ("ProcessName", r"C:\Temp\services.exe"),
            ]);
            assert_eq!(kind(&elsewhere), Kind::LogonFailed);
            let inside = by(&[
                ("LogonType", t),
                ("SubjectUserSid", "S-1-5-18"),
                (
                    "ProcessName",
                    r"C:\Windows\System32\svchost.exe.d\guess.exe",
                ),
            ]);
            assert_eq!(kind(&inside), Kind::LogonFailed);
        }
        // OpenSSH password failures, either logon type.
        let ssh = [("ProcessName", r"C:\Windows\System32\OpenSSH\sshd.exe")];
        assert_eq!(
            by(&[&ssh[..], &[("LogonType", "8")]].concat()).method,
            "ssh"
        );
    }

    #[test]
    fn sign_outs_and_locks() {
        let out = event(
            4647,
            1,
            &[
                ("TargetUserSid", USER_SID),
                ("TargetUserName", "alice"),
                ("TargetDomainName", "HOST"),
                ("TargetLogonId", "0x1"),
            ],
        );
        let s = one(&out).unwrap();
        assert_eq!((kind(&s), s.user.as_str()), (Kind::Logoff, r"HOST\alice"));
        let lock = event(
            4800,
            2,
            &[
                ("TargetUserSid", USER_SID),
                ("TargetUserName", "alice"),
                ("TargetDomainName", "HOST"),
                ("TargetLogonId", "0x1"),
                ("SessionId", "2"),
            ],
        );
        let s = one(&lock).unwrap();
        assert_eq!(
            (kind(&s), s.method.as_str(), s.session_id.as_str()),
            (Kind::Lock, "console", "2")
        );
        // Logoffs of every token (4634) aren't read; unknown ids aren't sign-ins.
        assert!(
            one(&event(
                4634,
                3,
                &[("TargetUserSid", USER_SID), ("TargetUserName", "alice")]
            ))
            .is_none()
        );
    }

    #[test]
    fn hostile_and_broken_input_is_contained() {
        // Another provider's event with the same id isn't trusted as one.
        let forged = logon(1, &[("LogonType", "2")]).replace(SECURITY, "Evil-Provider");
        assert!(one(&forged).is_none());
        // Escaped markup and control characters stay text, and are capped.
        let long = "A".repeat(10_000);
        let x = logon(
            2,
            &[
                ("LogonType", "2"),
                ("TargetUserName", "&lt;img src=x&gt;&#x1b;[2J&#x202e;"),
                ("TargetDomainName", &long),
            ],
        );
        let s = one(&x).unwrap();
        assert!(
            s.user.starts_with('A') && s.user.chars().count() <= sensor::MAX_FIELD,
            "{}",
            s.user.len()
        );
        let x = logon(
            3,
            &[
                ("LogonType", "2"),
                ("TargetUserName", "&lt;img src=x&gt;&#x1b;[2J&#x202e;"),
                ("TargetDomainName", ""),
            ],
        );
        let s = one(&x).unwrap();
        assert!(s.user.starts_with("<img src=x>"));
        assert!(!s.user.contains('\u{1b}') && !s.user.contains('\u{202e}'));
        // Raw control characters, and references to ones XML forbids, don't
        // make an event vanish (a name typed at a remote prompt).
        for name in [
            "evil\u{1}\u{1b}name",
            "evil&#1;&#x1B;&#xFFFE;&#99999999;name",
        ] {
            let x = failed(&[("TargetUserName", name)]);
            let s = one(&x).expect(name);
            assert_eq!(kind(&s), Kind::LogonFailed);
            assert!(
                s.user.starts_with(r"HOST\evil") && s.user.ends_with("name"),
                "{}",
                s.user
            );
            assert!(!s.user.chars().any(|c| c.is_control()));
        }
        // Legal references and entities still decode.
        assert_eq!(legal("a&#65;&amp;&#x42;"), "a&#65;&amp;&#x42;");
        // No DTDs (entity expansion), and each event stands alone: a broken
        // or cut-off one is skipped, the rest are read.
        let bomb = format!(
            "<!DOCTYPE Event [<!ENTITY a 'evil'>]>{}",
            logon(5, &[("LogonType", "2"), ("TargetUserName", "&a;")])
        );
        let cut = logon(9, &[]);
        let input = [
            logon(6, &[("LogonType", "2")]),
            bomb,
            "<Event><System><EventID>4624</EventID></System></Event>".into(),
            "<Event><<<</Event>".into(),
            logon(7, &[("LogonType", "2")]),
            cut[..cut.len() / 2].to_string(),
        ]
        .concat();
        let ids: Vec<u64> = parse(&input).iter().map(|r| r.record_id).collect();
        assert_eq!(ids, [6, 7]);
        assert!(parse("").is_empty());
        assert!(parse("garbage without events").is_empty());
    }

    #[test]
    fn queries_are_constant_but_for_the_record_number() {
        let a = query_args(2_541_429);
        assert_eq!(
            a[2],
            "/q:*[System[(EventID=4624 or EventID=4625 or EventID=4647 or EventID=4800) and EventRecordID>2541429]]"
        );
        assert_eq!(&a[..2], ["qe", "Security"]);
        assert!(a.contains(&"/c:100".to_string()) && a.contains(&"/rd:false".to_string()));
        assert_eq!(
            latest_args(),
            ["qe", "Security", "/c:1", "/rd:true", "/f:xml"]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_log_is_followed_from_now_in_batches() {
        use std::sync::{Arc, Mutex};
        let log: Arc<Mutex<Vec<String>>> =
            Arc::new(Mutex::new(vec![logon(100, &[("LogonType", "2")])]));
        let asked: Arc<Mutex<Vec<Vec<String>>>> = Arc::default();
        let (l, a) = (log.clone(), asked.clone());
        let read = move |args: Vec<String>| {
            std::future::ready((|| {
                a.lock().unwrap().push(args.clone());
                let log = l.lock().unwrap();
                let after: u64 = args[2]
                    .split("EventRecordID>")
                    .nth(1)
                    .map(|n| n.trim_end_matches("]]").parse().unwrap())
                    .unwrap_or(0);
                let ids = |e: &&String| parse(e)[0].record_id;
                if args == latest_args() {
                    return Some(log.last().cloned().unwrap_or_default());
                }
                Some(
                    log.iter()
                        .filter(|e| ids(e) > after)
                        .take(BATCH as usize)
                        .cloned()
                        .collect::<String>(),
                )
            })())
        };
        let (tx, mut rx) = crate::collectors::queue(10_000);
        let task = tokio::spawn(follow(read, tx, sensor::SensorStatus::default()));
        tokio::time::sleep(POLL / 2).await;
        // What was there before the agent started isn't reported.
        assert!(rx.try_recv().is_none());
        // 250 new sign-ins (distinct users, so none are repeats), and a
        // name the output's code page mangled.
        {
            let mut log = log.lock().unwrap();
            for i in 0..250u64 {
                let user = format!("user{i}");
                log.push(logon(
                    101 + i,
                    &[("LogonType", "2"), ("TargetUserName", &user)],
                ));
            }
            log.push(logon(
                351,
                &[
                    ("LogonType", "2"),
                    ("TargetUserName", "Jos\u{fffd}"),
                    ("TargetUserSid", "S-1-5-21-9"),
                ],
            ));
        }
        tokio::time::sleep(POLL).await;
        let mut users = vec![];
        while let Some(ev) = rx.try_recv() {
            if let Some(samara_proto::v1::event::Kind::Session(s)) = ev.kind {
                users.push(s.user);
            }
        }
        assert_eq!(users.len(), 251);
        assert_eq!(users[0], r"MicrosoftAccount\user0");
        assert_eq!(users[249], r"MicrosoftAccount\user249");
        // Resolved from the SID instead (here: unknown, so the SID).
        assert_eq!(users[250], "S-1-5-21-9");
        // Queries asked only for what was new.
        let queries: Vec<String> = asked.lock().unwrap().iter().map(|a| a[2].clone()).collect();
        assert!(
            queries.iter().any(|q| q.ends_with("EventRecordID>100]]")),
            "{queries:?}"
        );
        assert!(
            queries.iter().any(|q| q.ends_with("EventRecordID>200]]")),
            "{queries:?}"
        );
        // Cleared: numbering starts again, and is noticed.
        // A cleared log starts again with its "log cleared" event, 1102.
        *log.lock().unwrap() = vec![event(1102, 1, &[])];
        tokio::time::sleep(POLL * 8).await;
        log.lock().unwrap().push(logon(
            2,
            &[("LogonType", "2"), ("TargetUserName", "after-clear")],
        ));
        tokio::time::sleep(POLL * 2).await;
        let mut after_clear = vec![];
        while let Some(ev) = rx.try_recv() {
            if let Some(samara_proto::v1::event::Kind::Session(s)) = ev.kind {
                after_clear.push(s.user);
            }
        }
        assert_eq!(after_clear, [r"MicrosoftAccount\after-clear"]);
        // Stops with the agent.
        rx.close();
        tokio::time::sleep(POLL * 2).await;
        assert!(task.is_finished());
    }

    #[tokio::test(start_paused = true)]
    async fn a_glitch_never_replays_the_log() {
        use std::sync::{Arc, Mutex};
        // Three old sign-ins; the newest-record query first returns nothing
        // usable, and later (during the cleared-log check) does again.
        let old: String = (1..=3).map(|i| logon(i, &[("LogonType", "2")])).collect();
        let glitch = Arc::new(Mutex::new(true));
        let fresh = Arc::new(Mutex::new(String::new()));
        let (g, f) = (glitch.clone(), fresh.clone());
        let read = move |args: Vec<String>| {
            std::future::ready((|| {
                if args == latest_args() {
                    return Some(if *g.lock().unwrap() {
                        "<Event><<</Event>".to_string()
                    } else {
                        logon(3, &[])
                    });
                }
                let after: u64 = args[2]
                    .split("EventRecordID>")
                    .nth(1)
                    .map(|n| n.trim_end_matches("]]").parse().unwrap())
                    .unwrap();
                let all = format!("{old}{}", f.lock().unwrap());
                Some(
                    parse(&all)
                        .iter()
                        .zip(all.split_inclusive("</Event>"))
                        .filter(|(r, _)| r.record_id > after)
                        .map(|(_, x)| x.to_string())
                        .collect(),
                )
            })())
        };
        let (tx, mut rx) = crate::collectors::queue(100);
        let _task = tokio::spawn(follow(read, tx, sensor::SensorStatus::default()));
        tokio::time::sleep(POLL * 3).await;
        *glitch.lock().unwrap() = false;
        // A failure typed with a control character: the NULL SID can't
        // name it, so the typed name is kept.
        *fresh.lock().unwrap() = failed(&[("TargetUserName", "adm\u{1}in")])
            .replace("<EventRecordID>9<", "<EventRecordID>4<");
        tokio::time::sleep(POLL * 8).await;
        *glitch.lock().unwrap() = true;
        tokio::time::sleep(POLL * 8).await;
        let mut got = vec![];
        while let Some(ev) = rx.try_recv() {
            if let Some(samara_proto::v1::event::Kind::Session(s)) = ev.kind {
                got.push((kind(&s), s.user));
            }
        }
        assert_eq!(
            got,
            [(Kind::LogonFailed, "HOST\\adm\u{fffd}in".to_string())]
        );
    }

    /// An OpenSSH logon by `sshd` process `pid`, logged `ms` after the
    /// fixtures' time.
    fn ssh_logon(record: u64, pid: &str, ms: i64) -> String {
        let at = logged_at("2026-12-04T12:36:31.787Z").unwrap() + ms;
        let (secs, ms) = (at.div_euclid(1000), at.rem_euclid(1000));
        let base = 1_796_387_791; // 2026-12-04T12:36:31Z
        let (m, sec) = ((secs - base + 31) / 60, (secs - base + 31) % 60);
        assert!(m < 23, "keep fixtures within the hour");
        let time = format!("2026-12-04T12:{:02}:{sec:02}.{ms:03}0000Z", 36 + m);
        logon(
            record,
            &[
                ("TargetUserName", "bob"),
                ("TargetDomainName", "HOST"),
                ("LogonType", "3"),
                ("LogonProcessName", "sshd"),
                ("ProcessId", pid),
                ("ProcessName", r"C:\Windows\System32\OpenSSH\sshd.exe"),
                ("TargetLinkedLogonId", "0x0"),
                ("ElevatedToken", "%%1842"),
            ],
        )
        .replace("2026-12-04T12:36:31.7876179Z", &time)
    }

    #[test]
    fn event_times_are_read_exactly() {
        assert_eq!(logged_at("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            logged_at("2026-12-04T12:36:31.7876179Z"),
            Some(1_796_387_791_787)
        );
        assert_eq!(logged_at("2000-02-29T23:59:59.5Z"), Some(951_868_799_500));
        assert_eq!(logged_at("1969-12-31T23:59:59Z"), Some(-1_000));
        for bad in [
            "",
            "2026-12-04 12:36:31Z",
            "2026-12-04T12:36:31",
            "2026-13-04T12:36:31Z",
            "2026-12-04T24:00:00Z",
            "2026-12-04T12:36:31.Z",
            "2026-12-04T12:36:31.7x6Z",
            "2026-12-04T12:36:31.787+01:00",
            "+026-12-04T12:36:31Z",
            "2026-12-04T12:36:31ZZ",
        ] {
            assert_eq!(logged_at(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_ssh_connection_is_known_by_its_process_for_a_moment() {
        let key = |x: &str| parse(x)[0].connection.clone().map(|c| c.0);
        let at = |x: &str| parse(x)[0].connection.clone().map(|c| c.1);
        assert_eq!(key(&ssh_logon(1, "0x10", 0)), key(&ssh_logon(2, "0x10", 0)));
        assert_ne!(key(&ssh_logon(1, "0x10", 0)), key(&ssh_logon(2, "0x11", 0)));
        assert_eq!(at(&ssh_logon(1, "0x10", 25)), Some(1_796_387_791_787 + 25));
        assert_eq!(
            at(&ssh_logon(1, "0x10", 61_000)),
            Some(1_796_387_791_787 + 61_000)
        );
        // Only OpenSSH sign-ins with a process, account and time have one.
        assert_eq!(key(&logon(3, &[("LogonType", "2")])), None);
        assert_eq!(
            key(&failed(&[(
                "ProcessName",
                r"C:\Windows\System32\OpenSSH\sshd.exe"
            )])),
            None
        );
        for pid in ["", "-", "0x0"] {
            assert_eq!(key(&ssh_logon(1, pid, 0)), None, "{pid:?}");
            assert!(one(&ssh_logon(1, pid, 0)).is_some());
        }
        let no_sid = ssh_logon(1, "0x10", 0).replace(USER_SID, "-");
        assert_eq!(key(&no_sid), None);
        let no_time = ssh_logon(1, "0x10", 0).replace("SystemTime=", "Other=");
        assert_eq!(key(&no_time), None);
        assert!(one(&no_time).is_some());

        let mut seen = Connections::default();
        let t = 1_796_387_791_787;
        assert!(seen.first("a", t));
        assert!(!seen.first("a", t + SAME_CONNECTION_MS / 2));
        assert!(seen.first("b", t + SAME_CONNECTION_MS / 2));
        // A process ID reused later is a new connection.
        assert!(seen.first("a", t + SAME_CONNECTION_MS));
    }

    #[tokio::test(start_paused = true)]
    async fn a_sign_in_read_late_keeps_the_time_it_happened() {
        // A device that sleeps right after an unlock: the agent reads the
        // event on waking, hours later. The unlock must not appear to have
        // happened at the wake (when someone else may be at the desk).
        use std::sync::{Arc, Mutex};
        let log = Arc::new(Mutex::new(logon(1, &[("LogonType", "2")])));
        let l = log.clone();
        let read = move |args: Vec<String>| {
            let all = l.lock().unwrap().clone();
            std::future::ready(Some(if args == latest_args() {
                all.split_inclusive("</Event>").last().unwrap().to_string()
            } else {
                let after: u64 = args[2]
                    .split("EventRecordID>")
                    .nth(1)
                    .map(|n| n.trim_end_matches("]]").parse().unwrap())
                    .unwrap();
                parse(&all)
                    .iter()
                    .zip(all.split_inclusive("</Event>"))
                    .filter(|(r, _)| r.record_id > after)
                    .map(|(_, x)| x.to_string())
                    .collect()
            }))
        };
        let (tx, mut rx) = crate::collectors::queue(100);
        let _task = tokio::spawn(follow(read, tx, sensor::SensorStatus::default()));
        tokio::time::sleep(POLL / 2).await;
        let logged = logged_at("2026-12-04T12:36:31.7876179Z").unwrap();
        // An RDP unlock logged then; and one stamped in the future (a
        // clock set wrong), which is reported as now at the latest.
        let future = logon(3, &[("IpAddress", "192.0.2.104")])
            .replace("2026-12-04T12:36:31", "2999-01-01T00:00:00");
        log.lock()
            .unwrap()
            .push_str(&[logon(2, &[("IpAddress", "192.0.2.104")]), future].concat());
        tokio::time::sleep(POLL * 2).await;
        let mut got = vec![];
        while let Some(ev) = rx.try_recv() {
            if let Some(samara_proto::v1::event::Kind::Session(s)) = &ev.kind {
                got.push((kind(s), ev.timestamp_ms));
            }
        }
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(got[0], (Kind::Unlock, logged));
        let now = samara_common::now_ms();
        assert!(got[1].1 <= now && got[1].1 > now - 60_000, "{got:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn one_ssh_connection_is_one_sign_in() {
        use std::sync::{Arc, Mutex};
        let log = Arc::new(Mutex::new(logon(1, &[("LogonType", "2")])));
        let l = log.clone();
        let read = move |args: Vec<String>| {
            let all = l.lock().unwrap().clone();
            std::future::ready(Some(if args == latest_args() {
                all.split_inclusive("</Event>").last().unwrap().to_string()
            } else {
                let after: u64 = args[2]
                    .split("EventRecordID>")
                    .nth(1)
                    .map(|n| n.trim_end_matches("]]").parse().unwrap())
                    .unwrap();
                parse(&all)
                    .iter()
                    .zip(all.split_inclusive("</Event>"))
                    .filter(|(r, _)| r.record_id > after)
                    .map(|(_, x)| x.to_string())
                    .collect()
            }))
        };
        let (tx, mut rx) = crate::collectors::queue(100);
        let _task = tokio::spawn(follow(read, tx, sensor::SensorStatus::default()));
        tokio::time::sleep(POLL / 2).await;
        // Two connections at once, each logged twice by its own process...
        log.lock().unwrap().push_str(
            &[
                ssh_logon(2, "0x10", 0),
                ssh_logon(3, "0x11", 10),
                ssh_logon(4, "0x10", 25),
            ]
            .concat(),
        );
        tokio::time::sleep(POLL * 2).await;
        // ...one of them read a poll later.
        log.lock().unwrap().push_str(&ssh_logon(5, "0x11", 40));
        tokio::time::sleep(POLL * 2).await;
        // A minute later the same process ID is another connection, even
        // when the agent reads both at once.
        log.lock()
            .unwrap()
            .push_str(&[ssh_logon(6, "0x10", 60_000), ssh_logon(7, "0x10", 60_030)].concat());
        tokio::time::sleep(POLL * 2).await;
        let mut n = 0;
        while let Some(ev) = rx.try_recv() {
            if let Some(samara_proto::v1::event::Kind::Session(s)) = ev.kind {
                assert_eq!((kind(&s), s.method.as_str()), (Kind::Logon, "ssh"));
                n += 1;
            }
        }
        assert_eq!(n, 3);
    }
}
