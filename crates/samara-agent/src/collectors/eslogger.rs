// SPDX-License-Identifier: AGPL-3.0-or-later
//! macOS process and sign-in sensor: Endpoint Security events through
//! Apple's `eslogger` (macOS 13+), which needs root and Full Disk Access for
//! the agent but no Apple-granted entitlement. It observes only; it can't
//! block.
//!
//! Besides process starts (`exec`) it reports sign-in activity (see
//! [`parse_session`]): login window sessions, locks and unlocks, SSH and
//! Screen Sharing sessions, failed authentication, `su` and `sudo`.
//!
//! `eslogger` prints one JSON object per event. Its output is fully
//! buffered when written to a pipe, which on a quiet machine would delay
//! events by minutes, so it runs under `/usr/bin/script`, which gives it a
//! pseudo-terminal (line-buffered) and copies its output to us.
//!
//! Its output is treated as untrusted input: lines are bounded, parsed into
//! a fixed shape with unknown fields ignored, and every string is cleaned
//! and capped. The event's environment variables (`env`), which can hold
//! secrets, are never read.

use samara_proto::v1::{ProcessInfo, SessionEvent, session_event::Kind};
use serde::Deserialize;
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

use super::sensor;

/// Longest `eslogger` line accepted. An exec's arguments and environment
/// together are limited by the kernel to `kern.argmax` (1 MiB), but JSON
/// escaping can grow a byte to six (`\u0001`), so a hostile process can make
/// a line of over 6 MiB. Allowing 16 MiB means none of them is lost; a
/// longer line (which shouldn't happen) is still reported, flagged.
pub const MAX_LINE: usize = 16 * 1024 * 1024;
/// `ES_EVENT_TYPE_NOTIFY_EXEC`.
const EXEC: i64 = 9;

#[derive(Deserialize)]
struct Message {
    event_type: i64,
    event: Body,
}

#[derive(Deserialize)]
struct Body {
    exec: Option<Exec>,
    lw_session_login: Option<LwSession>,
    lw_session_logout: Option<LwSession>,
    lw_session_lock: Option<LwSession>,
    lw_session_unlock: Option<LwSession>,
    openssh_login: Option<SshLogin>,
    openssh_logout: Option<SshLogout>,
    screensharing_attach: Option<ScreenAttach>,
    screensharing_detach: Option<ScreenDetach>,
    login_login: Option<LoginLogin>,
    su: Option<Su>,
    sudo: Option<Sudo>,
    authentication: Option<Authentication>,
}

#[derive(Deserialize)]
struct LwSession {
    username: Option<String>,
    graphical_session_id: Option<i64>,
}

#[derive(Deserialize)]
struct SshLogin {
    success: bool,
    result_type: Option<i64>,
    username: Option<String>,
    source_address: Option<String>,
}

#[derive(Deserialize)]
struct SshLogout {
    username: Option<String>,
    source_address: Option<String>,
}

#[derive(Deserialize)]
struct ScreenAttach {
    success: bool,
    source_address: Option<String>,
    authentication_username: Option<String>,
    session_username: Option<String>,
    viewer_appleid: Option<String>,
    graphical_session_id: Option<i64>,
}

#[derive(Deserialize)]
struct ScreenDetach {
    source_address: Option<String>,
    viewer_appleid: Option<String>,
    graphical_session_id: Option<i64>,
}

#[derive(Deserialize)]
struct LoginLogin {
    success: bool,
    failure_message: Option<String>,
    username: Option<String>,
}

#[derive(Deserialize)]
struct Su {
    success: bool,
    failure_message: Option<String>,
    from_username: Option<String>,
    to_username: Option<String>,
}

#[derive(Deserialize)]
struct Sudo {
    success: bool,
    reject_info: Option<SudoReject>,
    from_username: Option<String>,
    to_username: Option<String>,
    command: Option<String>,
}

#[derive(Deserialize)]
struct SudoReject {
    failure_message: Option<String>,
}

#[derive(Deserialize)]
struct Authentication {
    success: bool,
    data: Option<AuthData>,
}

#[derive(Deserialize)]
struct AuthData {
    od: Option<AuthOd>,
}

#[derive(Deserialize)]
struct AuthOd {
    record_name: Option<String>,
    instigator: Option<Instigator>,
}

#[derive(Deserialize)]
struct Instigator {
    executable: Option<File>,
}

#[derive(Deserialize)]
struct Exec {
    target: Process,
    #[serde(default)]
    args: Vec<String>,
}

#[derive(Deserialize)]
struct Process {
    audit_token: AuditToken,
    ppid: i64,
    executable: File,
    signing_id: Option<String>,
    team_id: Option<String>,
}

#[derive(Deserialize)]
struct AuditToken {
    pid: i64,
    euid: i64,
}

#[derive(Deserialize)]
struct File {
    path: String,
}

/// The `eslogger` events for sign-in activity.
pub const SESSION_EVENTS: &[&str] = &[
    "lw_session_login",
    "lw_session_logout",
    "lw_session_lock",
    "lw_session_unlock",
    "openssh_login",
    "openssh_logout",
    "screensharing_attach",
    "screensharing_detach",
    "login_login",
    "su",
    "sudo",
    "authentication",
];

/// Programs whose failed authentications have an event of their own
/// (`openssh_login`, `su`, `sudo`, `login_login`, `screensharing_attach`):
/// not reported twice. Full paths, so another program can't hide its own
/// failures by taking one of these names.
const OWN_EVENT: &[&str] = &[
    "/usr/libexec/sshd-session",
    "/usr/sbin/sshd",
    "/usr/bin/su",
    "/usr/bin/sudo",
    "/usr/bin/login",
    "/System/Library/CoreServices/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd",
];

/// One parsed `eslogger` line.
#[derive(Debug)]
pub enum Parsed {
    /// A process start, with the effective uid.
    Exec(ProcessInfo, u32),
    Session(SessionEvent),
}

/// The JSON object on an `eslogger` line, tolerating what the
/// pseudo-terminal adds.
fn message(line: &[u8]) -> Option<Message> {
    // The pseudo-terminal can put stray bytes (e.g. "^D\b\b") before the
    // first object, and ends lines with "\r\n".
    let start = line.iter().position(|&b| b == b'{')?;
    let line = line[start..].strip_suffix(b"\r").unwrap_or(&line[start..]);
    // Arguments needn't be valid UTF-8; don't let that hide an event.
    let line = String::from_utf8_lossy(line);
    serde_json::from_str(&line).ok()
}

/// Parse one `eslogger` line: a process start or sign-in activity. `None`
/// for anything else (other events, junk, malformed fields).
pub fn parse(line: &[u8]) -> Option<Parsed> {
    let m = message(line)?;
    if m.event_type == EXEC {
        return exec(m.event.exec?).map(|(p, u)| Parsed::Exec(p, u));
    }
    session(m.event).map(Parsed::Session)
}

/// A process start parsed from one `eslogger exec` line, with the
/// effective uid (resolved to a name by the caller). `None` for anything
/// else: other events, junk, or malformed or out-of-range fields.
pub fn parse_exec(line: &[u8]) -> Option<(ProcessInfo, u32)> {
    match parse(line)? {
        Parsed::Exec(p, u) => Some((p, u)),
        Parsed::Session(_) => None,
    }
}

fn exec(x: Exec) -> Option<(ProcessInfo, u32)> {
    let t = x.target;
    let info = ProcessInfo {
        pid: u32::try_from(t.audit_token.pid).ok()?,
        ppid: u32::try_from(t.ppid).ok()?,
        executable: sensor::field(&t.executable.path),
        argv: sensor::argv(&x.args),
        // Developer team id when there is one, else the signing id (Apple's
        // own binaries have no team id: `com.apple.ls`).
        signer: sensor::field(t.team_id.or(t.signing_id).as_deref().unwrap_or("")),
        ..Default::default()
    };
    Some((info, u32::try_from(t.audit_token.euid).ok()?))
}

fn text(s: &Option<String>) -> String {
    sensor::field(s.as_deref().unwrap_or("").trim())
}

fn session_id(id: Option<i64>) -> String {
    id.map(|i| i.to_string()).unwrap_or_default()
}

/// Sign-in activity from one event. Every string is cleaned and bounded;
/// environment variables (`su`) are never read. Failed SSH attempts with
/// no credentials (`none`) or with a key the server didn't accept are left
/// out: clients make those routinely before the method that works.
fn session(b: Body) -> Option<SessionEvent> {
    let ev = |kind: Kind, user: String, method: &str| SessionEvent {
        kind: kind as i32,
        user,
        method: method.into(),
        ..Default::default()
    };
    let lw = [
        (b.lw_session_login, Kind::Logon),
        (b.lw_session_logout, Kind::Logoff),
        (b.lw_session_lock, Kind::Lock),
        (b.lw_session_unlock, Kind::Unlock),
    ];
    for (s, kind) in lw {
        if let Some(s) = s {
            return Some(SessionEvent {
                session_id: session_id(s.graphical_session_id),
                ..ev(kind, text(&s.username), "console")
            });
        }
    }
    if let Some(s) = b.openssh_login {
        let detail = match s.result_type {
            Some(2) => "",
            // AUTH_FAIL_NONE, AUTH_FAIL_PUBKEY: probing, not a failure.
            Some(3 | 6) if !s.success => return None,
            Some(0) => "too many attempts",
            Some(1) => "root login refused",
            Some(4) => "wrong password",
            Some(5) => "keyboard-interactive failed",
            Some(7) => "host-based authentication failed",
            Some(8) => "GSSAPI failed",
            Some(9) => "unknown user",
            _ => "",
        };
        let kind = if s.success {
            Kind::Logon
        } else {
            Kind::LogonFailed
        };
        return Some(SessionEvent {
            source: text(&s.source_address),
            detail: detail.into(),
            ..ev(kind, text(&s.username), "ssh")
        });
    }
    if let Some(s) = b.openssh_logout {
        return Some(SessionEvent {
            source: text(&s.source_address),
            ..ev(Kind::Logoff, text(&s.username), "ssh")
        });
    }
    if let Some(s) = b.screensharing_attach {
        let user = text(&s.authentication_username);
        let user = if user.is_empty() {
            text(&s.session_username)
        } else {
            user
        };
        let apple_id = text(&s.viewer_appleid);
        let kind = if s.success {
            Kind::Logon
        } else {
            Kind::LogonFailed
        };
        return Some(SessionEvent {
            source: text(&s.source_address),
            detail: if apple_id.is_empty() {
                String::new()
            } else {
                format!("Apple ID {apple_id}")
            },
            session_id: session_id(s.graphical_session_id),
            ..ev(kind, user, "screen_sharing")
        });
    }
    if let Some(s) = b.screensharing_detach {
        let apple_id = text(&s.viewer_appleid);
        return Some(SessionEvent {
            source: text(&s.source_address),
            detail: if apple_id.is_empty() {
                String::new()
            } else {
                format!("Apple ID {apple_id}")
            },
            session_id: session_id(s.graphical_session_id),
            ..ev(Kind::Logoff, String::new(), "screen_sharing")
        });
    }
    // login(1) runs for every new Terminal window: only failures are news.
    if let Some(s) = b.login_login {
        if s.success {
            return None;
        }
        return Some(SessionEvent {
            detail: text(&s.failure_message),
            ..ev(Kind::LogonFailed, text(&s.username), "other")
        });
    }
    if let Some(s) = b.su {
        let mut detail = format!("by {}", text(&s.from_username));
        let why = text(&s.failure_message);
        if !s.success && !why.is_empty() {
            detail.push_str(&format!(": {why}"));
        }
        let kind = if s.success {
            Kind::Elevation
        } else {
            Kind::ElevationFailed
        };
        return Some(SessionEvent {
            detail: sensor::field(&detail),
            ..ev(kind, text(&s.to_username), "su")
        });
    }
    if let Some(s) = b.sudo {
        let mut detail = format!("by {}", text(&s.from_username));
        let command = text(&s.command);
        if !command.is_empty() {
            detail.push_str(&format!(": {command}"));
        }
        let why = s.reject_info.and_then(|r| r.failure_message);
        let why = text(&why);
        if !s.success && !why.is_empty() {
            detail.push_str(&format!(" ({why})"));
        }
        let kind = if s.success {
            Kind::Elevation
        } else {
            Kind::ElevationFailed
        };
        let to = text(&s.to_username);
        return Some(SessionEvent {
            detail: sensor::field(&detail),
            ..ev(kind, if to.is_empty() { "root".into() } else { to }, "sudo")
        });
    }
    // Other failed password checks: the login window, the screen saver,
    // `dscl -authonly`, ... Successes are left out: each
    // has its own event above, or is routine (an app unlocking a keychain).
    if let Some(a) = b.authentication {
        if a.success {
            return None;
        }
        let od = a.data?.od?;
        let by = od
            .instigator
            .and_then(|i| i.executable)
            .map(|e| e.path)
            .unwrap_or_default();
        if OWN_EVENT.contains(&by.as_str()) {
            return None;
        }
        let method = match by.rsplit('/').next().unwrap_or("") {
            "loginwindow" | "ScreenSaverEngine" => "console",
            _ => "other",
        };
        return Some(SessionEvent {
            detail: if by.is_empty() {
                String::new()
            } else {
                sensor::field(&format!("checked by {by}"))
            },
            ..ev(Kind::LogonFailed, text(&od.record_name), method)
        });
    }
    None
}

/// What [`next_line`] read.
#[derive(Debug, PartialEq, Eq)]
pub enum Line {
    /// A complete line (without its `\n`) is in the buffer.
    Complete,
    /// The line was longer than allowed and was skipped.
    TooLong,
    Eof,
}

/// Read one `\n`-terminated line into `buf`, never holding more than `max`
/// bytes of it: a longer line is consumed and reported as [`Line::TooLong`].
pub async fn next_line<R: AsyncBufRead + Unpin>(
    r: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<Line> {
    buf.clear();
    // Don't keep a huge line's allocation around.
    if buf.capacity() > 1024 * 1024 {
        buf.shrink_to(64 * 1024);
    }
    let mut too_long = false;
    loop {
        let avail = r.fill_buf().await?;
        if avail.is_empty() {
            return Ok(match (too_long, buf.is_empty()) {
                (true, _) => Line::TooLong,
                (false, true) => Line::Eof,
                // A final line without "\n".
                (false, false) => Line::Complete,
            });
        }
        let (chunk, used, done) = match avail.iter().position(|&b| b == b'\n') {
            Some(i) => (&avail[..i], i + 1, true),
            None => (avail, avail.len(), false),
        };
        if !too_long {
            if buf.len() + chunk.len() <= max {
                buf.extend_from_slice(chunk);
            } else {
                too_long = true;
                buf.clear();
            }
        }
        r.consume(used);
        if done {
            return Ok(if too_long {
                Line::TooLong
            } else {
                Line::Complete
            });
        }
    }
}

#[cfg(target_os = "macos")]
pub async fn run(sink: super::EventSink, status: sensor::SensorStatus) -> sensor::Stop {
    use sensor::Stop;
    use std::process::Stdio;
    use tracing::{info, warn};

    const SCRIPT: &str = "/usr/bin/script";
    const ESLOGGER: &str = "/usr/bin/eslogger";
    for p in [SCRIPT, ESLOGGER] {
        if let Err(why) = trusted_binary(p) {
            return Stop::Unavailable(why);
        }
    }
    // Endpoint Security needs root; without it, don't keep retrying.
    if !is_root() {
        return Stop::Unavailable("the agent is not running as root".into());
    }
    // Sign-in events this macOS has (older ones lack some): subscribing
    // to one it doesn't know would fail the whole sensor.
    let sessions = available(ESLOGGER).await;
    let mut args = vec!["-q", "/dev/null", ESLOGGER, "exec"];
    args.extend(sessions.iter().copied());
    let mut child = match tokio::process::Command::new(SCRIPT)
        .args(&args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        // Kept open and silent: at EOF, script would send ^D to eslogger.
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return Stop::Failed(format!("starting eslogger: {e}")),
    };
    let Some(stdout) = child.stdout.take() else {
        return Stop::Failed("no eslogger output".into());
    };
    let mut reader = tokio::io::BufReader::with_capacity(64 * 1024, stdout);
    let mut buf = Vec::new();
    let mut names = sensor::UserNames::default();
    let mut emitter = sensor::Emitter::new(sink, status.clone());
    let (mut too_long, mut events) = (0u64, 0u64);
    // The last few non-event lines: eslogger's error message, if it exits.
    let mut said: std::collections::VecDeque<String> = Default::default();
    let me = std::process::id();
    status.set("Endpoint Security (eslogger), starting");
    let started = std::time::Instant::now();
    let mut active = false;
    let why = loop {
        let line = tokio::select! {
            l = next_line(&mut reader, &mut buf, MAX_LINE) => l,
            _ = tokio::time::sleep(std::time::Duration::from_secs(5)), if !active => {
                // Still running after a few seconds: it subscribed.
                active = true;
                status.set("Endpoint Security (eslogger)");
                info!("process sensor: Endpoint Security via eslogger");
                continue;
            }
        };
        match line {
            Ok(Line::Complete) => match parse(&buf) {
                // The agent's own helpers (posture checks) aren't news.
                Some(Parsed::Exec(info, _)) if info.ppid == me => {}
                Some(Parsed::Exec(mut info, euid)) => {
                    events += 1;
                    info.user = names.name(&euid.to_string());
                    if !emitter.emit(info) {
                        return Stop::Shutdown;
                    }
                }
                Some(Parsed::Session(s)) => {
                    events += 1;
                    if !emitter.emit_session(s) {
                        return Stop::Shutdown;
                    }
                }
                None => {
                    let text = String::from_utf8_lossy(&buf);
                    let text = samara_common::display_safe(text.trim(), 200);
                    if !text.is_empty() && !text.starts_with('{') {
                        if said.len() == 3 {
                            said.pop_front();
                        }
                        said.push_back(text);
                    }
                }
            },
            Ok(Line::TooLong) => {
                // Not parsed, but not silently lost either.
                too_long += 1;
                warn!(too_long, "eslogger: oversized event");
                let info = ProcessInfo {
                    executable: "(unreadable: oversized Endpoint Security event)".into(),
                    ..Default::default()
                };
                if !emitter.emit(info) {
                    return Stop::Shutdown;
                }
            }
            Ok(Line::Eof) => break "eslogger exited".to_string(),
            Err(e) => break format!("reading eslogger: {e}"),
        }
    };
    let _ = child.kill().await;
    let detail = said.into_iter().collect::<Vec<_>>().join(" / ");
    let why = if detail.is_empty() {
        why
    } else {
        format!("{why}: {detail}")
    };
    warn!(events, too_long, why, "eslogger stopped");
    // Refused outright (no Full Disk Access, not permitted): retrying
    // won't help until an administrator grants it.
    if events == 0
        && started.elapsed() < std::time::Duration::from_secs(10)
        && (why.contains("NOT_PERMITTED")
            || why.contains("NOT_PRIVILEGED")
            || why.contains("Full Disk"))
    {
        return Stop::Unavailable(why);
    }
    Stop::Failed(why)
}

/// The sign-in events `eslogger --list-events` offers; none if it can't
/// say (then only process starts are watched).
#[cfg(target_os = "macos")]
async fn available(eslogger: &str) -> Vec<&'static str> {
    let out = tokio::process::Command::new(eslogger)
        .arg("--list-events")
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(std::time::Duration::from_secs(10), out).await {
        Ok(Ok(o)) if o.status.success() => offered(&o.stdout),
        _ => {
            tracing::warn!("eslogger --list-events failed; not watching sign-ins");
            vec![]
        }
    }
}

/// Of [`SESSION_EVENTS`], those named in an `eslogger --list-events` listing.
pub fn offered(listing: &[u8]) -> Vec<&'static str> {
    let listing = String::from_utf8_lossy(listing);
    let names: std::collections::HashSet<&str> = listing.split_whitespace().collect();
    SESSION_EVENTS
        .iter()
        .copied()
        .filter(|e| names.contains(e))
        .collect()
}

/// A system binary only root can replace (SIP keeps /usr/bin read-only too).
#[cfg(target_os = "macos")]
fn trusted_binary(path: &str) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(path).map_err(|e| format!("{path}: {e}"))?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 {
        return Err(format!("{path} is not a root-owned, write-protected file"));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn is_root() -> bool {
    // Without unsafe libc calls: root's home-independent marker is that we
    // can read a root-only directory.
    std::fs::read_dir("/var/root").is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exec_line(extra: &str) -> String {
        format!(
            r#"{{"version":11,"time":"2026-12-04T13:00:58.000158861Z","event_type":9,
            "process":{{"audit_token":{{"pid":1,"euid":0}},"executable":{{"path":"/bin/zsh"}}}},
            "event":{{"exec":{{"target":{{"audit_token":{{"auid":501,"pid":35634,"euid":501,"ruid":0}},
            "ppid":35630,"executable":{{"path":"/bin/ls","stat":{{}}}},"signing_id":"com.apple.ls",
            "team_id":null,"is_platform_binary":true}},"args":["/bin/ls","-la","/tmp"],
            "env":["AWS_SECRET_ACCESS_KEY=hunter2hunter2","PATH=/bin"],"cwd":{{"path":"/Users/x"}}{extra}}}}}}}"#
        )
        .replace('\n', "")
    }

    #[test]
    fn exec_events_are_parsed() {
        let (p, euid) = parse_exec(exec_line("").as_bytes()).unwrap();
        assert_eq!(p.pid, 35634);
        assert_eq!(p.ppid, 35630);
        assert_eq!(p.executable, "/bin/ls");
        assert_eq!(p.argv, ["/bin/ls", "-la", "/tmp"]);
        assert_eq!(p.signer, "com.apple.ls");
        assert_eq!(euid, 501);
        // Environment variables are never read.
        assert!(!format!("{p:?}").contains("hunter2"));
        // A team id wins over the signing id.
        let l = exec_line("").replace(r#""team_id":null"#, r#""team_id":"EQHXZ8M8AV""#);
        assert_eq!(parse_exec(l.as_bytes()).unwrap().0.signer, "EQHXZ8M8AV");
        // Invalid UTF-8 in an argument doesn't hide the exec.
        let l = exec_line("").replace("-la", "-l\u{fffd}");
        let l = l.replace('\u{fffd}', "\u{1}").into_bytes();
        let l: Vec<u8> = l
            .into_iter()
            .map(|b| if b == 1 { 0xff } else { b })
            .collect();
        let (p, _) = parse_exec(&l).unwrap();
        assert_eq!(p.argv[1], "-l\u{fffd}");
        // Pseudo-terminal noise around the object.
        let l = format!("\u{4}\u{8}\u{8}{}\r", exec_line(""));
        assert!(parse_exec(l.as_bytes()).is_some());
    }

    #[test]
    fn junk_and_other_events_are_ignored() {
        for bad in [
            String::new(),
            "eslogger: ERR_NOT_PERMITTED".into(),
            "{".into(),
            "{}".into(),
            exec_line("").replace(r#""event_type":9"#, r#""event_type":13"#),
            exec_line("").replace(r#""pid":35634"#, r#""pid":-1"#),
            exec_line("").replace(r#""pid":35634"#, r#""pid":99999999999"#),
            exec_line("").replace(r#""pid":35634"#, r#""pid":"35634""#),
            exec_line("").replace(r#""euid":501"#, r#""euid":-2"#),
            exec_line("").replace(r#""ppid":35630"#, r#""ppid":-1"#),
            exec_line("").replace(r#""path":"/bin/ls","stat":{}"#, r#""stat":{}"#),
            exec_line("").replace(r#""args":["/bin/ls","-la","/tmp"]"#, r#""args":"ls""#),
        ] {
            assert!(parse_exec(bad.as_bytes()).is_none(), "{bad}");
        }
    }

    #[test]
    fn hostile_fields_are_cleaned_and_bounded() {
        let args: Vec<String> = (0..5_000)
            .map(|i| format!("\"{}\u{202e}{i}\"", "a".repeat(100)))
            .collect();
        let l = exec_line("").replace(
            r#""args":["/bin/ls","-la","/tmp"]"#,
            &format!(r#""args":[{}]"#, args.join(",")),
        );
        let l = l.replace(
            "/bin/ls\",\"stat",
            &format!("/bin/{}\\u001b[2J\",\"stat", "x".repeat(10_000)),
        );
        let (p, _) = parse_exec(l.as_bytes()).unwrap();
        assert!(p.argv.len() <= sensor::MAX_ARGS);
        assert!(p.argv.iter().map(String::len).sum::<usize>() <= sensor::MAX_ARGV_BYTES);
        assert!(p.argv.iter().all(|a| !a.contains('\u{202e}')));
        assert!(p.executable.chars().count() <= sensor::MAX_FIELD);
        assert!(!p.executable.contains('\u{1b}'));
    }

    /// An `eslogger` line for one event, as it prints them.
    fn event_line(name: &str, body: &str) -> String {
        format!(
            r#"{{"version":11,"time":"2026-12-04T13:00:58.0Z","event_type":100,
            "process":{{"audit_token":{{"pid":1,"euid":0}},"executable":{{"path":"/x"}}}},
            "event":{{"{name}":{body}}}}}"#
        )
        .replace('\n', "")
    }

    fn session(name: &str, body: &str) -> Option<SessionEvent> {
        match parse(event_line(name, body).as_bytes())? {
            Parsed::Session(s) => Some(s),
            Parsed::Exec(..) => panic!("{name} parsed as an exec"),
        }
    }

    fn kind(s: &SessionEvent) -> Kind {
        Kind::try_from(s.kind).unwrap()
    }

    #[test]
    fn sign_in_events_are_parsed() {
        // As captured from eslogger on macOS 26.
        let ok = session(
            "openssh_login",
            r#"{"username":"bob","source_address_type":1,"source_address":"192.0.2.45",
                "uid":501,"result_type":2,"success":true}"#,
        )
        .unwrap();
        assert_eq!(kind(&ok), Kind::Logon);
        assert_eq!((ok.user.as_str(), ok.method.as_str()), ("bob", "ssh"));
        assert_eq!(ok.source, "192.0.2.45");
        let bad = session(
            "openssh_login",
            r#"{"username":"admin","source_address":"203.0.113.9","result_type":4,"success":false}"#,
        )
        .unwrap();
        assert_eq!(kind(&bad), Kind::LogonFailed);
        assert_eq!(bad.detail, "wrong password");
        let unknown = session(
            "openssh_login",
            r#"{"username":"oracle","source_address":"203.0.113.9","result_type":9,"success":false}"#,
        )
        .unwrap();
        assert_eq!(unknown.detail, "unknown user");
        // A client trying "none" or a key first isn't a failure.
        for rt in [3, 6] {
            let l = format!(r#"{{"username":"bob","result_type":{rt},"success":false}}"#);
            assert!(session("openssh_login", &l).is_none(), "{rt}");
        }
        let out = session(
            "openssh_logout",
            r#"{"username":"bob","source_address_type":1,"source_address":"192.0.2.45","uid":501}"#,
        )
        .unwrap();
        assert_eq!(kind(&out), Kind::Logoff);

        for (name, want) in [
            ("lw_session_login", Kind::Logon),
            ("lw_session_logout", Kind::Logoff),
            ("lw_session_lock", Kind::Lock),
            ("lw_session_unlock", Kind::Unlock),
        ] {
            let s = session(name, r#"{"username":"alice","graphical_session_id":257}"#).unwrap();
            assert_eq!(kind(&s), want, "{name}");
            assert_eq!((s.user.as_str(), s.method.as_str()), ("alice", "console"));
            assert_eq!(s.session_id, "257");
        }

        let vnc = session(
            "screensharing_attach",
            r#"{"success":true,"source_address_type":1,"source_address":"10.0.0.8",
                "viewer_appleid":null,"authentication_type":"Standard","authentication_username":"bob",
                "session_username":"alice","existing_session":true,"graphical_session_id":257}"#,
        )
        .unwrap();
        assert_eq!(kind(&vnc), Kind::Logon);
        assert_eq!(
            (vnc.user.as_str(), vnc.method.as_str()),
            ("bob", "screen_sharing")
        );
        let gone = session(
            "screensharing_detach",
            r#"{"source_address_type":1,"source_address":"10.0.0.8","viewer_appleid":"x@icloud.com",
                "graphical_session_id":257}"#,
        )
        .unwrap();
        assert_eq!(kind(&gone), Kind::Logoff);
        assert_eq!(gone.detail, "Apple ID x@icloud.com");

        let su = session(
            "su",
            r#"{"success":false,"failure_message":"Sorry","from_uid":501,"from_username":"bob",
                "has_to_uid":true,"to_uid":0,"to_username":"root","shell":"/bin/sh","argv":["su"],
                "env":["AWS_SECRET_ACCESS_KEY=hunter2hunter2"]}"#,
        )
        .unwrap();
        assert_eq!(kind(&su), Kind::ElevationFailed);
        assert_eq!((su.user.as_str(), su.method.as_str()), ("root", "su"));
        assert_eq!(su.detail, "by bob: Sorry");
        // Environment variables are never read.
        assert!(!format!("{su:?}").contains("hunter2"));
        let sudo = session(
            "sudo",
            r#"{"success":true,"reject_info":null,"has_from_uid":true,"from_uid":501,
                "from_username":"bob","has_to_uid":true,"to_uid":0,"to_username":"root",
                "command":"/bin/ls"}"#,
        )
        .unwrap();
        assert_eq!(kind(&sudo), Kind::Elevation);
        assert_eq!(sudo.detail, "by bob: /bin/ls");
        let denied = session(
            "sudo",
            r#"{"success":false,"reject_info":{"plugin_name":"sudoers","plugin_type":1,
                "failure_message":"incorrect password attempts"},"from_username":"bob",
                "to_username":null,"command":"/bin/sh"}"#,
        )
        .unwrap();
        assert_eq!(kind(&denied), Kind::ElevationFailed);
        assert_eq!(denied.user, "root");
        assert_eq!(
            denied.detail,
            "by bob: /bin/sh (incorrect password attempts)"
        );

        // A wrong password at the login window or screen saver.
        let auth = |by: &str, ok: bool| {
            session(
                "authentication",
                &format!(
                    r#"{{"success":{ok},"type":0,"data":{{"od":{{"record_type":"Users",
                    "record_name":"alice","node_name":"/Local/Default","db_path":"",
                    "instigator":{{"executable":{{"path":"{by}"}}}}}}}}}}"#
                ),
            )
        };
        let lw = auth(
            "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow",
            false,
        )
        .unwrap();
        assert_eq!(kind(&lw), Kind::LogonFailed);
        assert_eq!((lw.user.as_str(), lw.method.as_str()), ("alice", "console"));
        assert_eq!(auth("/usr/bin/dscl", false).unwrap().method, "other");
        // Not twice for SSH, su or sudo; successes aren't news.
        assert!(auth("/usr/libexec/sshd-session", false).is_none());
        assert!(auth("/usr/bin/sudo", false).is_none());
        // Nor for Screen Sharing (`screensharing_attach` reports it), but
        // only the real one: a look-alike name elsewhere still counts.
        assert!(
            auth(
                "/System/Library/CoreServices/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd",
                false
            )
            .is_none()
        );
        assert_eq!(auth("/tmp/sshd", false).unwrap().method, "other");
        assert!(auth("/usr/bin/dscl", true).is_none());
        // Touch ID and other kinds without directory data are left out.
        assert!(
            session(
                "authentication",
                r#"{"success":false,"type":1,"data":{"touchid":{}}}"#
            )
            .is_none()
        );
        // Terminal runs login(1) for every window: only failures count.
        assert!(session("login_login", r#"{"success":true,"username":"bob"}"#).is_none());
        let l = session(
            "login_login",
            r#"{"success":false,"failure_message":"bad password","username":"bob"}"#,
        )
        .unwrap();
        assert_eq!(
            (kind(&l), l.detail.as_str()),
            (Kind::LogonFailed, "bad password")
        );
    }

    #[test]
    fn hostile_sign_in_fields_are_cleaned_and_bounded() {
        let long = format!("{}\\u001b[2J\u{202e}", "u".repeat(10_000));
        let s = session(
            "openssh_login",
            &format!(r#"{{"username":"{long}","source_address":"{long}","result_type":4,"success":false}}"#),
        )
        .unwrap();
        for f in [&s.user, &s.source] {
            assert!(f.chars().count() <= sensor::MAX_FIELD);
            assert!(!f.contains('\u{1b}') && !f.contains('\u{202e}'));
        }
        let s = session(
            "sudo",
            &format!(r#"{{"success":true,"from_username":"{long}","to_username":"root","command":"{long}"}}"#),
        )
        .unwrap();
        assert!(s.detail.chars().count() <= sensor::MAX_FIELD);
        assert!(!s.detail.contains('\u{1b}'));
        // Wrong types or missing required fields: nothing.
        for (name, body) in [
            ("openssh_login", r#"{"username":"x"}"#),
            ("openssh_login", r#"{"username":7,"success":true}"#),
            ("su", r#"{"success":"yes"}"#),
            ("lw_session_lock", r#""alice""#),
            ("authentication", r#"{"success":false}"#),
            ("no_such_event", r#"{"success":false}"#),
        ] {
            assert!(session(name, body).is_none(), "{name} {body}");
        }
        // An exec line is still an exec.
        assert!(matches!(
            parse(exec_line("").as_bytes()),
            Some(Parsed::Exec(..))
        ));
    }

    #[test]
    fn only_offered_sign_in_events_are_subscribed() {
        assert_eq!(
            offered(b"exec\nopenssh_login\nsu\nsudoers\n"),
            ["openssh_login", "su"]
        );
        assert!(offered(b"").is_empty());
        assert!(offered(b"\xff\xfe").is_empty());
        let all = SESSION_EVENTS.join("\n");
        assert_eq!(offered(all.as_bytes()), SESSION_EVENTS);
    }

    #[test]
    fn the_line_cap_fits_the_largest_possible_exec() {
        // kern.argmax of arguments and environment, every byte escaped as
        // \u00XX, plus the rest of the event.
        let worst_exec = 6 * 1024 * 1024 + 64 * 1024;
        assert!(MAX_LINE > worst_exec);
    }

    #[tokio::test]
    async fn lines_are_bounded() {
        let input = format!("short\n{}\nafter\r\nlast", "x".repeat(100));
        let mut r = tokio::io::BufReader::with_capacity(8, input.as_bytes());
        let mut buf = Vec::new();
        let mut got = Vec::new();
        loop {
            let l = next_line(&mut r, &mut buf, 16).await.unwrap();
            if l == Line::Eof {
                break;
            }
            got.push((l, String::from_utf8(buf.clone()).unwrap()));
            assert!(buf.len() <= 16);
        }
        assert_eq!(
            got,
            [
                (Line::Complete, "short".into()),
                (Line::TooLong, String::new()),
                (Line::Complete, "after\r".into()),
                (Line::Complete, "last".into()),
            ]
        );
        // An overlong final line without "\n".
        let long = "y".repeat(50);
        let mut r = tokio::io::BufReader::with_capacity(8, long.as_bytes());
        assert_eq!(
            next_line(&mut r, &mut buf, 16).await.unwrap(),
            Line::TooLong
        );
        assert_eq!(next_line(&mut r, &mut buf, 16).await.unwrap(), Line::Eof);
    }

    /// Real Endpoint Security events. Needs macOS, root and Full Disk
    /// Access; runs only with SAMARA_NATIVE_SENSOR_TEST=1.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn eslogger_reports_process_starts_and_sign_ins() {
        if std::env::var("SAMARA_NATIVE_SENSOR_TEST").as_deref() != Ok("1") {
            return;
        }
        let (tx, mut rx) = crate::collectors::queue(10_000);
        let status = sensor::SensorStatus::default();
        let task = tokio::spawn(run(tx, status.clone()));
        // Listing the events, then a few seconds of running.
        for _ in 0..30 {
            if status.label() == "Endpoint Security (eslogger)" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        assert_eq!(status.label(), "Endpoint Security (eslogger)");
        let marker = format!("samara-sensor-test-{}", std::process::id());
        // Not our direct child (those are filtered): via sh.
        std::process::Command::new("/bin/sh")
            .args(["-c", &format!("/bin/echo {marker} >/dev/null")])
            .status()
            .unwrap();
        let found = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while let Some(ev) = rx.recv().await {
                if let Some(samara_proto::v1::event::Kind::ProcessStart(p)) = ev.kind {
                    let p = p.process.unwrap();
                    if p.argv.iter().any(|a| a == &marker) {
                        return p;
                    }
                }
            }
            panic!("channel closed");
        })
        .await
        .expect("no exec event for the marker");
        assert_eq!(found.executable, "/bin/echo");
        assert_eq!(found.user, "root");
        // And sign-in activity: switching user with sudo. (The event names
        // the program run, without its arguments.)
        std::process::Command::new("/usr/bin/sudo")
            .args(["-n", "-u", "nobody", "/usr/bin/true"])
            .status()
            .unwrap();
        let sudo = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while let Some(ev) = rx.recv().await {
                if let Some(samara_proto::v1::event::Kind::Session(s)) = ev.kind
                    && s.method == "sudo"
                    && s.user == "nobody"
                    && s.detail.ends_with(": /usr/bin/true")
                {
                    return s;
                }
            }
            panic!("channel closed");
        })
        .await
        .expect("no sudo event");
        assert_eq!(sudo.user, "nobody");
        assert_eq!(sudo.kind, Kind::Elevation as i32);
        task.abort();
    }
}
