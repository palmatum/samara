// SPDX-License-Identifier: AGPL-3.0-or-later
//! macOS process sensor: Endpoint Security exec events through Apple's
//! `eslogger` (macOS 13+), which needs root and Full Disk Access for the
//! agent but no Apple-granted entitlement. It observes only; it can't
//! block.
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

use samara_proto::v1::ProcessInfo;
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

/// A process start parsed from one `eslogger exec` line, with the
/// effective uid (resolved to a name by the caller). `None` for anything
/// else: other events, junk, or malformed or out-of-range fields.
pub fn parse_exec(line: &[u8]) -> Option<(ProcessInfo, u32)> {
    // The pseudo-terminal can put stray bytes (e.g. "^D\b\b") before the
    // first object, and ends lines with "\r\n".
    let start = line.iter().position(|&b| b == b'{')?;
    let line = line[start..].strip_suffix(b"\r").unwrap_or(&line[start..]);
    // Arguments needn't be valid UTF-8; don't let that hide an exec.
    let line = String::from_utf8_lossy(line);
    let m: Message = serde_json::from_str(&line).ok()?;
    if m.event_type != EXEC {
        return None;
    }
    let x = m.event.exec?;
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
    let mut child = match tokio::process::Command::new(SCRIPT)
        .args(["-q", "/dev/null", ESLOGGER, "exec"])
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
            Ok(Line::Complete) => match parse_exec(&buf) {
                // The agent's own helpers (posture checks) aren't news.
                Some((info, _)) if info.ppid == me => {}
                Some((mut info, euid)) => {
                    events += 1;
                    info.user = names.name(&euid.to_string());
                    if !emitter.emit(info) {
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
    async fn eslogger_reports_process_starts() {
        if std::env::var("SAMARA_NATIVE_SENSOR_TEST").as_deref() != Ok("1") {
            return;
        }
        let (tx, mut rx) = tokio::sync::mpsc::channel(10_000);
        let status = sensor::SensorStatus::default();
        let task = tokio::spawn(run(tx, status.clone()));
        tokio::time::sleep(std::time::Duration::from_secs(6)).await;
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
        task.abort();
    }
}
