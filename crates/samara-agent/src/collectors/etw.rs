// SPDX-License-Identifier: AGPL-3.0-or-later
//! Windows process sensor: process starts from the kernel's process
//! provider, in a private real-time session of our own (a "system logger"
//! session on Windows 8+, so the shared "NT Kernel Logger" is left alone).
//! Needs Administrator or SYSTEM; no driver, no signing requirement. It
//! observes only; it can't block.
//!
//! The kernel event carries pid, parent pid, the command line, the user's
//! SID and the image file name (no directory, cut to 15 bytes), so even a
//! process that exits at once is reported with its command line and user.
//! The full executable path comes from the process table, and only when
//! that entry is provably the same process (parent, start time and image
//! name all match); otherwise the image file name stands in.
//!
//! ETW calls back on its own thread. The callback only copies the fields
//! into a bounded queue (dropping, and counting, when it's full); lookups
//! run on a separate blocking thread.

use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::time::Duration;

use ferrisetw::native::{EvntraceNativeError, TraceHandle};
use ferrisetw::parser::Parser;
use ferrisetw::provider::{Provider, kernel_providers};
use ferrisetw::trace::{KernelTrace, TraceError, TraceTrait, stop_trace_by_name};
use ferrisetw::{EventRecord, SchemaLocator};
use samara_proto::v1::ProcessInfo;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use tracing::{info, warn};

use super::EventSink;
use super::sensor::{self, SensorStatus, Stop};
use super::wintext;

/// Our session's name (visible in `logman query -ets`).
pub const SESSION: &str = "Samara-Process";
/// Opcode of a process start (others: end, and the "already running"
/// rundown at session start, which isn't news).
const OPCODE_START: u8 = 1;
const QUEUE: usize = 4096;
/// Longest command line copied out of an event (Windows allows 32,767).
const MAX_COMMAND_LINE: usize = 64 * 1024;
const ERROR_ACCESS_DENIED: i32 = 5;
/// Most queued starts looked up in the process table in one go.
const LOOKUP_BATCH: usize = 256;

/// What the ETW callback hands over.
struct Start {
    pid: u32,
    ppid: u32,
    command_line: String,
    sid: Option<String>,
    /// File name only, at most 15 bytes, in the ANSI code page.
    image: Vec<u8>,
    /// When the event was raised, Unix seconds.
    time: i64,
}

pub async fn run(sink: EventSink, status: SensorStatus) -> Stop {
    let (tx, rx) = sync_channel::<Start>(QUEUE);
    let started = {
        let status = status.clone();
        tokio::task::spawn_blocking(move || start(tx, status)).await
    };
    let (trace, handle) = match started {
        Ok(Ok(t)) => t,
        Ok(Err(stop)) => return stop,
        Err(e) => return Stop::Failed(format!("starting ETW: {e}")),
    };
    status.set("ETW (kernel process events)");
    info!(session = SESSION, "process sensor: ETW");

    // ProcessTrace blocks until the session ends: when we stop it, or when
    // someone else does (`logman stop Samara-Process -ets`).
    let (ended_tx, ended) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let _ = ended_tx.send(KernelTrace::process_from_handle(handle));
    });
    let emitter = sensor::Emitter::new(sink, status.clone());
    let enrich = tokio::task::spawn_blocking(move || enrich(rx, emitter));

    let stop = tokio::select! {
        r = ended => Stop::Failed(match r {
            Ok(Ok(())) => "the ETW session was stopped".into(),
            Ok(Err(e)) => format!("ETW processing failed: {}", describe(&e)),
            Err(_) => "the ETW processing thread ended".into(),
        }),
        // Only returns once the agent shuts down: the queue's sender lives
        // in the trace, which is still alive here.
        _ = enrich => Stop::Shutdown,
    };
    // Dropping the trace stops our session.
    drop(trace);
    stop
}

/// Start our session, taking over one left behind by a previous run that
/// didn't stop cleanly (sessions outlive the process that started them).
fn start(tx: SyncSender<Start>, status: SensorStatus) -> Result<(KernelTrace, TraceHandle), Stop> {
    let build = || {
        let (tx, status) = (tx.clone(), status.clone());
        let provider = Provider::kernel(&kernel_providers::PROCESS_PROVIDER)
            .add_callback(move |r: &EventRecord, s: &SchemaLocator| on_event(r, s, &tx, &status))
            .build();
        KernelTrace::new()
            .named(SESSION.into())
            .enable(provider)
            .start()
    };
    let result = match build() {
        Err(TraceError::EtwNativeError(EvntraceNativeError::AlreadyExist)) => {
            warn!(session = SESSION, "replacing a leftover ETW session");
            let _ = stop_trace_by_name(SESSION);
            build()
        }
        r => r,
    };
    result.map_err(|e| match &e {
        TraceError::EtwNativeError(EvntraceNativeError::IoError(io))
            if io.raw_os_error() == Some(ERROR_ACCESS_DENIED) =>
        {
            Stop::Unavailable("the agent is not running as Administrator".into())
        }
        _ => Stop::Failed(format!("starting ETW: {}", describe(&e))),
    })
}

fn describe(e: &TraceError) -> String {
    match e {
        TraceError::InvalidTraceName => "invalid session name".into(),
        TraceError::EtwNativeError(EvntraceNativeError::IoError(io)) => io.to_string(),
        TraceError::EtwNativeError(n) => format!("{n:?}"),
    }
}

/// The ETW callback: copy out a process start, never block.
fn on_event(r: &EventRecord, s: &SchemaLocator, tx: &SyncSender<Start>, status: &SensorStatus) {
    if r.opcode() != OPCODE_START {
        return;
    }
    let Ok(schema) = s.event_schema(r) else {
        return;
    };
    let p = Parser::create(r, &schema);
    let (Ok(pid), Ok(ppid)) = (
        p.try_parse::<u32>("ProcessId"),
        p.try_parse::<u32>("ParentId"),
    ) else {
        return;
    };
    let mut command_line: String = p.try_parse("CommandLine").unwrap_or_default();
    if command_line.len() > MAX_COMMAND_LINE {
        let mut end = MAX_COMMAND_LINE;
        while !command_line.is_char_boundary(end) {
            end -= 1;
        }
        command_line.truncate(end);
    }
    // Raw bytes: the ANSI code page isn't UTF-8, and non-ASCII names
    // mustn't be lost.
    let mut image: Vec<u8> = p.try_parse("ImageFileName").unwrap_or_default();
    while image.last() == Some(&0) {
        image.pop();
    }
    image.truncate(64);
    let start = Start {
        pid,
        ppid,
        command_line,
        sid: p
            .try_parse::<Vec<u8>>("UserSID")
            .ok()
            .and_then(|b| wintext::wbem_sid(&b)),
        image,
        time: wintext::filetime_secs(r.raw_timestamp()),
    };
    if let Err(TrySendError::Full(_)) = tx.try_send(start) {
        status.count_dropped();
    }
}

/// Turn queued starts into events until the agent shuts down.
fn enrich(rx: Receiver<Start>, mut emitter: sensor::Emitter) {
    let refresh = ProcessRefreshKind::nothing()
        .with_exe(UpdateKind::OnlyIfNotSet)
        .with_user(UpdateKind::OnlyIfNotSet);
    let me = std::process::id();
    let mut sys = System::new();
    let mut names = sensor::UserNames::default();
    let mut seen = 0u64;
    let mut batch = Vec::with_capacity(LOOKUP_BATCH);
    loop {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(s) => batch.push(s),
            Err(RecvTimeoutError::Timeout) if emitter.is_closed() => return,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return,
        }
        while batch.len() < LOOKUP_BATCH {
            match rx.try_recv() {
                Ok(s) => batch.push(s),
                Err(_) => break,
            }
        }
        // The agent's own helpers aren't news.
        batch.retain(|s| s.ppid != me);
        // Only ever refreshing given pids, the table holds just the
        // processes seen; start afresh now and then so it doesn't grow.
        seen += batch.len() as u64;
        if seen >= 4096 {
            sys = System::new();
            seen = 0;
        }
        let pids: Vec<Pid> = batch.iter().map(|s| Pid::from_u32(s.pid)).collect();
        if !pids.is_empty() {
            sys.refresh_processes_specifics(ProcessesToUpdate::Some(&pids), true, refresh);
        }
        for s in batch.drain(..) {
            let (info, proven) = describe_process(&sys, &mut names, s);
            // Repeats are only recognised by a proven full path: the command
            // line and image name alone can be copied by a different binary.
            let open = if proven {
                emitter.emit(info)
            } else {
                emitter.send(info)
            };
            if !open {
                return;
            }
        }
    }
}

/// The event as a process start, and whether its full path is proven.
fn describe_process(sys: &System, names: &mut sensor::UserNames, s: Start) -> (ProcessInfo, bool) {
    let image = wintext::image_name(&s.image);
    let mut info = ProcessInfo {
        pid: s.pid,
        ppid: s.ppid,
        executable: if image.is_empty() {
            "(unknown)".into()
        } else {
            sensor::field(&image)
        },
        argv: sensor::argv(wintext::split_command_line(&s.command_line)),
        ..Default::default()
    };
    // The table entry may belong to a different process if this one has
    // exited and its pid was reused: use it only if it's provably the same.
    let same = sys.process(Pid::from_u32(s.pid)).filter(|p| {
        p.parent().map(Pid::as_u32) == Some(s.ppid)
            && (p.start_time() as i64 - s.time).abs() <= 2
            && p.exe()
                .is_some_and(|e| wintext::same_image(&e.to_string_lossy(), &s.image))
    });
    let exe = same.and_then(|p| p.exe());
    if let Some(exe) = exe {
        info.executable = sensor::field(&exe.display().to_string());
    }
    if let Some(sid) = &s.sid {
        info.user = names.name(sid);
    } else if let Some(uid) = same.and_then(|p| p.user_id()) {
        info.user = names.name(&uid.to_string());
    }
    (info, exe.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real ETW events. Needs Windows and Administrator; runs only with
    /// SAMARA_NATIVE_SENSOR_TEST=1 (the Windows CI job sets it).
    #[tokio::test(flavor = "multi_thread")]
    async fn etw_reports_process_starts() {
        if std::env::var("SAMARA_NATIVE_SENSOR_TEST").as_deref() != Ok("1") {
            return;
        }
        let (tx, mut rx) = tokio::sync::mpsc::channel(10_000);
        let status = SensorStatus::default();
        let task = tokio::spawn(run(tx, status.clone()));
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(status.label(), "ETW (kernel process events)");
        let marker = format!("samara-sensor-test-{}", std::process::id());
        // A short-lived grandchild (our direct children are filtered).
        std::process::Command::new("cmd.exe")
            .args(["/c", "cmd.exe", "/c", "echo", &marker])
            .output()
            .unwrap();
        let found = tokio::time::timeout(Duration::from_secs(15), async {
            let mut seen = Vec::new();
            loop {
                let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(14), rx.recv()).await
                else {
                    panic!("no marker event; saw: {seen:#?}");
                };
                if let Some(samara_proto::v1::event::Kind::ProcessStart(p)) = ev.kind {
                    let p = p.process.unwrap();
                    if p.argv.iter().any(|a| a.contains(&marker)) {
                        return p;
                    }
                    if seen.len() < 20 {
                        seen.push(p);
                    }
                }
            }
        })
        .await
        .expect("no ETW event for the marker");
        assert!(
            found.executable.to_ascii_lowercase().ends_with("cmd.exe"),
            "{found:?}"
        );
        assert!(found.pid != 0 && found.ppid != 0);
        assert!(!found.user.is_empty(), "{found:?}");
        assert_eq!(found.argv, ["cmd.exe", "/c", "echo", marker.as_str()]);
        drop(rx);
        task.abort();
        let _ = task.await;
        // Starts again cleanly (the old session was stopped on drop, or is
        // taken over).
        let (tx, _rx) = tokio::sync::mpsc::channel(10);
        let status = SensorStatus::default();
        let again = tokio::spawn(run(tx, status.clone()));
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(status.label(), "ETW (kernel process events)");
        again.abort();
    }
}
