// SPDX-License-Identifier: AGPL-3.0-or-later
//! Windows process sensor: process starts from the
//! `Microsoft-Windows-Kernel-Process` ETW provider, in a real-time session
//! of our own (needs Administrator or SYSTEM; no driver, no signing
//! requirement). It observes only; it can't block.
//!
//! The ETW event carries the pid, parent pid and image path but not the
//! command line or user, so each start is enriched from the process table
//! straight away. A process that has already exited keeps the image path
//! from the event.
//!
//! ETW calls back on its own thread. The callback only copies three fields
//! into a bounded queue (dropping, and counting, when it's full); the
//! enrichment runs on a separate blocking thread.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::time::Duration;

use ferrisetw::native::EvntraceNativeError;
use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::trace::{TraceError, TraceTrait, UserTrace, stop_trace_by_name};
use ferrisetw::{EventRecord, SchemaLocator};
use samara_proto::v1::ProcessInfo;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use tracing::{info, warn};

use super::EventSink;
use super::sensor::{self, SensorStatus, Stop};

/// Our session's name (visible in `logman query -ets`).
pub const SESSION: &str = "Samara-Process";
/// `Microsoft-Windows-Kernel-Process`.
const PROVIDER: &str = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716";
/// `WINEVENT_KEYWORD_PROCESS`.
const KEYWORD_PROCESS: u64 = 0x10;
/// Event id of `ProcessStart`.
const PROCESS_START: u16 = 1;
const QUEUE: usize = 4096;
const ERROR_ACCESS_DENIED: i32 = 5;

/// What the ETW callback hands over: pid, parent pid, NT image path.
type Start = (u32, u32, String);

pub async fn run(sink: EventSink, status: SensorStatus) -> Stop {
    let (tx, rx) = sync_channel::<Start>(QUEUE);
    let lost = Arc::new(AtomicU64::new(0));
    let started = {
        let lost = lost.clone();
        tokio::task::spawn_blocking(move || start(tx, lost)).await
    };
    let (trace, handle) = match started {
        Ok(Ok(t)) => t,
        Ok(Err(stop)) => return stop,
        Err(e) => return Stop::Failed(format!("starting ETW: {e}")),
    };
    status.set("ETW (Microsoft-Windows-Kernel-Process)");
    info!(session = SESSION, "process sensor: ETW");

    // ProcessTrace blocks until the session ends: when we stop it, or when
    // someone else does (`logman stop Samara-Process -ets`).
    let (ended_tx, ended) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let _ = ended_tx.send(UserTrace::process_from_handle(handle));
    });
    let enrich = tokio::task::spawn_blocking(move || enrich(rx, sink));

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
    let lost = lost.load(Ordering::Relaxed);
    if lost > 0 {
        warn!(lost, "ETW: process starts dropped (queue full)");
    }
    stop
}

/// Start our session, taking over one left behind by a previous run that
/// didn't stop cleanly (sessions outlive the process that started them).
fn start(
    tx: SyncSender<Start>,
    lost: Arc<AtomicU64>,
) -> Result<(UserTrace, ferrisetw::native::TraceHandle), Stop> {
    let build = || {
        let (tx, lost) = (tx.clone(), lost.clone());
        let provider = Provider::by_guid(PROVIDER)
            .any(KEYWORD_PROCESS)
            .add_callback(move |r: &EventRecord, s: &SchemaLocator| on_event(r, s, &tx, &lost))
            .build();
        UserTrace::new()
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
fn on_event(r: &EventRecord, s: &SchemaLocator, tx: &SyncSender<Start>, lost: &AtomicU64) {
    if r.event_id() != PROCESS_START {
        return;
    }
    let Ok(schema) = s.event_schema(r) else {
        return;
    };
    let p = Parser::create(r, &schema);
    let (Ok(pid), Ok(ppid)) = (
        p.try_parse::<u32>("ProcessID"),
        p.try_parse::<u32>("ParentProcessID"),
    ) else {
        return;
    };
    let image: String = p.try_parse("ImageName").unwrap_or_default();
    if let Err(TrySendError::Full(_)) = tx.try_send((pid, ppid, sensor::field(&image))) {
        lost.fetch_add(1, Ordering::Relaxed);
    }
}

/// Turn queued starts into events until the agent shuts down.
fn enrich(rx: Receiver<Start>, sink: EventSink) {
    let refresh = ProcessRefreshKind::nothing()
        .with_exe(UpdateKind::OnlyIfNotSet)
        .with_cmd(UpdateKind::OnlyIfNotSet)
        .with_user(UpdateKind::OnlyIfNotSet);
    let me = std::process::id();
    let mut sys = System::new();
    let mut names = sensor::UserNames::default();
    let (mut dropped, mut seen) = (0u64, 0u64);
    loop {
        let (pid, ppid, image) = match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(s) => s,
            Err(RecvTimeoutError::Timeout) if sink.is_closed() => return,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        // The agent's own helpers aren't news.
        if ppid == me {
            continue;
        }
        seen += 1;
        // Only ever refreshing single pids, the table holds just the
        // processes seen; start afresh now and then so it doesn't grow.
        if seen.is_multiple_of(1024) {
            sys = System::new();
        }
        let p = Pid::from_u32(pid);
        sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[p]), true, refresh);
        let info = describe_process(&sys, &mut names, pid, ppid, image);
        if !sensor::offer(&sink, sensor::process_event(info), &mut dropped) {
            return;
        }
    }
}

fn describe_process(
    sys: &System,
    names: &mut sensor::UserNames,
    pid: u32,
    ppid: u32,
    image: String,
) -> ProcessInfo {
    let mut info = ProcessInfo {
        pid,
        ppid,
        executable: image,
        ..Default::default()
    };
    // The pid may already belong to a different process if this one exited
    // and the pid was reused; accept the table entry only if its parent
    // matches.
    let Some(proc) = sys
        .process(Pid::from_u32(pid))
        .filter(|p| p.parent().map(Pid::as_u32) == Some(ppid))
    else {
        return info;
    };
    if let Some(exe) = proc.exe() {
        info.executable = sensor::field(&exe.display().to_string());
    }
    info.argv = sensor::argv(proc.cmd().iter().map(|a| a.to_string_lossy()));
    if let Some(uid) = proc.user_id() {
        info.user = names.name(&uid.to_string());
    }
    info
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
        assert_eq!(status.get(), "ETW (Microsoft-Windows-Kernel-Process)");
        let marker = format!("samara-sensor-test-{}", std::process::id());
        // Not our direct child (those are filtered): via cmd.
        std::process::Command::new("cmd.exe")
            .args(["/c", "cmd.exe", "/c", "echo", &marker])
            .output()
            .unwrap();
        let found = tokio::time::timeout(Duration::from_secs(15), async {
            while let Some(ev) = rx.recv().await {
                if let Some(samara_proto::v1::event::Kind::ProcessStart(p)) = ev.kind {
                    let p = p.process.unwrap();
                    if p.argv.iter().any(|a| a.contains(&marker)) {
                        return p;
                    }
                }
            }
            panic!("channel closed");
        })
        .await
        .expect("no ETW event for the marker");
        assert!(
            found.executable.to_ascii_lowercase().ends_with("cmd.exe"),
            "{found:?}"
        );
        assert!(found.pid != 0 && found.ppid != 0);
        // A leftover session from a crashed run is taken over.
        drop(rx);
        task.abort();
        let _ = task.await;
        let (tx, _rx) = tokio::sync::mpsc::channel(10);
        let status = SensorStatus::default();
        let again = tokio::spawn(run(tx, status.clone()));
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(status.get(), "ETW (Microsoft-Windows-Kernel-Process)");
        again.abort();
    }
}
