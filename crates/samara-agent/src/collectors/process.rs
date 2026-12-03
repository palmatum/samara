// SPDX-License-Identifier: AGPL-3.0-or-later
//! Portable process-start collector that polls the process table.
//!
//! Polling misses short-lived processes, so this is a development fallback
//! until the native ETW / Endpoint Security sensors exist.

use std::collections::HashSet;
use std::time::Duration;

use samara_proto::v1::{Event, ProcessInfo, ProcessStart, Severity, event};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use super::EventSink;

pub async fn run(sink: EventSink, interval: Duration) {
    let refresh = ProcessRefreshKind::nothing()
        .with_exe(UpdateKind::OnlyIfNotSet)
        .with_cmd(UpdateKind::OnlyIfNotSet);
    let mut sys = System::new();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);
    // Don't report everything already running at startup as "new".
    let mut known: HashSet<Pid> = sys.processes().keys().copied().collect();
    let mut tick = tokio::time::interval(interval);

    loop {
        tick.tick().await;
        sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);
        let current: HashSet<Pid> = sys.processes().keys().copied().collect();
        for pid in current.difference(&known) {
            let Some(p) = sys.process(*pid) else { continue };
            let info = ProcessInfo {
                pid: pid.as_u32(),
                ppid: p.parent().map(|pp| pp.as_u32()).unwrap_or_default(),
                executable: p.exe().map(|e| e.display().to_string()).unwrap_or_default(),
                argv: p
                    .cmd()
                    .iter()
                    .map(|a| a.to_string_lossy().into_owned())
                    .collect(),
                ..Default::default()
            };
            let ev = Event {
                id: uuid::Uuid::new_v4().to_string(),
                timestamp_ms: samara_common::now_ms(),
                severity: Severity::Info as i32,
                kind: Some(event::Kind::ProcessStart(ProcessStart {
                    process: Some(info),
                })),
            };
            if sink.send(ev).await.is_err() {
                return; // service shutting down
            }
        }
        known = current;
    }
}
