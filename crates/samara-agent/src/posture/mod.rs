// SPDX-License-Identifier: AGPL-3.0-or-later
//! Device posture ("health") checks: firewall, disk encryption, antivirus,
//! and platform integrity controls.
//!
//! Results are **self-reported**: a local administrator can tamper with the
//! OS tools or the agent and make a machine look healthy. The backend must
//! treat posture as evidence, not proof (boundary B6, docs/posture.md).
//!
//! The scheduler re-checks on the policy interval, writes a local snapshot
//! for `samara-agent status`, and places the report in a latest-wins
//! [`Outbox`]. The sync loop uploads it and clears it only once the server
//! has accepted it, so a failed upload is retried rather than lost. A
//! report is sent every interval, even if unchanged, so the server's
//! `received_ms` reflects freshness; the server keeps only changes in its
//! event log.

pub mod exec;
pub mod macos;
pub mod windows;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use samara_proto::v1::{CheckState, Event, PostureCheck, PostureReport, Severity, event};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, watch};
use tracing::{info, warn};

use crate::state::Store;

/// Output of one OS tool, or why it could not be run.
pub type ToolResult = Result<exec::Output, String>;

/// Latest posture report awaiting upload (latest wins).
#[derive(Clone, Default)]
pub struct Outbox {
    report: Arc<Mutex<Option<Event>>>,
    ready: Arc<Notify>,
}

impl Outbox {
    fn put(&self, ev: Event) {
        *self.report.lock().unwrap_or_else(|p| p.into_inner()) = Some(ev);
        // Wake the sync loop so a new report (notably the first one after
        // start-up) is not held back for a whole heartbeat. At most one
        // wake-up is stored, and reports are produced at most once a minute.
        self.ready.notify_one();
    }

    /// Resolves when a report has been put since the last wake-up.
    pub async fn ready(&self) {
        self.ready.notified().await;
    }

    /// The pending report, if any (left in place until [`Self::ack`]).
    pub fn peek(&self) -> Option<Event> {
        self.report
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// The server accepted `id`; clear it unless a newer report replaced it.
    pub fn ack(&self, id: &str) {
        let mut g = self.report.lock().unwrap_or_else(|p| p.into_inner());
        if g.as_ref().is_some_and(|e| e.id == id) {
            *g = None;
        }
    }
}

pub const TOOL_TIMEOUT: Duration = Duration::from_secs(20);
/// PowerShell cold-start plus WMI queries can be slow on loaded machines.
pub const WINDOWS_TIMEOUT: Duration = Duration::from_secs(90);
pub const DEFAULT_INTERVAL_SECS: u32 = 15 * 60;
pub const MIN_INTERVAL_SECS: u32 = 60;
pub const MAX_INTERVAL_SECS: u32 = 24 * 60 * 60;
const MAX_DETAIL: usize = 300;

pub(crate) fn check(
    id: &str,
    title: &str,
    severity: Severity,
    state: CheckState,
    detail: &str,
) -> PostureCheck {
    PostureCheck {
        id: id.into(),
        title: title.into(),
        state: state as i32,
        // Multi-line tool output collapses to one line; other control
        // characters are neutralised by display_safe.
        detail: samara_common::display_safe(
            &detail.split_whitespace().collect::<Vec<_>>().join(" "),
            MAX_DETAIL,
        ),
        severity: severity as i32,
        value: String::new(),
    }
}

pub(crate) fn check_with_value(
    id: &str,
    title: &str,
    severity: Severity,
    state: CheckState,
    detail: &str,
    value: &str,
) -> PostureCheck {
    PostureCheck {
        value: samara_common::display_safe(value, 64),
        ..check(id, title, severity, state, detail)
    }
}

/// "27.0.1", "10.0.26100.2314": 1-6 numeric dotted components.
pub(crate) fn is_dotted_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    (1..=6).contains(&parts.len())
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Days since 1970-01-01 for a string starting with "YYYY-MM-DD".
pub(crate) fn days_from_iso_date(s: &str) -> Option<i64> {
    let d = s.get(..10)?;
    let b = d.as_bytes();
    if b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let t = &d[r];
        t.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| t.parse().ok())?
    };
    let (y, m, day) = (num(0..4)?, num(5..7)?, num(8..10)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&day) {
        return None;
    }
    // Howard Hinnant's days_from_civil.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

pub(crate) fn unknown(id: &str, title: &str, severity: Severity, why: &str) -> PostureCheck {
    check(id, title, severity, CheckState::Unknown, why)
}

/// Run every check supported on this OS.
pub async fn collect() -> Vec<PostureCheck> {
    #[cfg(target_os = "macos")]
    return macos::collect().await;
    #[cfg(windows)]
    return windows::collect().await;
    #[cfg(not(any(target_os = "macos", windows)))]
    vec![check(
        "platform",
        "Posture checks",
        Severity::Info,
        CheckState::NotApplicable,
        "Posture checks are implemented for Windows and macOS only",
    )]
}

/// Event severity: the worst severity among failing checks; warnings count
/// as LOW; an all-clear report is INFO.
pub fn report_severity(checks: &[PostureCheck]) -> Severity {
    checks
        .iter()
        .map(|c| match c.state() {
            CheckState::Fail => c.severity(),
            CheckState::Warn => Severity::Low,
            _ => Severity::Info,
        })
        .max_by_key(|s| *s as i32)
        .unwrap_or(Severity::Info)
}

pub fn interval(policy_secs: u32) -> Duration {
    let s = match policy_secs {
        0 => DEFAULT_INTERVAL_SECS,
        s => s.clamp(MIN_INTERVAL_SECS, MAX_INTERVAL_SECS),
    };
    Duration::from_secs(s.into())
}

/// Local snapshot shown by `samara-agent status` (posture.toml).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Snapshot {
    pub checked_ms: i64,
    pub checks: Vec<SnapshotCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotCheck {
    pub id: String,
    pub title: String,
    pub state: String,
    pub detail: String,
}

impl Snapshot {
    fn from_checks(checks: &[PostureCheck]) -> Self {
        Self {
            checked_ms: samara_common::now_ms(),
            checks: checks
                .iter()
                .map(|c| SnapshotCheck {
                    id: c.id.clone(),
                    title: c.title.clone(),
                    state: state_label(c.state()).into(),
                    detail: c.detail.clone(),
                })
                .collect(),
        }
    }
}

pub fn state_label(s: CheckState) -> &'static str {
    match s {
        CheckState::Pass => "pass",
        CheckState::Fail => "fail",
        CheckState::Warn => "warn",
        CheckState::NotApplicable => "n/a",
        CheckState::Unknown | CheckState::Unspecified => "unknown",
    }
}

/// The checks of one report: the platform's, and browser management's.
async fn collect_with(browser: &crate::browser::manage::Health) -> Vec<PostureCheck> {
    let mut checks = collect().await;
    checks.push(browser.check());
    checks
}

/// Posture scheduler. `interval_secs` follows `Policy.posture_interval_secs`.
/// `browser` adds the browser management check, and a change in it
/// re-runs the checks at once.
pub async fn run(
    outbox: Outbox,
    store: Store,
    mut interval_secs: watch::Receiver<u32>,
    browser: crate::browser::manage::Health,
) {
    let mut last_failing: Option<usize> = None;
    loop {
        let checks = collect_with(&browser).await;
        let ran_at = Instant::now();
        if let Err(e) = store.save_posture(&Snapshot::from_checks(&checks)) {
            warn!("could not write posture snapshot: {e:#}");
        }
        let failing = checks
            .iter()
            .filter(|c| c.state() == CheckState::Fail)
            .count();
        if last_failing != Some(failing) {
            info!(checks = checks.len(), failing, "posture checked");
            last_failing = Some(failing);
        }
        outbox.put(Event {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp_ms: samara_common::now_ms(),
            severity: report_severity(&checks) as i32,
            kind: Some(event::Kind::PostureReport(PostureReport { checks })),
        });

        // Sleep until the interval has elapsed since this run. A policy
        // change only reschedules; it re-runs immediately only if the new
        // interval has already passed.
        loop {
            let wait = interval(*interval_secs.borrow()).saturating_sub(ran_at.elapsed());
            if wait.is_zero() {
                break;
            }
            tokio::select! {
                _ = tokio::time::sleep(wait) => break,
                _ = browser.changed() => break,
                r = interval_secs.changed() => if r.is_err() { return },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(id: &str, state: CheckState, sev: Severity) -> PostureCheck {
        check(id, id, sev, state, "")
    }

    #[test]
    fn severity_is_worst_failing_check() {
        use CheckState::*;
        assert_eq!(report_severity(&[]), Severity::Info);
        assert_eq!(
            report_severity(&[c("a", Pass, Severity::High)]),
            Severity::Info
        );
        assert_eq!(
            report_severity(&[c("a", Unknown, Severity::High)]),
            Severity::Info
        );
        assert_eq!(
            report_severity(&[c("a", Warn, Severity::High), c("b", Pass, Severity::High)]),
            Severity::Low
        );
        assert_eq!(
            report_severity(&[
                c("a", Fail, Severity::Medium),
                c("b", Fail, Severity::High),
                c("c", Warn, Severity::Low)
            ]),
            Severity::High
        );
    }

    #[test]
    fn iso_dates() {
        assert_eq!(days_from_iso_date("1970-01-01"), Some(0));
        assert_eq!(days_from_iso_date("2000-03-01T00:00:00Z"), Some(11_017));
        assert_eq!(
            days_from_iso_date("2026-12-03 00:59:00 +0000"),
            Some(20_790)
        );
        for bad in ["", "2026-13-01", "2026/12/03", "20x6-12-03", "2026-12"] {
            assert_eq!(days_from_iso_date(bad), None, "{bad}");
        }
    }

    #[test]
    fn outbox_keeps_report_until_acknowledged() {
        let ob = Outbox::default();
        let ev = |id: &str| Event {
            id: id.into(),
            ..Default::default()
        };
        ob.put(ev("a"));
        assert_eq!(ob.peek().unwrap().id, "a");
        assert_eq!(ob.peek().unwrap().id, "a"); // a failed upload doesn't lose it
        ob.put(ev("b")); // newer report replaces it while "a" is in flight
        ob.ack("a");
        assert_eq!(ob.peek().unwrap().id, "b");
        ob.ack("b");
        assert!(ob.peek().is_none());
    }

    #[tokio::test]
    async fn put_wakes_the_sync_loop() {
        let ob = Outbox::default();
        ob.put(Event::default());
        tokio::time::timeout(Duration::from_secs(1), ob.ready())
            .await
            .expect("put must wake a waiter");
    }

    #[test]
    fn interval_is_clamped() {
        assert_eq!(
            interval(0),
            Duration::from_secs(DEFAULT_INTERVAL_SECS.into())
        );
        assert_eq!(interval(1), Duration::from_secs(60));
        assert_eq!(interval(u32::MAX), Duration::from_secs(86_400));
        assert_eq!(interval(3600), Duration::from_secs(3600));
    }

    #[test]
    fn details_are_sanitised_and_capped() {
        let x = check(
            "a",
            "A",
            Severity::Low,
            CheckState::Pass,
            &format!("\x1b[31m{}", "x".repeat(1000)),
        );
        assert!(!x.detail.contains('\x1b'));
        assert!(x.detail.chars().count() <= MAX_DETAIL);
    }

    #[tokio::test]
    async fn collect_always_returns_checks() {
        assert!(!collect().await.is_empty());
    }

    #[tokio::test]
    async fn every_report_includes_browser_management() {
        let checks = collect_with(&crate::browser::manage::Health::default()).await;
        assert_eq!(
            checks
                .iter()
                .filter(|c| c.id == crate::browser::manage::CHECK_ID)
                .count(),
            1
        );
    }
}
