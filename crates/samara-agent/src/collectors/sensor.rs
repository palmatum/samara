// SPDX-License-Identifier: AGPL-3.0-or-later
//! The process sensor: the platform's native event source where there is
//! one, supervised, with the portable poller as the fallback.
//!
//! * Windows: ETW `Microsoft-Windows-Kernel-Process` ([`super::etw`]).
//! * macOS: Endpoint Security through Apple's `eslogger` ([`super::eslogger`]).
//! * Elsewhere, or when the native sensor can't run (not elevated, no Full
//!   Disk Access, ...): polling the process table ([`super::process`]),
//!   which misses short-lived processes.
//!
//! Which sensor is running, and why the native one isn't, is shown in the
//! agent's status readout.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

use tracing::{info, warn};

use super::EventSink;

/// Attempts within [`FAST_FAILURE`] of starting that count as failures; after
/// [`MAX_FAST_FAILURES`] of them in a row the agent falls back to polling.
const FAST_FAILURE: Duration = Duration::from_secs(60);
const MAX_FAST_FAILURES: u32 = 3;
const POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Most arguments kept per process, and most bytes across them.
pub const MAX_ARGS: usize = 128;
pub const MAX_ARGV_BYTES: usize = 32 * 1024;
/// Longest single string (path, user, signer) kept from a sensor.
pub const MAX_FIELD: usize = 4096;

/// What the sensor is doing, for the status readout.
#[derive(Clone, Default)]
pub struct SensorStatus(Arc<Mutex<String>>);

impl SensorStatus {
    pub fn set(&self, s: impl Into<String>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = s.into();
    }

    pub fn get(&self) -> String {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// Why a native sensor stopped.
#[derive(Debug)]
pub enum Stop {
    /// The event channel closed: the agent is shutting down.
    Shutdown,
    /// There is no native sensor here, or it can't work on this system
    /// (e.g. the agent isn't elevated). Fall back without retrying.
    Unavailable(String),
    /// It failed or exited; worth restarting.
    Failed(String),
}

/// Run the best available process sensor until the agent shuts down.
pub async fn run(sink: EventSink, status: SensorStatus) {
    supervise(sink, status, native, POLL_INTERVAL).await;
}

#[cfg(target_os = "macos")]
async fn native(sink: EventSink, status: SensorStatus) -> Stop {
    super::eslogger::run(sink, status).await
}

#[cfg(windows)]
async fn native(sink: EventSink, status: SensorStatus) -> Stop {
    super::etw::run(sink, status).await
}

#[cfg(not(any(target_os = "macos", windows)))]
async fn native(_: EventSink, _: SensorStatus) -> Stop {
    Stop::Unavailable("no native sensor on this platform".into())
}

/// The supervision loop, with the native sensor as a parameter (tests).
pub async fn supervise<F, Fut>(sink: EventSink, status: SensorStatus, native: F, poll: Duration)
where
    F: Fn(EventSink, SensorStatus) -> Fut,
    Fut: std::future::Future<Output = Stop>,
{
    let mut fast_failures = 0u32;
    let reason = loop {
        let started = Instant::now();
        match native(sink.clone(), status.clone()).await {
            Stop::Shutdown => return,
            Stop::Unavailable(why) => break why,
            Stop::Failed(why) => {
                if started.elapsed() < FAST_FAILURE {
                    fast_failures += 1;
                } else {
                    fast_failures = 1;
                }
                warn!(
                    why,
                    attempt = fast_failures,
                    "native process sensor stopped"
                );
                if fast_failures >= MAX_FAST_FAILURES {
                    break why;
                }
                status.set(format!("restarting native sensor ({why})"));
                tokio::time::sleep(Duration::from_secs(5) * fast_failures).await;
            }
        }
    };
    let reason = samara_common::display_safe(&reason, 200);
    info!(reason, "process sensor: falling back to polling");
    status.set(format!("polling (native sensor unavailable: {reason})"));
    super::process::run(sink, poll).await;
}

/// Clean and bound one sensor-supplied string.
pub fn field(s: &str) -> String {
    samara_common::display_safe(s, MAX_FIELD)
}

/// Clean and bound a process's arguments: at most [`MAX_ARGS`] of them and
/// [`MAX_ARGV_BYTES`] in total, so one process can't balloon an event.
pub fn argv<I, S>(args: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut total = 0;
    let mut out = Vec::new();
    for a in args.into_iter().take(MAX_ARGS) {
        let room = MAX_ARGV_BYTES.saturating_sub(total);
        if room == 0 {
            break;
        }
        let a = samara_common::display_safe(a.as_ref(), room.min(MAX_FIELD));
        // display_safe bounds characters; bound bytes too.
        let a = truncate_bytes(a, room);
        total += a.len();
        out.push(a);
    }
    out
}

fn truncate_bytes(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// Resolves uids to user names, caching them; the user list is re-read at
/// most once a minute when an unknown uid shows up.
pub struct UserNames {
    users: sysinfo::Users,
    cache: HashMap<String, String>,
    refreshed: std::time::Instant,
}

impl Default for UserNames {
    fn default() -> Self {
        Self {
            users: sysinfo::Users::new_with_refreshed_list(),
            cache: HashMap::new(),
            refreshed: std::time::Instant::now(),
        }
    }
}

impl UserNames {
    /// The name for a platform user id string (a uid, or a SID on
    /// Windows); the id itself if it's unknown.
    pub fn name(&mut self, id: &str) -> String {
        if let Some(n) = self.cache.get(id) {
            return n.clone();
        }
        let Ok(uid) = id.parse::<sysinfo::Uid>() else {
            return field(id);
        };
        let mut found = self
            .users
            .get_user_by_id(&uid)
            .map(|u| u.name().to_string());
        if found.is_none() && self.refreshed.elapsed() > std::time::Duration::from_secs(60) {
            self.users.refresh();
            self.refreshed = std::time::Instant::now();
            found = self
                .users
                .get_user_by_id(&uid)
                .map(|u| u.name().to_string());
        }
        let name = field(&found.unwrap_or_else(|| id.to_string()));
        if self.cache.len() < 4096 {
            self.cache.insert(id.to_string(), name.clone());
        }
        name
    }
}

/// A process-start event from a native sensor.
pub fn process_event(info: samara_proto::v1::ProcessInfo) -> samara_proto::v1::Event {
    use samara_proto::v1::{Event, ProcessStart, Severity, event};
    Event {
        id: uuid::Uuid::new_v4().to_string(),
        timestamp_ms: samara_common::now_ms(),
        severity: Severity::Info as i32,
        kind: Some(event::Kind::ProcessStart(ProcessStart {
            process: Some(info),
        })),
    }
}

/// Hand an event to the uploader without ever blocking the sensor: when the
/// queue is full the event is dropped and counted. Returns false once the
/// agent is shutting down.
pub fn offer(sink: &EventSink, ev: samara_proto::v1::Event, dropped: &mut u64) -> bool {
    use tokio::sync::mpsc::error::TrySendError;
    match sink.try_send(ev) {
        Ok(()) => true,
        Err(TrySendError::Full(_)) => {
            *dropped += 1;
            if dropped.is_power_of_two() {
                warn!(
                    dropped = *dropped,
                    "event queue full; process events dropped"
                );
            }
            true
        }
        Err(TrySendError::Closed(_)) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use tokio::sync::mpsc;

    #[test]
    fn argv_is_bounded_and_cleaned() {
        let many: Vec<String> = (0..1_000).map(|i| format!("a{i}")).collect();
        assert_eq!(argv(&many).len(), MAX_ARGS);
        let huge = vec!["x".repeat(10_000); 50];
        let a = argv(&huge);
        assert!(a.iter().map(String::len).sum::<usize>() <= MAX_ARGV_BYTES);
        assert!(a.iter().all(|s| s.chars().count() <= MAX_FIELD));
        // Multi-byte text is cut on a character boundary.
        let wide = vec!["é".repeat(4_000); 10];
        let a = argv(&wide);
        assert!(a.iter().map(String::len).sum::<usize>() <= MAX_ARGV_BYTES);
        // ... including when the cut falls inside a character.
        let odd = std::iter::once("a".to_string()).chain(wide);
        let a = argv(odd);
        assert!(a.iter().map(String::len).sum::<usize>() <= MAX_ARGV_BYTES);
        assert!(a.len() > 5);
        // Control and invisible characters are stripped.
        let a = argv(["evil\u{1b}[2J\u{202e}txt.exe"]);
        assert!(
            !a[0].contains('\u{1b}') && !a[0].contains('\u{202e}'),
            "{a:?}"
        );
    }

    #[test]
    fn unknown_users_fall_back_to_the_id() {
        let mut n = UserNames::default();
        let name = n.name("4000000123");
        assert_eq!(name, "4000000123");
        assert!(!n.name("not a uid \u{1b}").contains('\u{1b}'));
    }

    #[test]
    fn a_full_queue_drops_rather_than_blocks() {
        let (tx, rx) = mpsc::channel(1);
        let mut dropped = 0;
        let ev = || process_event(Default::default());
        assert!(offer(&tx, ev(), &mut dropped));
        assert!(offer(&tx, ev(), &mut dropped));
        assert_eq!(dropped, 1);
        drop(rx);
        assert!(!offer(&tx, ev(), &mut dropped));
    }

    #[tokio::test(start_paused = true)]
    async fn unavailable_native_sensor_falls_back_to_polling_at_once() {
        let (tx, mut rx) = mpsc::channel(10);
        let status = SensorStatus::default();
        let calls = Arc::new(AtomicU32::new(0));
        let c = calls.clone();
        let task = tokio::spawn(supervise(
            tx,
            status.clone(),
            move |_, _| {
                c.fetch_add(1, Ordering::SeqCst);
                async { Stop::Unavailable("not elevated <b>\u{1b}".into()) }
            },
            Duration::from_secs(3600),
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let s = status.get();
        assert!(
            s.starts_with("polling (native sensor unavailable: not elevated"),
            "{s}"
        );
        assert!(!s.contains('\u{1b}'));
        task.abort();
        rx.close();
    }

    #[tokio::test(start_paused = true)]
    async fn failing_native_sensor_is_retried_then_abandoned() {
        let (tx, _rx) = mpsc::channel(10);
        let status = SensorStatus::default();
        let calls = Arc::new(AtomicU32::new(0));
        let c = calls.clone();
        let task = tokio::spawn(supervise(
            tx,
            status.clone(),
            move |_, _| {
                c.fetch_add(1, Ordering::SeqCst);
                async { Stop::Failed("exited".into()) }
            },
            Duration::from_secs(3600),
        ));
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(calls.load(Ordering::SeqCst), MAX_FAST_FAILURES);
        assert!(status.get().starts_with("polling"), "{}", status.get());
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_sensor_that_ran_for_a_while_is_restarted() {
        let (tx, _rx) = mpsc::channel(10);
        let status = SensorStatus::default();
        let calls = Arc::new(AtomicU32::new(0));
        let c = calls.clone();
        let task = tokio::spawn(supervise(
            tx,
            status.clone(),
            move |_, _| {
                let n = c.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n < 10 {
                        // Runs for longer than FAST_FAILURE each time.
                        tokio::time::sleep(FAST_FAILURE * 2).await;
                        Stop::Failed("died".into())
                    } else {
                        Stop::Shutdown
                    }
                }
            },
            Duration::from_secs(3600),
        ));
        task.await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 11);
        assert!(!status.get().starts_with("polling"));
    }
}
