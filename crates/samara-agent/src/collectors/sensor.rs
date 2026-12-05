// SPDX-License-Identifier: AGPL-3.0-or-later
//! The process sensor: the platform's native event source where there is
//! one, supervised, with the portable poller as the fallback.
//!
//! * Windows: ETW kernel process events ([`super::etw`]).
//! * macOS: Endpoint Security through Apple's `eslogger` ([`super::eslogger`]).
//! * Elsewhere, or when the native sensor can't run (not elevated, no Full
//!   Disk Access, ...): polling the process table ([`super::process`]),
//!   which misses short-lived processes.
//!
//! Which sensor is running, and why the native one isn't, is shown in the
//! agent's status readout.

use std::collections::HashMap;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU64, Ordering};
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
/// Appended to arguments that were cut short by those limits.
pub const TRUNCATED: &str = "[samara: truncated]";
/// Longest single string (path, user, signer) kept from a sensor.
pub const MAX_FIELD: usize = 4096;

/// How long the agent polls before trying the native sensor again (an
/// administrator may have granted what was missing, e.g. Full Disk Access).
const RETRY_NATIVE: Duration = Duration::from_secs(10 * 60);
/// Identical process starts (same parent, executable, arguments and user)
/// reported per [`REPEAT_WINDOW`]; further ones are counted, not sent, so a
/// loop can't fill the upload queue.
const MAX_REPEATS: u32 = 10;
const REPEAT_WINDOW: Duration = Duration::from_secs(10);
/// Most distinct process starts tracked per window for that.
const MAX_TRACKED: usize = 50_000;

/// What the sensor is doing, for the status readout, with the counts of
/// process starts it couldn't pass on.
#[derive(Clone, Default)]
pub struct SensorStatus {
    label: Arc<Mutex<String>>,
    dropped: Arc<AtomicU64>,
    repeats: Arc<AtomicU64>,
}

impl SensorStatus {
    pub fn set(&self, s: impl Into<String>) {
        *self.label.lock().unwrap_or_else(|e| e.into_inner()) = s.into();
    }

    pub fn label(&self) -> String {
        self.label.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The label, plus any losses since the agent started.
    pub fn get(&self) -> String {
        let mut s = self.label();
        let dropped = self.dropped.load(Ordering::Relaxed);
        let repeats = self.repeats.load(Ordering::Relaxed);
        if dropped > 0 {
            s.push_str(&format!("; {dropped} dropped (queue full)"));
        }
        if repeats > 0 {
            s.push_str(&format!("; {repeats} repeats not sent"));
        }
        s
    }

    pub fn count_dropped(&self) {
        let n = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
        if n.is_power_of_two() {
            warn!(dropped = n, "event queue full; process events dropped");
        }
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
    loop {
        let Some(reason) = run_native(&sink, &status, &native).await else {
            return;
        };
        let reason = samara_common::display_safe(&reason, 200);
        info!(reason, "process sensor: falling back to polling");
        status.set(format!("polling (native sensor unavailable: {reason})"));
        let polled = tokio::time::timeout(RETRY_NATIVE, super::process::run(sink.clone(), poll));
        if polled.await.is_ok() {
            return; // the poller only returns at shutdown
        }
    }
}

/// Run the native sensor, restarting it after failures. `None` at shutdown,
/// else why it should give way to polling.
async fn run_native<F, Fut>(sink: &EventSink, status: &SensorStatus, native: &F) -> Option<String>
where
    F: Fn(EventSink, SensorStatus) -> Fut,
    Fut: std::future::Future<Output = Stop>,
{
    let mut fast_failures = 0u32;
    loop {
        let started = Instant::now();
        match native(sink.clone(), status.clone()).await {
            Stop::Shutdown => return None,
            Stop::Unavailable(why) => return Some(why),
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
                    return Some(why);
                }
                status.set(format!("restarting native sensor ({why})"));
                tokio::time::sleep(Duration::from_secs(5) * fast_failures).await;
            }
        }
    }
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
    // Room is kept for the marker, so the result stays within the caps.
    let budget = MAX_ARGV_BYTES - TRUNCATED.len();
    let mut total = 0;
    let mut out = Vec::new();
    let mut cut = false;
    for a in args {
        let room = budget.saturating_sub(total);
        if out.len() == MAX_ARGS - 1 || room == 0 {
            cut = true;
            break;
        }
        let a = a.as_ref();
        let limit = room.min(MAX_FIELD);
        cut |= a.chars().count() > limit;
        let a = samara_common::display_safe(a, limit);
        // display_safe bounds characters; bound bytes too.
        let before = a.len();
        let a = truncate_bytes(a, room);
        cut |= a.len() < before;
        total += a.len();
        out.push(a);
    }
    // Make padding that pushes the rest of a command line past the caps
    // visible, rather than quietly showing a harmless prefix.
    if cut {
        out.push(TRUNCATED.into());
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

/// A sign-in event from a native sensor.
pub fn session_event(s: samara_proto::v1::SessionEvent) -> samara_proto::v1::Event {
    use samara_proto::v1::{Event, Severity, event};
    Event {
        id: uuid::Uuid::new_v4().to_string(),
        timestamp_ms: samara_common::now_ms(),
        severity: Severity::Info as i32,
        kind: Some(event::Kind::Session(s)),
    }
}

/// Hands a native sensor's process starts to the uploader without ever
/// blocking the sensor: when the queue is full a start is dropped and
/// counted. Rapid identical starts beyond [`MAX_REPEATS`] per
/// [`REPEAT_WINDOW`] are counted rather than sent, so one loop can't crowd
/// out everything else.
pub struct Emitter {
    sink: EventSink,
    status: SensorStatus,
    seen: HashMap<u64, u32>,
    window: std::time::Instant,
    hasher: std::collections::hash_map::RandomState,
}

impl Emitter {
    pub fn new(sink: EventSink, status: SensorStatus) -> Self {
        Self {
            sink,
            status,
            seen: HashMap::new(),
            window: std::time::Instant::now(),
            hasher: Default::default(),
        }
    }

    /// Pass on a process start; false once the agent is shutting down.
    pub fn emit(&mut self, info: samara_proto::v1::ProcessInfo) -> bool {
        if self.repeat((info.ppid, &info.executable, &info.argv, &info.user)) {
            return !self.is_closed();
        }
        self.send(info)
    }

    /// Whether a start with this identity has already been seen more than
    /// [`MAX_REPEATS`] times in the current window (then it's counted).
    pub fn repeat(&mut self, identity: impl std::hash::Hash) -> bool {
        if self.window.elapsed() >= REPEAT_WINDOW {
            self.seen.clear();
            self.window = std::time::Instant::now();
        }
        // Keyed with a per-run random seed, so collisions can't be planned.
        let key = self.hasher.hash_one(identity);
        if let Some(n) = self.seen.get_mut(&key) {
            *n = n.saturating_add(1);
            if *n > MAX_REPEATS {
                self.status.repeats.fetch_add(1, Ordering::Relaxed);
                return true;
            }
        } else if self.seen.len() < MAX_TRACKED {
            self.seen.insert(key, 1);
        }
        false
    }

    /// Pass on sign-in activity, with the same repeat check.
    pub fn emit_session(&mut self, s: samara_proto::v1::SessionEvent) -> bool {
        self.emit_session_at(s, None)
    }

    /// The same, for activity the system logged at `at` (ms): an event
    /// read late (after the device wakes from sleep, say) keeps the time it
    /// happened, not the time it was read. Never later than now.
    pub fn emit_session_at(&mut self, s: samara_proto::v1::SessionEvent, at: Option<i64>) -> bool {
        if self.repeat(("session", s.kind, &s.user, &s.method, &s.source, &s.detail)) {
            return !self.is_closed();
        }
        let mut ev = session_event(s);
        if let Some(at) = at {
            ev.timestamp_ms = at.clamp(0, ev.timestamp_ms);
        }
        self.send_event(ev)
    }

    /// Queue a process start without the repeat check.
    pub fn send(&mut self, info: samara_proto::v1::ProcessInfo) -> bool {
        self.send_event(process_event(info))
    }

    fn send_event(&mut self, ev: samara_proto::v1::Event) -> bool {
        match self.sink.try_send(ev) {
            Ok(()) => true,
            Err(super::Refused::Full) => {
                self.status.count_dropped();
                true
            }
            Err(super::Refused::Closed) => false,
        }
    }

    pub fn is_closed(&self) -> bool {
        self.sink.is_closed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;

    #[test]
    fn argv_is_bounded_and_cleaned() {
        let many: Vec<String> = (0..1_000).map(|i| format!("a{i}")).collect();
        let a = argv(&many);
        assert_eq!(a.len(), MAX_ARGS);
        assert_eq!(a.last().unwrap(), TRUNCATED);
        assert_eq!(a[MAX_ARGS - 2], format!("a{}", MAX_ARGS - 2));
        // Nothing cut, no marker.
        assert_eq!(argv(["ls", "-la"]), ["ls", "-la"]);
        let exact: Vec<String> = (0..MAX_ARGS - 1).map(|i| i.to_string()).collect();
        assert_eq!(argv(&exact), exact);
        let huge = vec!["x".repeat(10_000); 50];
        let a = argv(&huge);
        assert!(a.iter().map(String::len).sum::<usize>() <= MAX_ARGV_BYTES);
        assert!(a.iter().all(|s| s.chars().count() <= MAX_FIELD));
        assert_eq!(a.last().unwrap(), TRUNCATED);
        // One overlong argument is marked too.
        let a = argv(["cmd", &"y".repeat(MAX_FIELD + 1)]);
        assert_eq!(a.len(), 3);
        assert_eq!(a[2], TRUNCATED);
        let a = argv(["cmd", &"y".repeat(MAX_FIELD)]);
        assert_eq!(a.len(), 2);
        // Within the character limit but not the bytes left.
        let mut fits = vec!["x".repeat(MAX_FIELD); 7];
        fits.push("é".repeat(3_000));
        let a = argv(&fits);
        assert!(a.iter().map(String::len).sum::<usize>() <= MAX_ARGV_BYTES);
        assert_eq!(a.last().unwrap(), TRUNCATED);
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
        let (tx, rx) = crate::collectors::queue(1);
        let status = SensorStatus::default();
        status.set("ETW");
        let mut e = Emitter::new(tx, status.clone());
        let p = |pid| samara_proto::v1::ProcessInfo {
            pid,
            ..Default::default()
        };
        assert!(e.emit(p(1)));
        assert!(e.emit(p(2)));
        assert_eq!(status.get(), "ETW; 1 dropped (queue full)");
        drop(rx);
        assert!(!e.emit(p(3)));
    }

    #[test]
    fn rapid_identical_starts_are_counted_not_sent() {
        let (tx, mut rx) = crate::collectors::queue(1_000);
        let status = SensorStatus::default();
        let mut e = Emitter::new(tx, status.clone());
        let looped = |pid| samara_proto::v1::ProcessInfo {
            pid,
            ppid: 7,
            executable: "/usr/bin/true".into(),
            ..Default::default()
        };
        for pid in 0..500 {
            assert!(e.emit(looped(pid)));
        }
        // Something else in the middle of the loop still gets through.
        let mut other = looped(9_999);
        other.argv = vec!["payload".into()];
        assert!(e.emit(other));
        let mut sent = 0;
        let mut saw_other = false;
        while let Some(ev) = rx.try_recv() {
            sent += 1;
            if let Some(samara_proto::v1::event::Kind::ProcessStart(p)) = ev.kind {
                saw_other |= p.process.unwrap().pid == 9_999;
            }
        }
        assert_eq!(sent, MAX_REPEATS as usize + 1);
        assert!(saw_other);
        assert_eq!(
            status.get(),
            format!("; {} repeats not sent", 500 - MAX_REPEATS)
        );
    }

    #[test]
    fn repeated_sign_ins_are_capped_but_enough_get_through() {
        use samara_proto::v1::{SessionEvent, session_event::Kind};
        let (tx, mut rx) = crate::collectors::queue(1_000);
        let mut e = Emitter::new(tx, SensorStatus::default());
        let fail = |user: &str| SessionEvent {
            kind: Kind::LogonFailed as i32,
            user: user.into(),
            method: "ssh".into(),
            ..Default::default()
        };
        for _ in 0..200 {
            assert!(e.emit_session(fail("admin")));
        }
        assert!(e.emit_session(fail("root")));
        let mut users = vec![];
        while let Some(ev) = rx.try_recv() {
            let Some(samara_proto::v1::event::Kind::Session(s)) = ev.kind else {
                panic!("not a sign-in event");
            };
            users.push(s.user);
        }
        // A brute force still reaches the server's burst rule (5 in 10
        // minutes), without filling the queue.
        assert_eq!(
            users.iter().filter(|u| *u == "admin").count(),
            MAX_REPEATS as usize
        );
        assert_eq!(users.last().unwrap(), "root");
    }

    #[tokio::test(start_paused = true)]
    async fn unavailable_native_sensor_falls_back_to_polling_at_once() {
        let (tx, mut rx) = crate::collectors::queue(10);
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
        let (tx, _rx) = crate::collectors::queue(10);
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
    async fn the_native_sensor_is_tried_again_later() {
        let (tx, _rx) = crate::collectors::queue(10);
        let status = SensorStatus::default();
        let calls = Arc::new(AtomicU32::new(0));
        let c = calls.clone();
        let task = tokio::spawn(supervise(
            tx,
            status.clone(),
            move |_, status: SensorStatus| {
                let n = c.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        Stop::Unavailable("no Full Disk Access".into())
                    } else {
                        // Granted in the meantime.
                        status.set("native");
                        std::future::pending().await
                    }
                }
            },
            Duration::from_secs(3600),
        ));
        tokio::time::sleep(RETRY_NATIVE - Duration::from_secs(1)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(status.get().starts_with("polling"));
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(status.get(), "native");
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_sensor_that_ran_for_a_while_is_restarted() {
        let (tx, _rx) = crate::collectors::queue(10);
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
