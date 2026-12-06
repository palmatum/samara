// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Watching volumes for files written to them, and scanning each once it
//! has been quiet for [`QUIET`].
//!
//! Volumes are looked for every [`DISCOVER_EVERY`], and watched only while
//! a policy rule covers their channel. Everything is bounded, so a user
//! writing files in a loop can slow scanning down but not grow the agent:
//! - at most [`MAX_PENDING`] files wait to be scanned; the rest are
//!   dropped and counted;
//! - a file is scanned again only when its size or modification time
//!   changes, remembered for [`MAX_SEEN`] files;
//! - files are scanned one at a time, off the async threads, by a worker
//!   of their own, so watching never waits on a scan;
//! - opening a file may take [`OPEN_LIMIT`] and reading and scanning it
//!   [`SCAN_LIMIT`]: past that the worker goes on to the next file (on
//!   Windows a user's oplock on a file they wrote holds up the open for as
//!   long as they like), and the file is reported unscanned. The open
//!   can't be stopped, so at most [`MAX_STUCK`] can still be waiting; while
//!   that many are, files aren't opened but reported unscanned.
//!
//! A file written but not scanned (too many at once, or the system's own
//! notice that it lost track) is a gap: the agent reports how many as a
//! finding with no matches and `unscanned` set, and the server alerts on
//! it, so a copy can't be hidden by flooding the volume unnoticed.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use notify::event::{AccessKind, AccessMode, EventKind};
use notify::{RecursiveMode, Watcher};
use samara_proto::v1::{Action, DlpViolation, Event, Severity, event};
use tokio::sync::{mpsc, watch};
use tracing::{info, warn};

use super::mail::{Mail, Message};
use super::print::Spool;
use super::{Scanner, volumes};
use crate::collectors::EventSink;

/// How long a file must go unwritten before it is scanned.
pub const QUIET: Duration = Duration::from_secs(2);
/// How often mounted volumes are looked for.
pub const DISCOVER_EVERY: Duration = Duration::from_secs(5);
/// Files waiting to be scanned.
pub const MAX_PENDING: usize = 10_000;
/// Files whose last scanned size and time are remembered.
pub const MAX_SEEN: usize = 100_000;
/// Files handed to the scan worker and not yet taken; the rest wait.
const SCAN_QUEUE: usize = 64;
/// How long opening a file to scan may take: an open takes milliseconds,
/// and every second it may wait is one a user can hold up the scanning
/// with each file whose open they make wait just short of it.
pub const OPEN_LIMIT: Duration = Duration::from_secs(2);
/// How long reading and scanning a file may take (64 MiB from a slow
/// drive, then extracting it).
pub const SCAN_LIMIT: Duration = Duration::from_secs(120);
/// Opens or scans past their limit, and still waiting, at most.
pub const MAX_STUCK: usize = 8;

/// A folder to watch, and the channel files written to it leave by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    pub path: PathBuf,
    /// The trusted directory paths into the folder are walked from (see
    /// [`super::Place`]).
    pub anchor: PathBuf,
    pub channel: &'static str,
    /// How long a file there must go unwritten before it is scanned.
    pub quiet: Duration,
    /// If it is a print spool, which (and so which files are jobs).
    pub spool: Spool,
    /// If it is a mail client's folder, which (and so which files are
    /// messages).
    pub mail: Mail,
}

impl Root {
    /// A folder walked from itself, like a drive's mount point.
    pub fn at(path: PathBuf, channel: &'static str) -> Self {
        Self {
            anchor: path.clone(),
            path,
            channel,
            quiet: QUIET,
            spool: Spool::None,
            mail: Mail::None,
        }
    }
}

/// Where the folders to watch come from.
pub trait Discover: Send {
    fn roots(&mut self) -> impl Future<Output = Vec<Root>> + Send;
}

/// Both sources' folders.
impl<A: Discover, B: Discover> Discover for (A, B) {
    async fn roots(&mut self) -> Vec<Root> {
        let mut all = self.0.roots().await;
        all.extend(self.1.roots().await);
        all
    }
}

/// Cloud-sync folders in users' homes, as the cloud-sync channel.
pub struct CloudSync {
    homes: Option<PathBuf>,
}

impl Default for CloudSync {
    fn default() -> Self {
        Self {
            homes: super::cloud::homes(),
        }
    }
}

impl Discover for CloudSync {
    async fn roots(&mut self) -> Vec<Root> {
        let Some(homes) = self.homes.clone() else {
            return vec![];
        };
        tokio::task::spawn_blocking(move || {
            super::cloud::folders(&homes)
                .into_iter()
                .map(|path| Root {
                    path,
                    anchor: homes.clone(),
                    channel: super::CLOUD_SYNC,
                    quiet: QUIET,
                    spool: Spool::None,
                    mail: Mail::None,
                })
                .collect()
        })
        .await
        .unwrap_or_default()
    }
}

/// Mail clients' sent folders in users' homes, as the email channel (see
/// [`super::mail`]).
pub struct SentMail {
    homes: Option<PathBuf>,
}

impl Default for SentMail {
    fn default() -> Self {
        Self {
            homes: super::cloud::homes(),
        }
    }
}

impl Discover for SentMail {
    async fn roots(&mut self) -> Vec<Root> {
        let Some(homes) = self.homes.clone() else {
            return vec![];
        };
        tokio::task::spawn_blocking(move || {
            super::mail::folders(&homes)
                .into_iter()
                .map(|(path, mail)| Root {
                    path,
                    anchor: homes.clone(),
                    channel: super::EMAIL,
                    quiet: QUIET,
                    spool: Spool::None,
                    mail,
                })
                .collect()
        })
        .await
        .unwrap_or_default()
    }
}

/// Removable drives, as the USB channel.
#[derive(Default)]
pub struct Removable(volumes::Cache);

impl Discover for Removable {
    async fn roots(&mut self) -> Vec<Root> {
        volumes::removable(&mut self.0)
            .await
            .into_iter()
            .map(|path| Root::at(path, super::USB))
            .collect()
    }
}

/// The print spool, as the print channel: CUPS on macOS, the spooler's
/// folder on Windows (see [`super::print`]).
#[derive(Default)]
pub struct Print;

impl Discover for Print {
    async fn roots(&mut self) -> Vec<Root> {
        #[cfg(target_os = "macos")]
        {
            let spool = PathBuf::from(super::print::SPOOL);
            if tokio::fs::metadata(&spool).await.is_ok_and(|m| m.is_dir()) {
                return vec![Root {
                    quiet: super::print::QUIET,
                    spool: Spool::Cups,
                    ..Root::at(spool, super::PRINT)
                }];
            }
        }
        #[cfg(windows)]
        {
            let spool = super::print::windows_spool();
            if tokio::fs::metadata(&spool).await.is_ok_and(|m| m.is_dir()) {
                return vec![Root {
                    spool: Spool::Windows,
                    ..Root::at(spool, super::PRINT)
                }];
            }
        }
        vec![]
    }
}

/// Names never scanned: the file systems' own bookkeeping, and lock and
/// metadata files that hold no document text. In the print spool, all but
/// the spooled documents.
fn ignored(root: &Root, path: &Path) -> bool {
    if root.spool != Spool::None {
        return root.spool.job_file(&root.path, path).is_none();
    }
    if root.mail != Mail::None {
        return super::mail::message(&root.path, root.mail, path).is_none();
    }
    let root = &root.path;
    let Ok(rel) = path.strip_prefix(root) else {
        return true;
    };
    let mut parts = rel.components().peekable();
    if let Some(first) = parts.peek() {
        let first = first.as_os_str().to_string_lossy();
        if [
            ".Spotlight-V100",
            ".fseventsd",
            ".Trashes",
            ".TemporaryItems",
            "System Volume Information",
            "$RECYCLE.BIN",
            // Sync clients' own caches and transfers in progress.
            ".dropbox.cache",
            ".tmp.drivedownload",
            ".tmp.driveupload",
        ]
        .iter()
        .any(|n| first.eq_ignore_ascii_case(n))
        {
            return true;
        }
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_default();
    name.starts_with("._")
        || name.starts_with("~$")
        || [".DS_Store", ".dropbox", "desktop.ini", "Icon\r"]
            .iter()
            .any(|n| name.eq_ignore_ascii_case(n))
}

/// Watch what `discover` finds while the policy covers it, and report what
/// files written there contain. Returns when the agent shuts down.
pub async fn run(sink: EventSink, scanner: watch::Receiver<Arc<Scanner>>, discover: impl Discover) {
    run_with(sink, scanner, discover, MAX_PENDING).await
}

/// [`run`], with at most `max_pending` files waiting (tests use fewer).
pub(super) async fn run_with(
    sink: EventSink,
    mut scanner: watch::Receiver<Arc<Scanner>>,
    mut discover: impl Discover,
    max_pending: usize,
) {
    let (tx, mut written) = mpsc::channel::<PathBuf>(max_pending);
    let (jobs, jobs_rx) = mpsc::channel::<Job>(SCAN_QUEUE);
    let worker = tokio::spawn(scan(sink.clone(), scanner.clone(), jobs_rx));
    let mut watchers: HashMap<PathBuf, Watched> = HashMap::new();
    let mut pending: HashMap<PathBuf, Instant> = HashMap::new();
    let mut held: HashMap<PathBuf, Held> = HashMap::new();
    // Holds being opened, off this loop: an open can be made to wait (an
    // oplock on a file the user planted), and nothing else may wait on it.
    let mut holding: HashSet<PathBuf> = HashSet::new();
    let (opened, mut holds) = mpsc::channel::<(PathBuf, Option<Held>)>(MAX_HOLDING);
    // Shadow files written after their job was held: (the job, the shadow
    // file's path, the file).
    let (shadowed, mut shadows) =
        mpsc::channel::<(PathBuf, PathBuf, Option<std::fs::File>)>(MAX_HOLDING);
    // Held jobs the spooler is being asked about again (see `ask_again`),
    // and its answers.
    let mut asking: HashSet<PathBuf> = HashSet::new();
    let (answered, mut answers) =
        mpsc::channel::<(PathBuf, Option<super::print::Job>)>(super::print::MAX_ASKING);
    // Jobs written again while being held or asked about: asked again
    // once that is done, as the spooler may list them by then.
    let mut again: HashSet<PathBuf> = HashSet::new();
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut next_discover = Instant::now();
    loop {
        tokio::select! {
            p = written.recv() => {
                let Some(p) = p else { break };
                let root = owner(&watchers, &p).map(|w| w.root.clone());
                let missed = owner(&watchers, &p).map(|w| w.missed.clone());
                // A Windows print job is opened at once: it may be gone by
                // the time it is quiet.
                let hold_it = root.as_ref().is_some_and(|root| {
                    root.spool == Spool::Windows
                        && !held.contains_key(&p)
                        && !holding.contains(&p)
                        && held.len() + holding.len() < MAX_HELD
                        && holding.len() < MAX_HOLDING
                        && !ignored(root, &p)
                });
                if !queue_file(&mut pending, p.clone(), Instant::now(), max_pending) {
                    if let Some(missed) = missed {
                        missed.fetch_add(1, Ordering::Relaxed);
                    }
                } else if hold_it && let Some(root) = root {
                    holding.insert(p.clone());
                    let opened = opened.clone();
                    tokio::task::spawn_blocking(move || {
                        let h = hold(&root, &p);
                        #[cfg(test)]
                        tests::hold_delay(&root.path);
                        let _ = opened.blocking_send((p, h));
                    });
                } else if let Some(root) = &root
                    && root.spool == Spool::Windows
                    && !holding.contains(&p)
                    && holding.len() < MAX_HOLDING
                    && let Some(job) = held
                        .iter()
                        .find(|(job, h)| h.shadow.is_none() && same_name(root.spool.job_file(&root.path, job), &p))
                        .map(|(job, _)| job.clone())
                {
                    // The shadow file of a job held before it was there.
                    holding.insert(p.clone());
                    open_shadow(root.clone(), job, p, shadowed.clone());
                } else if let Some(root) = &root
                    && root.spool == Spool::Windows
                    && (holding.contains(&p) || asking.contains(&p))
                {
                    // Bounded: only what is being held or asked about.
                    again.insert(p);
                } else if let Some(root) = &root
                    && let Some(h) = held.get_mut(&p)
                {
                    // Written again: the spooler may list it now.
                    ask_again(root, &p, h, &mut asking, &answered);
                }
            }
            Some((p, job)) = answers.recv() => {
                asking.remove(&p);
                let written = again.remove(&p);
                if let Some(h) = held.get_mut(&p)
                    && h.spooler.is_none()
                {
                    h.spooler = job;
                    if written && let Some(w) = owner(&watchers, &p) {
                        ask_again(&w.root, &p, h, &mut asking, &answered);
                    }
                }
            }
            Some((job, p, f)) = shadows.recv() => {
                holding.remove(&p);
                again.remove(&p);
                if let Some(h) = held.get_mut(&job)
                    && h.shadow.is_none()
                {
                    h.shadow = f;
                }
            }
            Some((p, h)) = holds.recv() => {
                holding.remove(&p);
                let written = again.remove(&p);
                // Kept only while the file still waits to be scanned.
                if let Some(h) = h
                    && pending.contains_key(&p)
                {
                    // Its shadow file, if written since the hold looked
                    // for it but before the hold was kept here (so not
                    // matched to it when written): opened now.
                    let late = if h.shadow.is_none() && holding.len() < MAX_HOLDING {
                        owner(&watchers, &p).and_then(|w| {
                            let want = w.root.spool.job_file(&w.root.path, &p);
                            let shadow = pending.keys().find(|q| same_name(want.clone(), q))?;
                            Some((w.root.clone(), shadow.clone()))
                        })
                    } else {
                        None
                    };
                    held.insert(p.clone(), h);
                    // Written while being held: the spooler may list it now.
                    if written
                        && let Some(w) = owner(&watchers, &p)
                        && let Some(h) = held.get_mut(&p)
                    {
                        ask_again(&w.root, &p, h, &mut asking, &answered);
                    }
                    if let Some((root, shadow)) = late
                        && holding.insert(shadow.clone())
                    {
                        open_shadow(root, p, shadow, shadowed.clone());
                    }
                }
            }
            changed = scanner.changed() => {
                if changed.is_err() {
                    break;
                }
                next_discover = Instant::now();
            }
            _ = tick.tick() => {
                if sink.is_closed() || worker.is_finished() {
                    break;
                }
                let now = Instant::now();
                if now >= next_discover {
                    next_discover = now + DISCOVER_EVERY;
                    let current = scanner.borrow().clone();
                    let want = wanted(discover.roots().await, &current);
                    // What went unscanned in folders about to be dropped is
                    // still reported.
                    for ev in gaps(&watchers) {
                        if sink.send(ev).await.is_err() {
                            return;
                        }
                    }
                    watchers.retain(|path, w| {
                        let keep = want.contains(&w.root);
                        if !keep {
                            info!(folder = %path.display(), "no longer watching for DLP");
                        }
                        keep
                    });
                    for r in want {
                        if watchers.contains_key(&r.path) {
                            continue;
                        }
                        let missed = Arc::new(AtomicU64::new(0));
                        match start(&r.path, tx.clone(), missed.clone()) {
                            Ok(watcher) => {
                                info!(folder = %r.path.display(), channel = r.channel, "watching for DLP");
                                watchers.insert(r.path.clone(), Watched { _watcher: watcher, root: r, missed });
                            }
                            Err(e) => warn!(folder = %r.path.display(), "can't watch for DLP: {e}"),
                        }
                    }
                }
                // Every file held open is one waiting to be scanned.
                held.retain(|p, _| pending.contains_key(p));
                // Jobs the spooler hasn't named yet, asked about again
                // while held (it may list a job only a moment after its
                // spool file is created). Not once due: a job due to be
                // scanned waits only for a question already out on it.
                for (p, h) in held.iter_mut() {
                    if asking.len() >= super::print::MAX_ASKING {
                        break;
                    }
                    if let Some(w) = owner(&watchers, p)
                        && pending
                            .get(p)
                            .is_some_and(|t| now.duration_since(*t) < w.root.quiet)
                    {
                        ask_again(&w.root, p, h, &mut asking, &answered);
                    }
                }
                let due: Vec<PathBuf> = pending
                    .iter()
                    .filter(|(p, t)| {
                        let quiet = owner(&watchers, p).map_or(QUIET, |w| w.root.quiet);
                        now.duration_since(**t) >= quiet
                    })
                    .map(|(p, _)| p.clone())
                    .collect();
                for path in due {
                    // Its answer is waited for: a second at most.
                    if asking.contains(&path) {
                        continue;
                    }
                    let Some((root, missed)) =
                        owner(&watchers, &path).map(|w| (w.root.clone(), w.missed.clone()))
                    else {
                        pending.remove(&path);
                        held.remove(&path);
                        continue;
                    };
                    if ignored(&root, &path) {
                        pending.remove(&path);
                        held.remove(&path);
                        continue;
                    }
                    let h = held.remove(&path);
                    match jobs.try_send(Job { root, path: path.clone(), held: h, missed }) {
                        Ok(()) => {
                            pending.remove(&path);
                        }
                        // The worker is busy: the rest wait for the next tick.
                        Err(mpsc::error::TrySendError::Full(job)) => {
                            if let Some(h) = job.held {
                                held.insert(path, h);
                            }
                            break;
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => return,
                    }
                }
            }
        }
    }
    worker.abort();
}

/// A folder being watched, and the files written there that weren't
/// scanned since last reported.
struct Watched {
    _watcher: notify::RecommendedWatcher,
    root: Root,
    missed: Arc<AtomicU64>,
}

/// The watched folder `path` is in (the innermost, if they nest).
fn owner<'a>(watchers: &'a HashMap<PathBuf, Watched>, path: &Path) -> Option<&'a Watched> {
    watchers
        .iter()
        .filter(|(r, _)| path.starts_with(r))
        .max_by_key(|(r, _)| r.as_os_str().len())
        .map(|(_, w)| w)
}

/// The volumes found that a policy rule covers: only those are watched.
fn wanted(found: Vec<Root>, scanner: &Scanner) -> Vec<Root> {
    found
        .into_iter()
        .filter(|r| scanner.covers(r.channel))
        .collect()
}

/// A file to scan, inside a watched folder.
struct Job {
    root: Root,
    path: PathBuf,
    /// Opened when first written (a Windows print job, which the spooler
    /// deletes once printed).
    held: Option<Held>,
    /// Where the folder counts files not scanned.
    missed: Arc<AtomicU64>,
}

/// Work off the scan worker that ran past its limit, or was never started.
struct Late;

/// Run `f` off the scan worker for at most `limit`, counted in `busy` until
/// it is done; `Late` if it took longer (it runs on, still counted: a
/// thread blocked in the system can't be stopped), or if [`MAX_STUCK`]
/// are running already (it isn't started). A panic in `f` is `Ok(None)`.
async fn bounded<T: Send + 'static>(
    busy: &Arc<AtomicUsize>,
    limit: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<Option<T>, Late> {
    struct Running(Arc<AtomicUsize>);
    impl Drop for Running {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    if busy.fetch_add(1, Ordering::SeqCst) >= MAX_STUCK {
        busy.fetch_sub(1, Ordering::SeqCst);
        return Err(Late);
    }
    let running = Running(busy.clone());
    let task = tokio::task::spawn_blocking(move || {
        let _running = running;
        f()
    });
    match tokio::time::timeout(limit, task).await {
        Ok(done) => Ok(done.ok()),
        Err(_) => Err(Late),
    }
}

/// A spool file opened when first written, and its shadow file (the job's
/// details) once there: read when the job is scanned, as they are then,
/// even if the spooler has deleted them. And what the spooler said of the
/// job while the file was being held, for when the shadow file can't be
/// read (the spooler often keeps it locked until it deletes it).
struct Held {
    file: std::fs::File,
    shadow: Option<std::fs::File>,
    spooler: Option<super::print::Job>,
    /// When the file was first seen written.
    seen: SystemTime,
    /// Questions asked of the spooler about it so far.
    asks: u32,
}

/// Questions the spooler is asked about one held job, at most, counting
/// the first: it may not list a job yet when its spool file is first
/// written.
pub const MAX_ASKS: u32 = 5;

/// Ask the spooler again about the held job `path`, off the watch loop,
/// if it hasn't named it, its shadow file isn't held, it has been asked
/// fewer than [`MAX_ASKS`] times, and fewer than
/// [`super::print::MAX_ASKING`] such questions are out; the answer is sent
/// back on `answered`. Matched as the first question was (the time it was
/// first seen written, the size it has now: see
/// [`super::print::match_job`]).
fn ask_again(
    root: &Root,
    path: &Path,
    h: &mut Held,
    asking: &mut HashSet<PathBuf>,
    answered: &mpsc::Sender<(PathBuf, Option<super::print::Job>)>,
) {
    if root.spool != Spool::Windows
        || h.spooler.is_some()
        || h.shadow.is_some()
        || h.asks >= MAX_ASKS
        || asking.len() >= super::print::MAX_ASKING
        || asking.contains(path)
    {
        return;
    }
    let Ok(file) = h.file.try_clone() else {
        return;
    };
    h.asks += 1;
    asking.insert(path.to_path_buf());
    let (spool, path, seen, answered) = (
        root.path.clone(),
        path.to_path_buf(),
        h.seen,
        answered.clone(),
    );
    tokio::task::spawn_blocking(move || {
        let job = super::print::ask_spooler(&spool, &path, &file, seen);
        let _ = answered.blocking_send((path, job));
    });
}

/// Whether `a` names `b`, but for the case of its file name (Windows
/// names are case-insensitive).
fn same_name(a: Option<PathBuf>, b: &Path) -> bool {
    a.is_some_and(|a| {
        a.parent() == b.parent()
            && a.file_name()
                .zip(b.file_name())
                .is_some_and(|(x, y)| x.eq_ignore_ascii_case(y))
    })
}

/// Open `shadow`, the shadow file of `job` (held), off the watch loop, and
/// send it back to be kept with the job.
fn open_shadow(
    root: Root,
    job: PathBuf,
    shadow: PathBuf,
    shadowed: mpsc::Sender<(PathBuf, PathBuf, Option<std::fs::File>)>,
) {
    tokio::task::spawn_blocking(move || {
        let place = super::Place {
            anchor: &root.anchor,
            root: &root.path,
        };
        let f = super::open_inside(place, &shadow).ok().map(|(f, _)| f);
        let _ = shadowed.blocking_send((job, shadow, f));
    });
}

/// Spool files held open at once, at most.
const MAX_HELD: usize = 256;
/// Spool files being opened at once, at most.
const MAX_HOLDING: usize = 8;

/// Open a spool file as soon as it is written (see [`Held`]).
fn hold(root: &Root, path: &Path) -> Option<Held> {
    let seen = SystemTime::now();
    let place = super::Place {
        anchor: &root.anchor,
        root: &root.path,
    };
    let (file, _) = super::open_inside(place, path).ok()?;
    if !super::print::single_name(&file) {
        return None;
    }
    // Asked first, while the job is still there: a fast one is gone in
    // less than a tenth of a second.
    let spooler = super::print::ask_spooler(&root.path, path, &file, seen);
    let shadow = root
        .spool
        .job_file(&root.path, path)
        .and_then(|d| super::open_inside(place, &d).ok())
        .map(|(f, _)| f);
    Some(Held {
        file,
        shadow,
        spooler,
        seen,
        asks: 1,
    })
}

/// Reports of the files written to watched folders and not scanned since
/// the last: one per channel, naming the folders.
fn gaps(watchers: &HashMap<PathBuf, Watched>) -> Vec<Event> {
    let mut by_channel: HashMap<&'static str, (u64, Vec<String>)> = HashMap::new();
    for (path, w) in watchers {
        let n = w.missed.swap(0, Ordering::Relaxed);
        if n > 0 {
            let e = by_channel.entry(w.root.channel).or_default();
            e.0 += n;
            e.1.push(path.display().to_string());
        }
    }
    let mut out = vec![];
    for (channel, (n, mut folders)) in by_channel {
        folders.sort();
        warn!(
            files = n,
            channel, "files written to watched folders weren't scanned"
        );
        out.push(Event {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp_ms: samara_common::now_ms(),
            severity: Severity::Medium as i32,
            kind: Some(event::Kind::DlpViolation(DlpViolation {
                channel: channel.to_string(),
                resource: folders.join(", "),
                action_taken: Action::Audit as i32,
                unscanned: n,
                ..Default::default()
            })),
        });
    }
    out
}

/// Scan the files handed over, each once per size and modification time,
/// and report what they contain.
async fn scan(
    sink: EventSink,
    scanner: watch::Receiver<Arc<Scanner>>,
    mut jobs: mpsc::Receiver<Job>,
) {
    let mut seen: HashMap<PathBuf, (u64, Option<SystemTime>)> = HashMap::new();
    // Mailboxes, and how much of each has been scanned.
    let mut tails: HashMap<PathBuf, u64> = HashMap::new();
    // Opens and scans running off this worker, including any past their
    // limit and still waiting.
    let busy = Arc::new(AtomicUsize::new(0));
    // A file not opened or scanned in time is reported unscanned, in the
    // folder's next gap report, and scanned when next written.
    let late = |path: &Path, missed: &AtomicU64| {
        warn!(file = %path.display(), "a file to scan took too long to open or read");
        missed.fetch_add(1, Ordering::Relaxed);
    };
    while let Some(Job {
        root,
        path,
        held,
        missed,
    }) = jobs.recv().await
    {
        let channel = root.channel;
        let p = path.clone();
        // Opened without following links (`open_inside`), or held open
        // since it was written (opened the same way); what's opened is
        // what's checked and scanned.
        let job_root = root.clone();
        let (held_file, held_shadow, held_spooler) = match held {
            Some(Held {
                file,
                shadow,
                spooler,
                ..
            }) => (Some(file), shadow, spooler),
            None => (None, None, None),
        };
        let opened = bounded(&busy, OPEN_LIMIT, move || {
            #[cfg(test)]
            tests::stuck_open(&p);
            let (file, size) = match held_file {
                Some(f) => {
                    let size = f.metadata().map_err(|_| super::Skip::Unreadable)?.len();
                    (f, size)
                }
                None => {
                    let place = super::Place {
                        anchor: &root.anchor,
                        root: &root.path,
                    };
                    let (f, size) = super::open_inside(place, &p)?;
                    if root.spool != Spool::None && !super::print::single_name(&f) {
                        return Err(super::Skip::Outside);
                    }
                    (f, size)
                }
            };
            let modified = file.metadata().ok().and_then(|m| m.modified().ok());
            Ok::<_, super::Skip>((file, size, modified))
        })
        .await;
        let (file, size, modified) = match opened {
            Ok(Some(Ok(opened))) => opened,
            Ok(_) => continue,
            Err(Late) => {
                late(&path, &missed);
                continue;
            }
        };
        let message = super::mail::message(&job_root.path, job_root.mail, &path);
        // A message file is written once: scanned once, whatever is
        // changed later (Apple Mail rewrites flags at a file's end). A
        // mailbox: what was appended since it was last scanned; nothing if
        // it shrank (compacted) or only changed in place (flags).
        let mut from = None;
        if message == Some(Message::Appended) {
            match tails.get(&path).copied() {
                Some(done) if size <= done => {
                    tails.insert(path.clone(), size);
                    continue;
                }
                done => from = done,
            }
            if tails.len() >= MAX_SEEN {
                tails.clear();
            }
            tails.insert(path.clone(), size);
        } else {
            let key = if message == Some(Message::Whole) {
                (0, None)
            } else {
                (size, modified)
            };
            if seen.get(&path) == Some(&key) {
                continue;
            }
            if seen.len() >= MAX_SEEN {
                seen.clear();
            }
            seen.insert(path.clone(), key);
        }
        let current = scanner.borrow().clone();
        let root = job_root;
        let scanned = path.clone();
        let found = bounded(&busy, SCAN_LIMIT, move || {
            let mut found = if message == Some(Message::Appended) {
                super::scan_appended(&current, file, size, from, &path, channel)?
            } else {
                super::scan_open(&current, file, size, &path, channel)?
            };
            // Sent mail is the home's owner's.
            if message.is_some()
                && let Some(user) = super::mail::owner(&root.anchor, &path)
            {
                for v in &mut found {
                    v.process = Some(samara_proto::v1::ProcessInfo {
                        user: user.clone(),
                        ..Default::default()
                    });
                }
            }
            // A print job is named from its details, not its spool file:
            // from the shadow file held, what the spooler said while the
            // job was held, or the shadow file opened now.
            if !found.is_empty()
                && let Some(details) = root.spool.job_file(&root.path, &path)
            {
                let place = super::Place {
                    anchor: &root.anchor,
                    root: &root.path,
                };
                let job = held_shadow
                    .and_then(|f| root.spool.job_from(&f))
                    .or(held_spooler)
                    .or_else(|| root.spool.job(place, &details))
                    .unwrap_or_default();
                for v in &mut found {
                    v.resource = job.describe();
                    v.process = Some(samara_proto::v1::ProcessInfo {
                        user: job.user.clone(),
                        ..Default::default()
                    });
                }
            }
            Ok::<_, super::Skip>(found)
        })
        .await;
        let found = match found {
            Ok(found) => found,
            Err(Late) => {
                // Not counted as scanned: scanned again when next written.
                if message == Some(Message::Appended) {
                    match from {
                        Some(done) => tails.insert(scanned.clone(), done),
                        None => tails.remove(&scanned),
                    };
                } else {
                    seen.remove(&scanned);
                }
                late(&scanned, &missed);
                continue;
            }
        };
        for v in found.into_iter().flatten().flatten() {
            let ev = Event {
                id: uuid::Uuid::new_v4().to_string(),
                timestamp_ms: samara_common::now_ms(),
                severity: Severity::Info as i32,
                kind: Some(event::Kind::DlpViolation(v)),
            };
            if sink.send(ev).await.is_err() {
                return;
            }
        }
    }
}

/// Note that `path` was written at `now`; false if it can't wait (too
/// many files are waiting already). A file already waiting waits longer.
fn queue_file(
    pending: &mut HashMap<PathBuf, Instant>,
    path: PathBuf,
    now: Instant,
    max: usize,
) -> bool {
    if pending.len() >= max && !pending.contains_key(&path) {
        return false;
    }
    pending.insert(path, now);
    true
}

/// A recursive watcher on `root` that passes on the paths written, and
/// counts in `missed` what it couldn't.
fn start(
    root: &Path,
    tx: mpsc::Sender<PathBuf>,
    missed: Arc<AtomicU64>,
) -> notify::Result<notify::RecommendedWatcher> {
    let mut w = notify::recommended_watcher(move |res| pass_on(res, &tx, &missed))?;
    w.watch(root, RecursiveMode::Recursive)?;
    Ok(w)
}

/// Pass on the paths a watcher event says were written; count in `missed`
/// what can't be (the queue is full, or the system lost track).
fn pass_on(res: notify::Result<notify::Event>, tx: &mpsc::Sender<PathBuf>, missed: &AtomicU64) {
    let ev = match res {
        Ok(ev) => ev,
        // The system lost track (its buffer overflowed, or similar).
        Err(_) => {
            missed.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };
    if ev.need_rescan() {
        missed.fetch_add(1, Ordering::Relaxed);
    }
    let wrote = matches!(
        ev.kind,
        EventKind::Create(_)
            | EventKind::Modify(_)
            | EventKind::Access(AccessKind::Close(AccessMode::Write))
    );
    if wrote {
        for p in ev.paths {
            // Full: dropped here, before it costs anything, and counted.
            if tx.try_send(p).is_err() {
                missed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// How long holds in a spool wait before they are kept, for tests that
    /// need a file written in between: (the spool, the wait).
    pub(in super::super) static HOLD_DELAY: std::sync::Mutex<Option<(PathBuf, Duration)>> =
        std::sync::Mutex::new(None);

    /// Files whose open waits until they are taken off this list (as an
    /// oplock holds up an open until its owner lets go), at most a minute;
    /// and how many wait now, and at most.
    pub(in super::super) static STUCK: std::sync::Mutex<Vec<PathBuf>> =
        std::sync::Mutex::new(vec![]);
    pub(in super::super) static STUCK_NOW: AtomicUsize = AtomicUsize::new(0);
    pub(in super::super) static STUCK_MOST: AtomicUsize = AtomicUsize::new(0);

    pub(super) fn stuck_open(path: &Path) {
        let stuck = || {
            STUCK
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .any(|p| p == path)
        };
        if !stuck() {
            return;
        }
        let now = STUCK_NOW.fetch_add(1, Ordering::SeqCst) + 1;
        STUCK_MOST.fetch_max(now, Ordering::SeqCst);
        let until = Instant::now() + Duration::from_secs(60);
        while stuck() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        STUCK_NOW.fetch_sub(1, Ordering::SeqCst);
    }

    pub(super) fn hold_delay(spool: &Path) {
        let delay = HOLD_DELAY.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some((s, d)) = delay
            && s == spool
        {
            std::thread::sleep(d);
        }
    }

    #[test]
    fn what_the_watcher_cannot_pass_on_is_counted() {
        use notify::event::{CreateKind, Flag};
        let (tx, mut rx) = mpsc::channel(1);
        let missed = AtomicU64::new(0);
        let created =
            |p: &str| notify::Event::new(EventKind::Create(CreateKind::File)).add_path(p.into());
        pass_on(Ok(created("/v/a")), &tx, &missed);
        assert_eq!(missed.load(Ordering::Relaxed), 0);
        // The queue is full.
        pass_on(Ok(created("/v/b")), &tx, &missed);
        assert_eq!(missed.load(Ordering::Relaxed), 1);
        assert_eq!(rx.try_recv().unwrap(), PathBuf::from("/v/a"));
        // The system lost track, or says to look again.
        pass_on(Err(notify::Error::generic("overflow")), &tx, &missed);
        pass_on(
            Ok(notify::Event::new(EventKind::Other).set_flag(Flag::Rescan)),
            &tx,
            &missed,
        );
        assert_eq!(missed.load(Ordering::Relaxed), 3);
        // Reads aren't writes.
        pass_on(
            Ok(notify::Event::new(EventKind::Access(AccessKind::Read)).add_path("/v/c".into())),
            &tx,
            &missed,
        );
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn sync_folders_are_walked_from_the_homes_as_cloud_sync() {
        let homes = std::env::temp_dir().join(format!("samara-cs-{}", uuid::Uuid::new_v4()));
        #[cfg(not(windows))]
        let folder = homes.join("alice").join("Dropbox");
        #[cfg(windows)]
        let folder = homes.join("alice").join("OneDrive");
        std::fs::create_dir_all(&folder).unwrap();
        let mut d = CloudSync {
            homes: Some(homes.clone()),
        };
        let roots = d.roots().await;
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].path, folder);
        // The walk starts above the home the user controls.
        assert_eq!(roots[0].anchor, homes);
        assert_eq!(roots[0].channel, super::super::CLOUD_SYNC);
        assert!(CloudSync { homes: None }.roots().await.is_empty());
        std::fs::remove_dir_all(&homes).unwrap();
    }

    #[test]
    fn gaps_are_reported_per_channel_naming_the_folders() {
        let watched = |path: &str, channel: &'static str, n: u64| {
            let w = Watched {
                _watcher: notify::recommended_watcher(|_| {}).unwrap(),
                root: Root::at(path.into(), channel),
                missed: Arc::new(AtomicU64::new(n)),
            };
            (PathBuf::from(path), w)
        };
        let watchers: HashMap<PathBuf, Watched> = [
            watched("/Volumes/B", "usb", 2),
            watched("/Volumes/A", "usb", 3),
            watched("/Volumes/C", "usb", 0),
            watched("/Users/a/Dropbox", "cloud_sync", 1),
        ]
        .into_iter()
        .collect();
        let mut got: Vec<(String, String, u64)> = gaps(&watchers)
            .into_iter()
            .map(|e| match e.kind {
                Some(event::Kind::DlpViolation(d)) => {
                    assert!(d.matches.is_empty());
                    (d.channel, d.resource, d.unscanned)
                }
                _ => unreachable!(),
            })
            .collect();
        got.sort();
        assert_eq!(
            got,
            [
                ("cloud_sync".into(), "/Users/a/Dropbox".into(), 1),
                ("usb".into(), "/Volumes/A, /Volumes/B".into(), 5),
            ]
        );
        // Reported once.
        assert!(gaps(&watchers).is_empty());
    }

    #[test]
    fn only_volumes_a_rule_covers_are_watched() {
        use samara_proto::v1::{DlpRule, Policy};
        let found = || {
            vec![
                Root::at("/Volumes/A".into(), "usb"),
                Root::at("/Users/a/Dropbox".into(), "cloud"),
            ]
        };
        let rule = |channels: &[&str]| Policy {
            dlp_rules: vec![DlpRule {
                id: "r".into(),
                detectors: vec!["us_ssn".into()],
                channels: channels.iter().map(|c| c.to_string()).collect(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let paths = |p: &Policy| -> Vec<PathBuf> {
            wanted(found(), &Scanner::new(p))
                .into_iter()
                .map(|r| r.path)
                .collect()
        };
        assert!(wanted(found(), &Scanner::default()).is_empty());
        assert_eq!(paths(&rule(&["usb"])), [PathBuf::from("/Volumes/A")]);
        assert_eq!(paths(&rule(&["email"])), Vec::<PathBuf>::new());
        assert_eq!(paths(&rule(&[])).len(), 2);
    }

    #[test]
    fn waiting_files_are_bounded() {
        let mut pending = HashMap::new();
        let t0 = Instant::now();
        for i in 0..MAX_PENDING {
            assert!(queue_file(
                &mut pending,
                PathBuf::from(format!("/v/{i}")),
                t0,
                MAX_PENDING
            ));
        }
        assert!(!queue_file(
            &mut pending,
            PathBuf::from("/v/more"),
            t0,
            MAX_PENDING
        ));
        assert_eq!(pending.len(), MAX_PENDING);
        // One already waiting is still noted, and waits from its last write.
        let t1 = t0 + Duration::from_secs(1);
        assert!(queue_file(
            &mut pending,
            PathBuf::from("/v/7"),
            t1,
            MAX_PENDING
        ));
        assert_eq!(pending[Path::new("/v/7")], t1);
    }

    #[test]
    fn bookkeeping_files_are_ignored() {
        let root = &Root::at("/Volumes/STICK".into(), "usb");
        for p in [
            "/Volumes/STICK/.Spotlight-V100/Store-V2/x",
            "/Volumes/STICK/.fseventsd/0001",
            "/Volumes/STICK/system volume information/IndexerVolumeGuid",
            "/Volumes/STICK/docs/._report.docx",
            "/Volumes/STICK/docs/~$report.docx",
            "/Volumes/STICK/.DS_Store",
            "/Volumes/STICK/.dropbox.cache/2026/x.txt",
            "/Volumes/STICK/.tmp.drivedownload/123",
            "/Volumes/STICK/docs/desktop.ini",
            "/Volumes/STICK/.dropbox",
            "/Users/alice/elsewhere.txt",
        ] {
            assert!(ignored(root, Path::new(p)), "{p}");
        }
        for p in [
            "/Volumes/STICK/report.docx",
            "/Volumes/STICK/docs/.Spotlight-V100/inside-a-folder.txt",
            "/Volumes/STICK/.hidden-but-mine.txt",
        ] {
            assert!(!ignored(root, Path::new(p)), "{p}");
        }
        // In the print spool, only documents are scanned: not the jobs'
        // attributes, nor what is in its folders.
        let spool = &Root {
            spool: Spool::Cups,
            ..Root::at("/var/spool/cups".into(), super::super::PRINT)
        };
        assert!(!ignored(spool, Path::new("/var/spool/cups/d00001-001")));
        for p in [
            "/var/spool/cups/c00001",
            "/var/spool/cups/tmp/d00001-001",
            "/var/spool/cups/cache/job.cache",
        ] {
            assert!(ignored(spool, Path::new(p)), "{p}");
        }
        // In the Windows spooler's folder, only spool files.
        let win = &Root {
            spool: Spool::Windows,
            ..Root::at("/spool".into(), super::super::PRINT)
        };
        for p in ["/spool/00012.SPL", "/spool/FP00001.SPL", "/spool/fp1.spl"] {
            assert!(!ignored(win, Path::new(p)), "{p}");
        }
        for p in [
            "/spool/00012.SHD",
            "/spool/x.SPL",
            "/spool/tmp/00012.SPL",
            "/spool/FP.SPL",
        ] {
            assert!(ignored(win, Path::new(p)), "{p}");
        }
    }
}
