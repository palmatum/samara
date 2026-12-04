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
//! - files are scanned one at a time, off the async threads.

use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use notify::event::{AccessKind, AccessMode, EventKind};
use notify::{RecursiveMode, Watcher};
use samara_proto::v1::{Event, Severity, event};
use tokio::sync::{mpsc, watch};
use tracing::{info, warn};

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

/// A volume to watch, and the channel files written to it leave by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    pub path: PathBuf,
    pub channel: &'static str,
}

/// Where the volumes to watch come from.
pub trait Discover: Send {
    fn roots(&mut self) -> impl Future<Output = Vec<Root>> + Send;
}

/// Removable drives, as the USB channel.
#[derive(Default)]
pub struct Removable(volumes::Cache);

impl Discover for Removable {
    async fn roots(&mut self) -> Vec<Root> {
        volumes::removable(&mut self.0)
            .await
            .into_iter()
            .map(|path| Root {
                path,
                channel: super::USB,
            })
            .collect()
    }
}

/// Names never scanned: the file systems' own bookkeeping, and lock and
/// metadata files that hold no document text.
fn ignored(root: &Path, path: &Path) -> bool {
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
    name.starts_with("._") || name.starts_with("~$") || name == ".DS_Store"
}

/// Watch what `discover` finds while the policy covers it, and report what
/// files written there contain. Returns when the agent shuts down.
pub async fn run(
    sink: EventSink,
    mut scanner: watch::Receiver<Arc<Scanner>>,
    mut discover: impl Discover,
) {
    let (tx, mut written) = mpsc::channel::<PathBuf>(MAX_PENDING);
    let mut watchers: HashMap<PathBuf, (notify::RecommendedWatcher, &'static str)> = HashMap::new();
    let mut pending: HashMap<PathBuf, Instant> = HashMap::new();
    let mut seen: HashMap<PathBuf, (u64, Option<SystemTime>)> = HashMap::new();
    let mut dropped: u64 = 0;
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut next_discover = Instant::now();
    loop {
        tokio::select! {
            p = written.recv() => {
                let Some(p) = p else { return };
                if !queue_file(&mut pending, p, Instant::now()) {
                    dropped += 1;
                }
            }
            changed = scanner.changed() => {
                if changed.is_err() {
                    return;
                }
                next_discover = Instant::now();
            }
            _ = tick.tick() => {
                if sink.is_closed() {
                    return;
                }
                let now = Instant::now();
                if now >= next_discover {
                    next_discover = now + DISCOVER_EVERY;
                    let current = scanner.borrow().clone();
                    let want: Vec<Root> = discover
                        .roots()
                        .await
                        .into_iter()
                        .filter(|r| current.covers(r.channel))
                        .collect();
                    watchers.retain(|path, _| {
                        let keep = want.iter().any(|r| &r.path == path);
                        if !keep {
                            info!(volume = %path.display(), "no longer watching for DLP");
                        }
                        keep
                    });
                    for r in want {
                        if watchers.contains_key(&r.path) {
                            continue;
                        }
                        match start(&r.path, tx.clone()) {
                            Ok(w) => {
                                info!(volume = %r.path.display(), channel = r.channel, "watching for DLP");
                                watchers.insert(r.path, (w, r.channel));
                            }
                            Err(e) => warn!(volume = %r.path.display(), "can't watch for DLP: {e}"),
                        }
                    }
                    if dropped > 0 {
                        warn!(files = dropped, "too many files written at once; some weren't scanned");
                        dropped = 0;
                    }
                }
                let due: Vec<PathBuf> = pending
                    .iter()
                    .filter(|(_, t)| now.duration_since(**t) >= QUIET)
                    .map(|(p, _)| p.clone())
                    .collect();
                for path in due {
                    pending.remove(&path);
                    let Some((root, channel)) = watchers
                        .iter()
                        .filter(|(r, _)| path.starts_with(r))
                        .max_by_key(|(r, _)| r.as_os_str().len())
                        .map(|(r, (_, c))| (r.clone(), *c))
                    else {
                        continue;
                    };
                    if ignored(&root, &path) {
                        continue;
                    }
                    let Ok(meta) = std::fs::symlink_metadata(&path) else {
                        continue;
                    };
                    if !meta.is_file() {
                        continue;
                    }
                    let key = (meta.len(), meta.modified().ok());
                    if seen.get(&path) == Some(&key) {
                        continue;
                    }
                    if seen.len() >= MAX_SEEN {
                        seen.clear();
                    }
                    seen.insert(path.clone(), key);
                    let current = scanner.borrow().clone();
                    let found = tokio::task::spawn_blocking(move || {
                        super::scan_file(&current, &root, &path, channel)
                    })
                    .await;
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
        }
    }
}

/// Note that `path` was written at `now`; false if it can't wait (too
/// many files are waiting already). A file already waiting waits longer.
fn queue_file(pending: &mut HashMap<PathBuf, Instant>, path: PathBuf, now: Instant) -> bool {
    if pending.len() >= MAX_PENDING && !pending.contains_key(&path) {
        return false;
    }
    pending.insert(path, now);
    true
}

/// A recursive watcher on `root` that passes on the paths written.
fn start(root: &Path, tx: mpsc::Sender<PathBuf>) -> notify::Result<notify::RecommendedWatcher> {
    let mut w = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
        let Ok(ev) = res else { return };
        let wrote = matches!(
            ev.kind,
            EventKind::Create(_)
                | EventKind::Modify(_)
                | EventKind::Access(AccessKind::Close(AccessMode::Write))
        );
        if wrote {
            for p in ev.paths {
                // Full: dropped here, before it costs anything.
                let _ = tx.try_send(p);
            }
        }
    })?;
    w.watch(root, RecursiveMode::Recursive)?;
    Ok(w)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waiting_files_are_bounded() {
        let mut pending = HashMap::new();
        let t0 = Instant::now();
        for i in 0..MAX_PENDING {
            assert!(queue_file(
                &mut pending,
                PathBuf::from(format!("/v/{i}")),
                t0
            ));
        }
        assert!(!queue_file(&mut pending, PathBuf::from("/v/more"), t0));
        assert_eq!(pending.len(), MAX_PENDING);
        // One already waiting is still noted, and waits from its last write.
        let t1 = t0 + Duration::from_secs(1);
        assert!(queue_file(&mut pending, PathBuf::from("/v/7"), t1));
        assert_eq!(pending[Path::new("/v/7")], t1);
    }

    #[test]
    fn bookkeeping_files_are_ignored() {
        let root = Path::new("/Volumes/STICK");
        for p in [
            "/Volumes/STICK/.Spotlight-V100/Store-V2/x",
            "/Volumes/STICK/.fseventsd/0001",
            "/Volumes/STICK/system volume information/IndexerVolumeGuid",
            "/Volumes/STICK/docs/._report.docx",
            "/Volumes/STICK/docs/~$report.docx",
            "/Volumes/STICK/.DS_Store",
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
    }
}
