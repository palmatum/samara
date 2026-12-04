// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Data loss prevention on the device: files leaving it through a channel
//! (removable drives first) are scanned against the organization's DLP
//! policy, and what matches is reported as a [`DlpViolation`].
//!
//! The agent runs privileged and the files are the user's (boundary B6,
//! B8), so a file is read only if it is a regular file inside the watched
//! volume, without following links, and only up to [`MAX_READ`] bytes;
//! extraction has its own limits (`samara_dlp::extract`). Only masked
//! samples leave the device. Agents can't warn or block yet, so every
//! finding is reported as audited, and the server decides whether it
//! alerts (docs/dlp.md).

pub mod volumes;
pub mod watch;

use std::fs::File;
use std::io::Read;
use std::path::Path;

use samara_dlp::{CustomDetector, Engine};
use samara_proto::v1::{Action, DlpMatch, DlpRule, DlpViolation, Policy};

/// Bytes read from one file; beyond that the finding says `truncated`.
pub const MAX_READ: u64 = 64 << 20;

/// Channel names, as in the policy (docs/dlp.md).
pub const USB: &str = "usb";

/// The organization's DLP policy, ready to scan with.
#[derive(Debug, Default)]
pub struct Scanner {
    engine: Engine,
    rules: Vec<DlpRule>,
}

impl Scanner {
    /// Built from the policy the server sent. The server validated it; a
    /// classifier that still doesn't compile here is left out, and so are
    /// rules' references to it.
    pub fn new(policy: &Policy) -> Self {
        let custom: Vec<CustomDetector> = policy
            .dlp_classifiers
            .iter()
            .filter_map(|c| CustomDetector::new(&c.id, &c.name, &c.pattern, c.secret).ok())
            .collect();
        let builtin = policy
            .dlp_rules
            .iter()
            .flat_map(|r| r.detectors.iter())
            .filter(|d| samara_dlp::detector(d).is_some())
            .map(String::as_str);
        let (engine, _) = Engine::new(builtin, custom);
        Self {
            engine,
            rules: policy.dlp_rules.clone(),
        }
    }

    /// Whether any rule looks at `channel`.
    pub fn covers(&self, channel: &str) -> bool {
        self.rules.iter().any(|r| applies(r, channel))
    }

    /// The violations in `text` on `channel`: one per rule whose
    /// classifiers matched at least `min_matches` times in all.
    pub fn evaluate(&self, channel: &str, text: &[u8]) -> Vec<DlpViolation> {
        if !self.covers(channel) || self.engine.is_empty() {
            return vec![];
        }
        let found = self.engine.scan(text);
        let mut out = vec![];
        for rule in self.rules.iter().filter(|r| applies(r, channel)) {
            let matches: Vec<DlpMatch> = found
                .iter()
                .filter(|f| rule.detectors.contains(&f.detector))
                .map(|f| DlpMatch {
                    rule_id: rule.id.clone(),
                    detector: f.detector.clone(),
                    count: f.count,
                    samples: f.samples.clone(),
                    capped: f.capped,
                    ..Default::default()
                })
                .collect();
            let total: u64 = matches.iter().map(|m| u64::from(m.count)).sum();
            if matches.is_empty() || total < u64::from(rule.min_matches.max(1)) {
                continue;
            }
            out.push(DlpViolation {
                channel: channel.to_string(),
                matches,
                action_taken: Action::Audit as i32,
                ..Default::default()
            });
        }
        out
    }
}

fn applies(rule: &DlpRule, channel: &str) -> bool {
    rule.channels.is_empty() || rule.channels.iter().any(|c| c == channel)
}

/// Why a file wasn't scanned.
#[derive(Debug, PartialEq, Eq)]
pub enum Skip {
    /// Not a regular file: a link, directory, pipe or device.
    NotAFile,
    /// It resolves outside the volume being watched.
    Outside,
    /// Gone, or unreadable.
    Unreadable,
}

/// Scan the file at `path`, inside the watched volume `root`, as data
/// leaving through `channel`.
pub fn scan_file(
    scanner: &Scanner,
    root: &Path,
    path: &Path,
    channel: &str,
) -> Result<Vec<DlpViolation>, Skip> {
    let file = open_inside(root, path)?;
    let size = file.metadata().map_err(|_| Skip::Unreadable)?.len();
    let mut bytes = Vec::with_capacity(size.min(MAX_READ) as usize);
    file.take(MAX_READ)
        .read_to_end(&mut bytes)
        .map_err(|_| Skip::Unreadable)?;
    let cut = size > bytes.len() as u64;
    let text = samara_dlp::extract::text(&bytes, samara_dlp::extract::Limits::default());
    let mut found = scanner.evaluate(channel, &text.text);
    for v in &mut found {
        v.resource = path.display().to_string();
        v.size = size;
        v.truncated = cut || text.truncated;
        v.skipped = text.skipped;
    }
    Ok(found)
}

/// Open `path` for reading only if it is a regular file whose real
/// location is inside `root`, without following a link at the end of the
/// path, and without blocking on a pipe.
fn open_inside(root: &Path, path: &Path) -> Result<File, Skip> {
    // A link anywhere in the path could lead out of the volume.
    let real = path.canonicalize().map_err(|_| Skip::Unreadable)?;
    let root = root.canonicalize().map_err(|_| Skip::Unreadable)?;
    if !real.starts_with(&root) {
        return Err(Skip::Outside);
    }
    #[cfg(unix)]
    let device = {
        use std::os::unix::fs::MetadataExt;
        Some(
            std::fs::metadata(&root)
                .map_err(|_| Skip::Unreadable)?
                .dev(),
        )
    };
    #[cfg(not(unix))]
    let device = None;
    open_checked(&real, device)
}

/// Open `real` if it is a regular file, and (on Unix) on `device`.
fn open_checked(real: &Path, device: Option<u64>) -> Result<File, Skip> {
    let file = open_no_follow(real)?;
    // What was opened, not what the path named a moment ago.
    let meta = file.metadata().map_err(|_| Skip::Unreadable)?;
    if !meta.is_file() {
        return Err(Skip::NotAFile);
    }
    // And on the volume itself: a directory swapped for a link after the
    // check above can't lead the read to another disk.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if device.is_some_and(|d| d != meta.dev()) {
            return Err(Skip::Outside);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let _ = device;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(Skip::NotAFile);
        }
    }
    Ok(file)
}

#[cfg(unix)]
fn open_no_follow(path: &Path) -> Result<File, Skip> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        // A link is refused (ELOOP); a pipe opens without waiting for a
        // writer, and is then refused as not a file.
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                Skip::NotAFile
            } else {
                Skip::Unreadable
            }
        })
}

#[cfg(windows)]
fn open_no_follow(path: &Path) -> Result<File, Skip> {
    use std::os::windows::fs::OpenOptionsExt;
    // The link itself, not its target; and sharing everything, so the
    // user's own program isn't blocked from writing or deleting the file.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_ALL)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| Skip::Unreadable)
}

#[cfg(test)]
mod tests;
