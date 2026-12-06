// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Data loss prevention on the device: files leaving it through a channel
//! (removable drives first) are scanned against the organization's DLP
//! policy, and what matches is reported as a [`DlpViolation`].
//!
//! The agent runs privileged and the files are the user's (boundary B6,
//! B8), so a file is read only if it is a regular file inside the watched
//! volume, reached without following any link ([`open_inside`]), and only
//! up to [`MAX_READ`] bytes;
//! extraction has its own limits (`samara_dlp::extract`). Only masked
//! samples leave the device. Agents can't warn or block yet, so every
//! finding is reported as audited, and the server decides whether it
//! alerts (docs/dlp.md).

pub mod cloud;
pub mod mail;
pub mod print;
#[cfg(windows)]
mod spooler;
pub mod volumes;
pub mod watch;

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path};

use samara_dlp::{CustomDetector, Engine};
use samara_proto::v1::{Action, DlpMatch, DlpRule, DlpViolation, Policy};

/// Bytes read from one file; beyond that the finding says `truncated`.
pub const MAX_READ: u64 = 64 << 20;

/// Channel names, as in the policy (docs/dlp.md).
pub const USB: &str = "usb";
pub const CLOUD_SYNC: &str = "cloud_sync";
pub const PRINT: &str = "print";
pub const EMAIL: &str = "email";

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
    /// It resolves outside the folder being watched.
    Outside,
    /// Its content isn't on the device: a cloud-only placeholder, which
    /// reading would download.
    NotLocal,
    /// Gone, or unreadable.
    Unreadable,
}

/// Where a watched folder is, for reading files in it: `root` is the
/// folder, and `anchor` the directory above it that the agent trusts (no
/// user can replace it), from which paths are walked. For a removable
/// drive both are its mount point; for a cloud-sync folder in a home
/// directory the anchor is the directory holding the homes.
#[derive(Debug, Clone, Copy)]
pub struct Place<'a> {
    pub anchor: &'a Path,
    pub root: &'a Path,
}

impl<'a> Place<'a> {
    /// A folder walked from itself, like a drive's mount point.
    pub fn at(root: &'a Path) -> Self {
        Self { anchor: root, root }
    }
}

/// Scan the file at `path`, inside the watched folder, as data leaving
/// through `channel`.
pub fn scan_file(
    scanner: &Scanner,
    place: Place,
    path: &Path,
    channel: &str,
) -> Result<Vec<DlpViolation>, Skip> {
    let (file, size) = open_inside(place, path)?;
    scan_open(scanner, file, size, path, channel)
}

/// Scan an opened file of `size` bytes, named `path`.
pub fn scan_open(
    scanner: &Scanner,
    file: File,
    size: u64,
    path: &Path,
    channel: &str,
) -> Result<Vec<DlpViolation>, Skip> {
    let bytes = read_at_most(file, size)?;
    let cut = size > bytes.len() as u64;
    Ok(scan_bytes(scanner, &bytes, cut, size, path, channel))
}

/// Scan what was appended to a mailbox of `size` bytes, named `path`:
/// from `from`, or (when it is first seen) its last message. Up to
/// [`MAX_READ`] bytes; a finding's size is the bytes appended.
pub fn scan_appended(
    scanner: &Scanner,
    mut file: File,
    size: u64,
    from: Option<u64>,
    path: &Path,
    channel: &str,
) -> Result<Vec<DlpViolation>, Skip> {
    let start = from
        .unwrap_or_else(|| size.saturating_sub(MAX_READ))
        .min(size);
    file.seek(SeekFrom::Start(start))
        .map_err(|_| Skip::Unreadable)?;
    let mut bytes = read_at_most(file, size - start)?;
    let mut cut = size - start > bytes.len() as u64;
    if from.is_none() {
        let at = mail::last_message(&bytes);
        cut |= at == 0 && start > 0;
        bytes.drain(..at);
    }
    let appended = bytes.len() as u64;
    Ok(scan_bytes(scanner, &bytes, cut, appended, path, channel))
}

/// Scan `bytes` read from `path` (`cut` if there was more), a file of
/// `size` bytes.
fn scan_bytes(
    scanner: &Scanner,
    bytes: &[u8],
    cut: bool,
    size: u64,
    path: &Path,
    channel: &str,
) -> Vec<DlpViolation> {
    let text = samara_dlp::extract::text(bytes, samara_dlp::extract::Limits::default());
    let mut found = scanner.evaluate(channel, &text.text);
    for v in &mut found {
        v.resource = path.display().to_string();
        v.size = size;
        v.truncated = cut || text.truncated;
        v.skipped = text.skipped;
    }
    found
}

/// Up to [`MAX_READ`] bytes of `file`, expected to hold `size`.
fn read_at_most(file: File, size: u64) -> Result<Vec<u8>, Skip> {
    // The thread's policy, for this thread: the read may run on another
    // than the open did, and a file can be evicted in between.
    #[cfg(unix)]
    walk::do_not_download();
    let mut bytes = Vec::with_capacity(size.min(MAX_READ) as usize);
    file.take(MAX_READ)
        .read_to_end(&mut bytes)
        .map_err(|_| Skip::Unreadable)?;
    Ok(bytes)
}

/// Open `path` for reading, with its size, only if it is a regular file
/// inside the watched folder, reached without following a link anywhere
/// on the way, and with its content on the device.
///
/// The path is never resolved as a whole (that would follow links, and on
/// Windows a link to a network share would sign the device in to it). It
/// is walked from the place's anchor one name at a time instead, refusing
/// any name that is a link, so a directory swapped for a link between the
/// write and the scan can't lead the read elsewhere.
pub fn open_inside(place: Place, path: &Path) -> Result<(File, u64), Skip> {
    let to_root = place
        .root
        .strip_prefix(place.anchor)
        .map_err(|_| Skip::Outside)?;
    let rel = path.strip_prefix(place.root).map_err(|_| Skip::Outside)?;
    let mut names = vec![];
    for c in to_root.components().chain(rel.components()) {
        match c {
            Component::Normal(n) => names.push(n),
            _ => return Err(Skip::Outside),
        }
    }
    let depth = names.len() - rel.components().count();
    if depth == names.len() {
        return Err(Skip::NotAFile);
    }
    let Some((last, dirs)) = names.split_last() else {
        return Err(Skip::NotAFile);
    };
    let (file, bounds) = walk::open(place.anchor, dirs, last, depth)?;
    let size = checked(&file, bounds)?;
    Ok((file, size))
}

/// What an opened file must agree with, found on the walk (Unix): the
/// anchor's device, and the owner of the watched folder.
#[cfg_attr(windows, allow(dead_code))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct Bounds {
    device: u64,
    owner: u32,
}

/// The size of the opened `file` if it is a regular file with its content
/// on the device (and, on Unix, within `bounds`).
fn checked(file: &File, bounds: Option<Bounds>) -> Result<u64, Skip> {
    // What was opened, not what the path named a moment ago.
    let meta = file.metadata().map_err(|_| Skip::Unreadable)?;
    #[cfg(windows)]
    {
        let _ = bounds;
        let (attributes, tag) = walk::attributes(file).ok_or(Skip::Unreadable)?;
        if is_link(attributes, tag) || attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            return Err(Skip::NotAFile);
        }
        if attributes & NOT_LOCAL != 0 {
            return Err(Skip::NotLocal);
        }
        Ok(meta.len())
    }
    #[cfg(not(windows))]
    {
        if !meta.is_file() {
            return Err(Skip::NotAFile);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let Some(b) = bounds {
                // Something mounted inside the folder is another disk.
                if b.device != meta.dev() {
                    return Err(Skip::Outside);
                }
                // A second name for someone else's file. macOS lets anyone
                // link a file they can't read into their own folder (it has
                // no protected hardlinks), and the agent could read it.
                if meta.nlink() > 1 && meta.uid() != b.owner {
                    return Err(Skip::Outside);
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::macos::fs::MetadataExt;
            if meta.st_flags() & walk::SF_DATALESS != 0 {
                return Err(Skip::NotLocal);
            }
        }
        Ok(meta.len())
    }
}

/// Windows file attributes and reparse tags, kept here so the rules are
/// tested on every platform.
#[cfg_attr(not(windows), allow(dead_code))]
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
#[cfg_attr(not(windows), allow(dead_code))]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
/// Content not on the device (cloud placeholders): offline, recalled on
/// open, recalled on data access. Reading one would download it.
#[cfg_attr(not(windows), allow(dead_code))]
const NOT_LOCAL: u32 = 0x1000 | 0x0004_0000 | 0x0040_0000;

/// Whether a Windows reparse point redirects its name elsewhere: a
/// symbolic link, junction or mount point (a "name surrogate"). Cloud-sync
/// files and the like are reparse points too, but don't, and are read.
#[cfg_attr(not(windows), allow(dead_code))]
fn is_link(attributes: u32, tag: u32) -> bool {
    attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 && tag & 0x2000_0000 != 0
}

#[cfg(unix)]
mod walk {
    use std::ffi::{CString, OsStr};
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::Path;

    use super::{Bounds, Skip};

    /// Never follow a link; don't wait on a pipe or take a terminal.
    const FLAGS: i32 =
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;

    /// A file whose content is in the cloud only (`<sys/stat.h>`).
    #[cfg(target_os = "macos")]
    pub const SF_DATALESS: u32 = 0x4000_0000;

    /// Open `anchor/dirs.../last`, each name relative to the directory
    /// before it; with the anchor's device and the owner of the watched
    /// folder, `depth` names below the anchor.
    pub fn open(
        anchor: &Path,
        dirs: &[&OsStr],
        last: &OsStr,
        depth: usize,
    ) -> Result<(File, Option<Bounds>), Skip> {
        do_not_download();
        // The anchor was chosen by the agent, not named by the user.
        let top = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(anchor)
            .map_err(|_| Skip::Unreadable)?;
        let meta = top.metadata().map_err(|_| Skip::Unreadable)?;
        let device = meta.dev();
        let mut owner = meta.uid();
        let mut dir = OwnedFd::from(top);
        for (i, d) in dirs.iter().enumerate() {
            dir = at(&dir, d, FLAGS | libc::O_DIRECTORY).map_err(|e| match e.raw_os_error() {
                // A link (or a file) where a directory was.
                Some(libc::ELOOP | libc::ENOTDIR) => Skip::Outside,
                _ => Skip::Unreadable,
            })?;
            if i + 1 == depth {
                let f = File::from(dir);
                owner = f.metadata().map_err(|_| Skip::Unreadable)?.uid();
                dir = OwnedFd::from(f);
            }
        }
        let file = at(&dir, last, FLAGS).map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                Skip::NotAFile
            } else {
                Skip::Unreadable
            }
        })?;
        Ok((File::from(file), Some(Bounds { device, owner })))
    }

    pub(super) fn at(dir: &OwnedFd, name: &OsStr, flags: i32) -> io::Result<OwnedFd> {
        let name = CString::new(name.as_bytes())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        // SAFETY: `dir` is an open descriptor and `name` a NUL-terminated
        // string, both alive for the call.
        #[allow(unsafe_code)]
        let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just opened and nothing else owns it.
        #[allow(unsafe_code)]
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// On macOS, make this thread's reads of a cloud-only (dataless) file
    /// fail instead of downloading it.
    #[cfg(target_os = "macos")]
    pub fn do_not_download() {
        // <sys/resource.h>
        const IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES: libc::c_int = 3;
        const IOPOL_SCOPE_THREAD: libc::c_int = 1;
        const IOPOL_MATERIALIZE_DATALESS_FILES_OFF: libc::c_int = 1;
        // SAFETY: the declaration matches `<sys/resource.h>`; libSystem
        // exports it on every supported macOS.
        #[allow(unsafe_code)]
        unsafe extern "C" {
            fn setiopolicy_np(
                iotype: libc::c_int,
                scope: libc::c_int,
                policy: libc::c_int,
            ) -> libc::c_int;
        }
        // SAFETY: plain integer arguments; it only changes this thread's
        // I/O policy.
        #[allow(unsafe_code)]
        unsafe {
            setiopolicy_np(
                IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
                IOPOL_SCOPE_THREAD,
                IOPOL_MATERIALIZE_DATALESS_FILES_OFF,
            );
        }
    }

    #[cfg(not(target_os = "macos"))]
    pub fn do_not_download() {}
}

#[cfg(windows)]
mod walk {
    use std::ffi::{OsStr, OsString};
    use std::fs::File;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};

    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_TAG_INFO, FileAttributeTagInfo, GetFileInformationByHandleEx,
        GetFinalPathNameByHandleW,
    };

    use super::{FILE_ATTRIBUTE_DIRECTORY, Skip, is_link};
    /// The link itself, never its target.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    /// Lets a directory be opened.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const FILE_SHARE_READ: u32 = 0x1;
    const FILE_SHARE_WRITE: u32 = 0x2;
    const FILE_SHARE_DELETE: u32 = 0x4;

    /// Open `anchor\\dirs...\\last`. Each directory on the way is opened
    /// (as itself, if it is a link), refused if it is a link, and held open
    /// without sharing delete until the file is open: while held it can't
    /// be renamed, deleted or replaced, so the next name is looked up in
    /// the directory that was checked. The file must then really be inside
    /// the watched folder, `depth` names below the anchor.
    pub fn open(
        anchor: &Path,
        dirs: &[&OsStr],
        last: &OsStr,
        depth: usize,
    ) -> Result<(File, Option<super::Bounds>), Skip> {
        let mut held = vec![dir(anchor)?];
        let mut at = anchor.to_path_buf();
        for d in dirs {
            at.push(d);
            held.push(dir(&at)?);
        }
        at.push(last);
        let file = std::fs::OpenOptions::new()
            .read(true)
            // The user's own programs can still write or delete the file.
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            // Backup semantics: a directory opens too, and is then refused
            // as not a file.
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(&at)
            .map_err(|_| Skip::Unreadable)?;
        // And where it really is: inside the folder, whatever happened to
        // the directories on the way.
        match (final_path(&held[depth]), final_path(&file)) {
            (Some(r), Some(f)) if f.starts_with(&r) => {}
            (Some(_), Some(_)) => return Err(Skip::Outside),
            _ => return Err(Skip::Unreadable),
        }
        drop(held);
        Ok((file, None))
    }

    fn dir(p: &Path) -> Result<File, Skip> {
        let d = std::fs::OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(p)
            .map_err(|_| Skip::Unreadable)?;
        let (attributes, tag) = attributes(&d).ok_or(Skip::Unreadable)?;
        if is_link(attributes, tag) || attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Err(Skip::Outside);
        }
        Ok(d)
    }

    /// The open file's attributes and reparse tag.
    pub fn attributes(f: &File) -> Option<(u32, u32)> {
        let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
        // SAFETY: the handle is open while `f` lives; `info` is a live
        // value of the size given, for the class asked for.
        #[allow(unsafe_code)]
        let ok = unsafe {
            GetFileInformationByHandleEx(
                f.as_raw_handle(),
                FileAttributeTagInfo,
                (&mut info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
                size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        };
        (ok != 0).then_some((info.FileAttributes, info.ReparseTag))
    }

    /// The path Windows has for an open file, e.g. `\\\\?\\E:\\docs\\a.txt`.
    fn final_path(f: &File) -> Option<PathBuf> {
        let mut buf = vec![0u16; 512];
        loop {
            // SAFETY: the handle is open while `f` lives; `buf` has room for
            // `buf.len()` UTF-16 units. Flags 0: normalized, with the drive
            // letter.
            #[allow(unsafe_code)]
            let n = unsafe {
                GetFinalPathNameByHandleW(f.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, 0)
            } as usize;
            if n == 0 || n > 32_768 {
                return None;
            }
            if n < buf.len() {
                return Some(PathBuf::from(OsString::from_wide(&buf[..n])));
            }
            buf.resize(n + 1, 0);
        }
    }
}

#[cfg(test)]
mod tests;
