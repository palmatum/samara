// SPDX-License-Identifier: AGPL-3.0-or-later
//! The browser's DLP channels (`browser_upload`, `browser_paste`): what the
//! extension sees uploaded or pasted reaches the service, which scans it
//! against the organization's DLP policy and reports what matches.
//!
//! The extension hands the content to `samara-browser-host`, which runs as
//! the signed-in user and forwards it here over a local endpoint: a Unix
//! socket in the service's data directory on macOS, a named pipe on
//! Windows. The scanning happens in the service, because the policy can
//! hold secret classifiers that no user may read.
//!
//! The endpoint takes input from any local user (boundary B6):
//!
//! * every message is size-bounded ([`MAX_HEADER`], [`MAX_DATA`]), has a
//!   deadline, and is validated before it is scanned; only
//!   [`MAX_CONNECTIONS`] are served at once;
//! * the answer never says whether anything matched, and is sent before
//!   the scan: otherwise a user could probe a secret classifier;
//! * findings name the user the operating system says connected, not one
//!   the message claims, and the page's origin, never its path or query;
//! * the host checks that the endpoint is the service's before sending
//!   anything (root-owned socket; on Windows a pipe owned by SYSTEM, opened
//!   at identification level so the server can't act as the user).
//!
//! A user can still submit content that never went near a browser, which
//! is a false finding in their own name (spoofing is out of scope for now,
//! see docs/security/boundaries.md).

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use samara_common::display_safe;
use samara_proto::v1::{DlpViolation, Event, ProcessInfo, Severity, event};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tracing::warn;

use crate::collectors::EventSink;
use crate::dlp::Scanner;

pub const UPLOAD: &str = "browser_upload";
pub const PASTE: &str = "browser_paste";
/// The channels the extension reports, as in the policy (docs/dlp.md).
pub const CHANNELS: [&str; 2] = [UPLOAD, PASTE];

/// Largest content scanned from one upload or paste. The extension sends
/// at most this much, and says how big the whole was.
pub const MAX_DATA: usize = 16 << 20;
/// Largest message header.
pub const MAX_HEADER: usize = 4096;
/// Longest page URL and file name taken.
pub const MAX_URL: usize = 2048;
pub const MAX_NAME: usize = 255;
/// Connections served at once; more wait in the listener's backlog or are
/// closed.
pub const MAX_CONNECTIONS: usize = 4;
/// Time for a whole message to arrive.
const DEADLINE: Duration = Duration::from_secs(30);

/// The socket's name in the data directory (macOS).
pub const SOCKET: &str = "browser.sock";
/// The named pipe (Windows).
pub const PIPE: &str = r"\\.\pipe\samara-browser";

/// What was uploaded or pasted, ahead of its bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub channel: String,
    /// The page it went to.
    pub url: String,
    /// The file's name, for an upload.
    #[serde(default)]
    pub name: String,
    /// Size of the whole, which may be more than was sent.
    pub size: u64,
    /// Bytes that follow.
    pub len: u64,
}

/// The service's answer. It never says whether anything matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Answer {
    /// Taken for scanning.
    Taken = 1,
    /// No DLP rule looks at this channel: nothing was kept.
    NotCovered = 2,
    /// Malformed or over a limit.
    Refused = 3,
}

impl Answer {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Taken),
            2 => Some(Self::NotCovered),
            3 => Some(Self::Refused),
            _ => None,
        }
    }
}

/// A message: the header's length (32-bit, little-endian), the header as
/// JSON, then the content.
pub fn encode(h: &Header, data: &[u8]) -> Result<Vec<u8>> {
    let header = serde_json::to_vec(h)?;
    anyhow::ensure!(header.len() <= MAX_HEADER, "header over the size limit");
    anyhow::ensure!(data.len() <= MAX_DATA, "content over the size limit");
    anyhow::ensure!(h.len == data.len() as u64, "length doesn't match");
    let mut out = Vec::with_capacity(4 + header.len() + data.len());
    out.extend_from_slice(&(header.len() as u32).to_le_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    Ok(out)
}

/// Why a message was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum Bad {
    /// Over a limit, or not a header: the stream can't be read further.
    Frame(String),
    /// Read in full but invalid.
    Header(String),
}

/// The next message, or None at a clean end of the stream.
pub async fn read_message<R: AsyncRead + Unpin>(
    r: &mut R,
) -> std::io::Result<Option<Result<(Header, Vec<u8>), Bad>>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_HEADER {
        return Ok(Some(Err(Bad::Frame(format!(
            "header of {len} bytes is over the limit"
        )))));
    }
    let mut header = vec![0u8; len];
    r.read_exact(&mut header).await?;
    let h: Header = match serde_json::from_slice(&header) {
        Ok(h) => h,
        Err(_) => return Ok(Some(Err(Bad::Frame("not a header".into())))),
    };
    if h.len > MAX_DATA as u64 {
        return Ok(Some(Err(Bad::Frame(format!(
            "content of {} bytes is over the limit",
            h.len
        )))));
    }
    let mut data = vec![0u8; h.len as usize];
    r.read_exact(&mut data).await?;
    Ok(Some(check(&h).map(|()| (h, data)).map_err(Bad::Header)))
}

/// A header's fields are within bounds.
pub fn check(h: &Header) -> Result<(), String> {
    if !CHANNELS.contains(&h.channel.as_str()) {
        return Err("unknown channel".into());
    }
    if h.url.len() > MAX_URL || h.name.len() > MAX_NAME {
        return Err("URL or name too long".into());
    }
    if h.channel == PASTE && !h.name.is_empty() {
        return Err("a paste has no file name".into());
    }
    if h.size < h.len {
        return Err("size is less than what was sent".into());
    }
    Ok(())
}

/// The page's origin, which is all a finding says about where content
/// went: a path or query can hold tokens.
pub fn origin(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(u) if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() => {
            u.origin().ascii_serialization()
        }
        _ => "a page".into(),
    }
}

/// What a message's content matched, as events, attributed to `user`.
pub fn findings(scanner: &Scanner, h: &Header, data: &[u8], user: &str) -> Vec<Event> {
    let (text, cut, skipped) = if h.channel == UPLOAD {
        let x = samara_dlp::extract::text(data, samara_dlp::extract::Limits::default());
        (x.text, x.truncated, x.skipped)
    } else {
        (std::borrow::Cow::Borrowed(data), false, 0)
    };
    let to = origin(&h.url);
    let resource = if h.channel == UPLOAD {
        format!("{} uploaded to {to}", display_safe(&h.name, MAX_NAME))
    } else {
        format!("pasted into {to}")
    };
    scanner
        .evaluate(&h.channel, &text)
        .into_iter()
        .map(|v| Event {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp_ms: samara_common::now_ms(),
            severity: Severity::Info as i32,
            kind: Some(event::Kind::DlpViolation(DlpViolation {
                resource: resource.clone(),
                size: h.size,
                truncated: h.size > h.len || cut,
                skipped,
                process: Some(ProcessInfo {
                    user: user.to_string(),
                    ..Default::default()
                }),
                ..v
            })),
        })
        .collect()
}

/// Content waiting to be scanned, with the scanner in force when it came.
pub struct Job {
    header: Header,
    data: Vec<u8>,
    user: String,
    scanner: Arc<Scanner>,
}

/// How many messages wait to be scanned, besides the one being scanned.
pub const QUEUE: usize = 2;

/// Scan what the connections hand over, one at a time, until every
/// connection's sender is gone. Findings that don't fit in the DLP lane
/// are dropped and logged: waiting for room would let a connection see,
/// in when its answer comes, whether content matched.
pub async fn scan_jobs(mut jobs: mpsc::Receiver<Job>, sink: EventSink) {
    while let Some(j) = jobs.recv().await {
        let found =
            tokio::task::spawn_blocking(move || findings(&j.scanner, &j.header, &j.data, &j.user))
                .await
                .unwrap_or_default();
        let mut dropped = 0;
        for ev in found {
            match sink.try_send(ev) {
                Ok(()) => {}
                Err(crate::collectors::Refused::Full) => dropped += 1,
                Err(crate::collectors::Refused::Closed) => return,
            }
        }
        if dropped > 0 {
            warn!("{dropped} browser DLP findings dropped: the queue is full");
        }
    }
}

/// Serve one message from `user`, then close. The answer goes out before
/// anything is scanned, and the connection doesn't wait for the scan, so
/// nothing it sees depends on what matched.
pub async fn serve_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    user: String,
    scanner: watch::Receiver<Arc<Scanner>>,
    jobs: mpsc::Sender<Job>,
) {
    let msg = match tokio::time::timeout(DEADLINE, read_message(&mut stream)).await {
        Ok(Ok(Some(m))) => m,
        // Closed, cut off, or too slow.
        Ok(Ok(None)) | Ok(Err(_)) | Err(_) => return,
    };
    let (header, data) = match msg {
        Ok(m) => m,
        Err(Bad::Frame(why) | Bad::Header(why)) => {
            warn!(user = %display_safe(&user, 64), "browser DLP message refused: {why}");
            let _ = stream.write_all(&[Answer::Refused as u8]).await;
            return;
        }
    };
    let scanner = scanner.borrow().clone();
    if !scanner.covers(&header.channel) {
        let _ = stream.write_all(&[Answer::NotCovered as u8]).await;
        return;
    }
    let _ = stream.write_all(&[Answer::Taken as u8]).await;
    let _ = stream.shutdown().await;
    drop(stream);
    let _ = jobs
        .send(Job {
            header,
            data,
            user,
            scanner,
        })
        .await;
}

/// A user's name from the system, or their id if it has none.
fn user_name(uid: &sysinfo::Uid) -> String {
    let users = sysinfo::Users::new_with_refreshed_list();
    users
        .get_user_by_id(uid)
        .map(|u| u.name().to_string())
        .unwrap_or_else(|| uid.to_string())
}

// ---------------------------------------------------------------------
// macOS (and other Unix, for tests): a socket in the data directory.

/// Listen on the socket at `path` and serve connections until the
/// listener can't be set up. The directory must be `owner`'s (root) and
/// writable by no one else, so nobody can swap the socket for a link
/// between binding and setting its mode.
#[cfg(unix)]
pub async fn run_socket(
    path: std::path::PathBuf,
    owner: u32,
    sink: EventSink,
    scanner: watch::Receiver<Arc<Scanner>>,
) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    let dir = path.parent().context("the socket has no directory")?;
    let d =
        std::fs::symlink_metadata(dir).with_context(|| format!("checking {}", dir.display()))?;
    anyhow::ensure!(
        d.is_dir() && d.uid() == owner && d.permissions().mode() & 0o022 == 0,
        "{} isn't the service's alone",
        dir.display()
    );
    // A socket left from before is replaced; anything else is left alone.
    match std::fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_socket() => std::fs::remove_file(&path)
            .with_context(|| format!("removing the old {}", path.display()))?,
        Ok(_) => anyhow::bail!("{} is there and isn't a socket", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("checking {}", path.display())),
    }
    let listener = tokio::net::UnixListener::bind(&path)
        .with_context(|| format!("listening on {}", path.display()))?;
    // Every user's browser host connects.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))?;
    let (jobs, queue) = mpsc::channel(QUEUE);
    tokio::spawn(scan_jobs(queue, sink));
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        let stream = match listener.accept().await {
            Ok((s, _)) => s,
            Err(e) => {
                // Out of descriptors, or a client gone before it was
                // accepted: keep listening.
                warn!("browser DLP endpoint: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue; // Busy: closed.
        };
        let Ok(cred) = stream.peer_cred() else {
            continue;
        };
        let uid = cred.uid();
        let (scanner, jobs) = (scanner.clone(), jobs.clone());
        tokio::spawn(async move {
            let user = tokio::task::spawn_blocking(move || match uid.to_string().parse() {
                Ok(u) => user_name(&u),
                Err(_) => uid.to_string(),
            })
            .await
            .unwrap_or_else(|_| uid.to_string());
            serve_connection(stream, user, scanner, jobs).await;
            drop(slot);
        });
    }
}

/// Send a message to the service's socket at `path`, if it is the
/// service's: a socket owned by `owner` (root). The caller has checked the
/// directory (`Store::check_display_source`).
#[cfg(unix)]
pub fn submit_socket(path: &std::path::Path, owner: u32, msg: &[u8]) -> Result<Answer> {
    submit_socket_within(path, owner, msg, DEADLINE)
}

#[cfg(unix)]
fn submit_socket_within(
    path: &std::path::Path,
    owner: u32,
    msg: &[u8],
    wait: Duration,
) -> Result<Answer> {
    use std::io::{Read, Write};
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let m = std::fs::symlink_metadata(path).context("the agent isn't listening")?;
    anyhow::ensure!(
        m.file_type().is_socket() && m.uid() == owner,
        "{} isn't the agent's",
        path.display()
    );
    let mut s = std::os::unix::net::UnixStream::connect(path).context("connecting to the agent")?;
    s.set_write_timeout(Some(wait))?;
    s.set_read_timeout(Some(wait))?;
    s.write_all(msg)?;
    let mut b = [0u8; 1];
    s.read_exact(&mut b).context("reading the agent's answer")?;
    Answer::from_byte(b[0]).context("an answer the host doesn't know")
}

// ---------------------------------------------------------------------
// Windows: a named pipe any signed-in user can open, but only the service
// can serve.

/// Who may use the pipe: SYSTEM and administrators fully; authenticated
/// users only read, write and attributes (0x12008b: FILE_GENERIC_READ |
/// FILE_WRITE_DATA). Not FILE_APPEND_DATA, which for a pipe is
/// FILE_CREATE_PIPE_INSTANCE: a user who could create an instance could
/// answer other users' hosts. Owned by SYSTEM, which hosts check: a user
/// can't make SYSTEM the owner of a pipe they create.
#[cfg(windows)]
const PIPE_SDDL: &str = "O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12008b;;;AU)";

/// What the host asks for when it opens the pipe: FILE_READ_DATA |
/// FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL (to read the
/// owner) | SYNCHRONIZE, within the DACL above.
#[cfg(windows)]
pub const PIPE_ACCESS: u32 = 0x0012_0083;

#[cfg(windows)]
fn create_pipe(first: bool) -> Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    create_pipe_as(PIPE, PIPE_SDDL, first)
}

#[cfg(windows)]
fn create_pipe_as(
    name: &str,
    sddl: &str,
    first: bool,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    let sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
    let mut sd = std::ptr::null_mut();
    // SAFETY: `sddl` is a NUL-terminated UTF-16 string that outlives the
    // call; `sd` receives a LocalAlloc'd descriptor, freed below.
    #[allow(unsafe_code)]
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    anyhow::ensure!(
        ok != 0,
        "the pipe's security descriptor: {}",
        std::io::Error::last_os_error()
    );
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let mut opts = tokio::net::windows::named_pipe::ServerOptions::new();
    opts.first_pipe_instance(first)
        .reject_remote_clients(true)
        .max_instances(MAX_CONNECTIONS + 2);
    // SAFETY: `sa` is a valid SECURITY_ATTRIBUTES whose descriptor is
    // alive for the call (CreateNamedPipeW copies it).
    #[allow(unsafe_code)]
    let r = unsafe {
        opts.create_with_security_attributes_raw(name, (&mut sa as *mut SECURITY_ATTRIBUTES).cast())
    };
    // SAFETY: `sd` came from the conversion above and isn't used again.
    #[allow(unsafe_code)]
    unsafe {
        LocalFree(sd);
    }
    r.context("creating the pipe")
}

/// The process id of the client at the other end of a pipe handle.
#[cfg(windows)]
fn pipe_client(handle: std::os::windows::io::RawHandle) -> Option<u32> {
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
    let mut pid = 0u32;
    // SAFETY: `handle` is an open pipe handle owned by the caller for the
    // duration of the call; `pid` is a valid out pointer.
    #[allow(unsafe_code)]
    let ok = unsafe { GetNamedPipeClientProcessId(handle, &mut pid) };
    (ok != 0 && pid != 0).then_some(pid)
}

/// Whether the pipe behind `handle` is owned by SYSTEM. The host can't
/// look at the service's process (a user can't open a SYSTEM process's
/// token), but it can read the pipe's owner, which only SYSTEM (or a
/// process with the restore privilege, an administrator) can set to
/// SYSTEM.
#[cfg(windows)]
fn owned_by_system(handle: std::os::windows::io::RawHandle) -> bool {
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{
        IsWellKnownSid, OWNER_SECURITY_INFORMATION, WinLocalSystemSid,
    };
    let mut owner = std::ptr::null_mut();
    let mut sd = std::ptr::null_mut();
    // SAFETY: `handle` is an open pipe handle owned by the caller; `owner`
    // and `sd` are valid out pointers. `owner` points into `sd`, which is
    // LocalAlloc'd and freed below after its last use.
    #[allow(unsafe_code)]
    unsafe {
        let r = GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        );
        let system =
            r == ERROR_SUCCESS && !owner.is_null() && IsWellKnownSid(owner, WinLocalSystemSid) != 0;
        if !sd.is_null() {
            LocalFree(sd);
        }
        system
    }
}

#[cfg(windows)]
fn process_user(pid: u32) -> Option<sysinfo::Uid> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    let mut sys = System::new();
    let pid = Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing().with_user(UpdateKind::Always),
    );
    sys.process(pid).and_then(|p| p.user_id().cloned())
}

/// Serve the pipe until its first instance can't be created (another
/// process holds the name; hosts refuse a pipe SYSTEM doesn't own anyway).
/// After that the name is never let go: a free slot is waited for before
/// the next instance listens, and a client's failure only costs that
/// instance.
#[cfg(windows)]
pub async fn run_pipe(sink: EventSink, scanner: watch::Receiver<Arc<Scanner>>) -> Result<()> {
    use std::os::windows::io::AsRawHandle;
    let (jobs, queue) = mpsc::channel(QUEUE);
    tokio::spawn(scan_jobs(queue, sink));
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    let mut server = create_pipe(true)?;
    loop {
        let slot = slots.clone().acquire_owned().await?;
        let connected = server.connect().await;
        // The next instance, before this one is handed over.
        let next = loop {
            match create_pipe(false) {
                Ok(p) => break p,
                Err(e) => {
                    warn!("browser DLP endpoint: {e:#}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        };
        let client = std::mem::replace(&mut server, next);
        if let Err(e) = connected {
            warn!("browser DLP endpoint: a client: {e}");
            continue;
        }
        let (scanner, jobs) = (scanner.clone(), jobs.clone());
        let pid = pipe_client(client.as_raw_handle());
        tokio::spawn(async move {
            let user = match pid {
                Some(pid) => {
                    tokio::task::spawn_blocking(move || process_user(pid).map(|u| user_name(&u)))
                        .await
                        .ok()
                        .flatten()
                }
                None => None,
            };
            if let Some(user) = user {
                serve_connection(client, user, scanner, jobs).await;
            }
            drop(slot);
        });
    }
}

/// Send a message to the service's pipe, if SYSTEM owns it. Opened at
/// identification level, so a pipe someone else serves can't act as the
/// user.
#[cfg(windows)]
pub fn submit_pipe(msg: &[u8]) -> Result<Answer> {
    submit_pipe_at(PIPE, msg)
}

#[cfg(windows)]
fn submit_pipe_at(name: &str, msg: &[u8]) -> Result<Answer> {
    submit_pipe_within(name, msg, DEADLINE)
}

/// Like [`submit_pipe_at`], waiting up to `wait` for a free instance when
/// all are busy (the service is between connections, or serving others).
#[cfg(windows)]
fn submit_pipe_within(name: &str, msg: &[u8], wait: Duration) -> Result<Answer> {
    use std::io::{Read, Write};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Pipes::WaitNamedPipeW;
    const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
    const SECURITY_IDENTIFICATION: u32 = 1 << 16;
    const ERROR_PIPE_BUSY: i32 = 231;
    let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let until = std::time::Instant::now() + wait;
    let mut f = loop {
        let opened = std::fs::OpenOptions::new()
            .access_mode(PIPE_ACCESS)
            .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(name);
        match opened {
            Ok(f) => break f,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                let left = until.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    return Err(e).context("the agent is busy");
                }
                // Returns when an instance is free, or at the timeout (then
                // the next open says busy again and the deadline decides).
                let ms = left.as_millis().clamp(1, u32::MAX as u128) as u32;
                // SAFETY: `wide` is a NUL-terminated UTF-16 string that
                // outlives the call.
                #[allow(unsafe_code)]
                unsafe {
                    WaitNamedPipeW(wide.as_ptr(), ms)
                };
            }
            Err(e) => return Err(e).context("the agent isn't listening"),
        }
    };
    anyhow::ensure!(
        owned_by_system(f.as_raw_handle()),
        "the pipe isn't the agent's"
    );
    f.write_all(msg)?;
    let mut b = [0u8; 1];
    f.read_exact(&mut b).context("reading the agent's answer")?;
    Answer::from_byte(b[0]).context("an answer the host doesn't know")
}

#[cfg(test)]
mod tests;
