// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Print jobs, as the print channel.
//!
//! On macOS, CUPS spools each job's documents to [`SPOOL`] as
//! `d<job>-<doc>`, exactly as they were submitted (a PDF from the print
//! dialog, or whatever `lp` was given), and the job's attributes to
//! `c<job>`. Both are written by `cupsd` alone, in a directory only root
//! and `_lp` can enter. CUPS keeps them after the job has printed
//! (`PreserveJobFiles`, a day by default) but writes the attributes lazily
//! (`DirtyCleanInterval`, 30 seconds by default), so documents are scanned
//! once they have been quiet for [`QUIET`], and the finding names the job
//! from its attributes: its title, the printer and the user.
//!
//! The attributes are what the printing program sent (the user name is the
//! one CUPS authenticated, or the one the program claimed where the queue
//! doesn't ask): evidence, not proof (B6).
//!
//! On Windows, the spooler keeps each job in its spool folder
//! ([`windows_spool`]) as `<n>.SPL` (or `FP<n>.SPL`, from its pool of
//! files), what the driver was given (EMF, an XPS zip, or the printer's
//! own language), with the job's details in `<n>.SHD` beside it. It
//! deletes both once the job has printed, so a spool file is opened as
//! soon as it is written and scanned through that handle, which keeps the
//! data readable after the delete. Users can create files in that folder,
//! so neither file is trusted to be the spooler's (their details are
//! evidence, not proof), and a file with a second name is refused.
//!
//! The spooler often keeps the shadow file open, shared with no reader,
//! for the whole life of a job that prints fast. So while a spool file is
//! held, the spooler itself is asked for its jobs ([`ask_spooler`]), and
//! the one the file is found to be ([`match_job`]) names it when the
//! shadow file can't. The spooler may list a job only a moment after it
//! creates the job's spool file, so a job not named is asked about again
//! while it is held, a few times at most (see `watch::ask_again`).

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use samara_common::display_safe;

/// How long a spooled document must go unwritten before it is scanned:
/// longer than CUPS takes to write the job's attributes.
pub const QUIET: Duration = Duration::from_secs(40);
/// Where CUPS spools jobs.
#[cfg(unix)]
pub const SPOOL: &str = "/var/spool/cups";
/// Bytes of a job's attributes read; they are a few hundred.
pub const MAX_CONTROL: u64 = 64 << 10;
/// Characters kept of each attribute.
pub const MAX_FIELD: usize = 200;
/// A Windows shadow file's first four bytes (Windows 7 and later).
pub const SHADOW_SIGNATURE: u32 = 0x5123;

/// Which spool a print folder is, and so which files in it are jobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Spool {
    /// Not a spool.
    #[default]
    None,
    /// CUPS (macOS): `d<job>-<doc>`, named from `c<job>`.
    Cups,
    /// The Windows spooler: `[FP]<n>.SPL`, named from `<n>.SHD`, held open
    /// from the first write.
    Windows,
}

impl Spool {
    /// For a job's data in a spool at `root`, where its details are;
    /// `None` for anything else.
    pub fn job_file(self, root: &Path, path: &Path) -> Option<PathBuf> {
        match self {
            Spool::None => None,
            Spool::Cups => document(root, path),
            Spool::Windows => spool_file(root, path),
        }
    }

    /// The job's details, from `details` (see [`Spool::job_file`]); `None`
    /// if they say nothing (yet).
    pub fn job(self, place: super::Place, details: &Path) -> Option<Job> {
        let (file, _) = super::open_inside(place, details).ok()?;
        self.job_from(&file)
    }

    /// The job's details, from a file holding them opened earlier, read
    /// from its start as it is now.
    pub fn job_from(self, mut file: &File) -> Option<Job> {
        file.seek(SeekFrom::Start(0)).ok()?;
        let mut b = vec![];
        file.take(MAX_CONTROL).read_to_end(&mut b).ok()?;
        let job = match self {
            Spool::None => return None,
            Spool::Cups => parse_control(&b),
            Spool::Windows => parse_shadow(&b),
        };
        (job != Job::default()).then_some(job)
    }
}

/// The Windows spool folder.
#[cfg(windows)]
pub fn windows_spool() -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    PathBuf::from(root)
        .join("System32")
        .join("spool")
        .join("PRINTERS")
}

/// For a Windows spool file (`<n>.SPL` or `FP<n>.SPL`, directly in
/// `root`), where its shadow file is.
pub fn spool_file(root: &Path, path: &Path) -> Option<PathBuf> {
    if path.parent() != Some(root) {
        return None;
    }
    let name = path.file_name()?.to_str()?;
    spool_number(name)?;
    let (stem, _) = name.rsplit_once('.')?;
    Some(root.join(format!("{stem}.SHD")))
}

/// For a spool file's name (`<n>.SPL` or `FP<n>.SPL`), whether it is from
/// the spooler's pool (`FP`), and its number.
pub fn spool_number(name: &str) -> Option<(bool, u64)> {
    let (stem, ext) = name.rsplit_once('.')?;
    if !ext.eq_ignore_ascii_case("spl") {
        return None;
    }
    let (pooled, n) = match stem.get(..2) {
        Some(p) if p.eq_ignore_ascii_case("fp") => (true, &stem[2..]),
        _ => (false, stem),
    };
    if !(1..=10).contains(&n.len()) || !n.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some((pooled, n.parse().ok()?))
}

/// A Windows shadow file's details of its job: a header of offsets into
/// the file (64-bit since Windows 7) at the strings, UTF-16 and
/// NUL-terminated. Each offset and string is checked against the file;
/// a missing or bad one is left empty.
pub fn parse_shadow(b: &[u8]) -> Job {
    let u32_at = |i: usize| {
        b.get(i..i + 4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    };
    if u32_at(0) != Some(SHADOW_SIGNATURE) {
        return Job::default();
    }
    let string = |field: usize| -> String {
        let Some(off) = b
            .get(field..field + 8)
            .map(|s| u64::from_le_bytes(s.try_into().unwrap_or_default()))
            .and_then(|o| usize::try_from(o).ok())
            .filter(|&o| o != 0)
        else {
            return String::new();
        };
        let units: Vec<u16> = b
            .get(off..)
            .unwrap_or_default()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .take_while(|&u| u != 0)
            // More than is kept, so a cut one still says so.
            .take(MAX_FIELD * 2)
            .collect();
        display_safe(&String::from_utf16_lossy(&units), MAX_FIELD)
    };
    Job {
        user: string(0x18),
        name: string(0x28),
        printer: string(0x38),
        ..Job::default()
    }
}

/// Whether `file` has one name only: a second could be a link to someone
/// else's file, made where users can create files.
pub fn single_name(file: &File) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        file.metadata().is_ok_and(|m| m.nlink() == 1)
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the handle is open while `file` lives; `info` is a live
        // value of the type the call fills in.
        #[allow(unsafe_code)]
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
        ok != 0 && info.nNumberOfLinks == 1
    }
}

/// For a spooled document (`d<job>-<doc>`, directly in `root`), where the
/// job's attributes are; `None` for anything else in the spool.
pub fn document(root: &Path, path: &Path) -> Option<PathBuf> {
    if path.parent() != Some(root) {
        return None;
    }
    let name = path.file_name()?.to_str()?;
    let (job, doc) = name.strip_prefix('d')?.split_once('-')?;
    let digits = |s: &str| (1..=10).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_digit());
    (digits(job) && digits(doc)).then(|| root.join(format!("c{job}")))
}

/// What a job's attributes say about it, each made safe to show.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Job {
    /// The title the program gave it.
    pub name: String,
    /// The file's name, when printed from one (`lp`).
    pub document: String,
    pub user: String,
    /// The queue's name.
    pub printer: String,
    /// Where it was sent from.
    pub host: String,
}

impl Job {
    /// For a finding's resource: `"Title" printed to Printer`.
    pub fn describe(&self) -> String {
        let title = if self.name.is_empty() {
            &self.document
        } else {
            &self.name
        };
        let mut s = if title.is_empty() {
            "a job".to_string()
        } else {
            format!("\"{title}\"")
        };
        s.push_str(" printed to ");
        s.push_str(if self.printer.is_empty() {
            "a printer"
        } else {
            &self.printer
        });
        if !self.host.is_empty() && !["localhost", "127.0.0.1", "::1"].contains(&self.host.as_str())
        {
            s.push_str(" from ");
            s.push_str(&self.host);
        }
        s
    }
}

/// A job as the Windows spooler lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoolerJob {
    pub id: u32,
    /// Its title, user, printer and machine, made safe to show.
    pub job: Job,
    /// When it was submitted, in milliseconds since the Unix epoch.
    pub submitted_ms: Option<u64>,
    /// Bytes spooled so far.
    pub size: u64,
    /// Still being written to its spool file (`JOB_STATUS_SPOOLING`).
    pub spooling: bool,
}

impl SpoolerJob {
    /// From what the spooler said, each string made safe to show and cut
    /// to [`MAX_FIELD`]; a `machine` that is `local` (this computer's
    /// name) is left out.
    pub fn new(
        id: u32,
        title: &str,
        user: &str,
        printer: &str,
        machine: &str,
        local: &str,
    ) -> Self {
        let machine = machine.trim_start_matches('\\');
        let host = if machine.is_empty() || machine.eq_ignore_ascii_case(local) {
            String::new()
        } else {
            display_safe(machine, MAX_FIELD)
        };
        Self {
            id,
            job: Job {
                name: display_safe(title, MAX_FIELD),
                user: display_safe(user, MAX_FIELD),
                printer: display_safe(printer, MAX_FIELD),
                host,
                ..Job::default()
            },
            submitted_ms: None,
            size: 0,
            spooling: false,
        }
    }
}

/// What the spooler listed: its jobs, and whether that is all of them (no
/// printer or job was left out, past a limit or for an error).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Listing {
    pub jobs: Vec<SpoolerJob>,
    pub complete: bool,
}

/// How long before a spool file was seen written a job that is no longer
/// being spooled may have been submitted, to be the file's.
pub const SUBMITTED_WITHIN: Duration = Duration::from_secs(30);
/// How long the spooler is waited on, at most, for one spool file.
pub const ASK_LIMIT: Duration = Duration::from_secs(1);
/// Questions to the spooler at once, at most, counting any it hasn't
/// answered after [`ASK_LIMIT`] (a thread waiting on it can't be stopped).
pub const MAX_ASKING: usize = 4;

/// Which of the spooler's jobs is the spool file `name`, `size` bytes when
/// last looked at, first seen written at `seen_ms`; `None` unless exactly
/// one can be.
///
/// - `<n>.SPL`: the spooler names a job's file after its id, so job `n`
///   (ids are the spooler's, one per job across its printers).
/// - `FP<n>.SPL`, from the spooler's pool of files: `n` isn't the job's
///   id, and no job says which file it has (`JOB_INFO_2` has no path). So
///   a job is a candidate only if it is consistent with a file just
///   written: submitted within [`SUBMITTED_WITHIN`] before the file was
///   seen (a job left spooling for long, say one a user opened and never
///   finished, is not), and either still being spooled with no more bytes
///   than the file has (the spooler counts bytes once it has written
///   them), or spooled with exactly as many bytes as the file. Only if one
///   job is, and the listing was complete (no job left out could be
///   another), is it the file's.
pub fn match_job<'a>(listing: &'a Listing, name: &str, seen_ms: u64, size: u64) -> Option<&'a Job> {
    let (pooled, n) = spool_number(name)?;
    let since = seen_ms.saturating_sub(SUBMITTED_WITHIN.as_millis() as u64);
    // A little after too: the two clocks are read at different times.
    let until = seen_ms.saturating_add(5_000);
    let mut found = listing.jobs.iter().filter(|j| {
        if !pooled {
            return u64::from(j.id) == n;
        }
        let lately = j.submitted_ms.is_some_and(|t| (since..=until).contains(&t));
        let bytes = if j.spooling {
            j.size <= size
        } else {
            j.size == size
        };
        lately && bytes
    });
    let one = found.next()?;
    if found.next().is_some() || (pooled && !listing.complete) {
        return None;
    }
    Some(&one.job)
}

/// Milliseconds since the Unix epoch of a UTC date and time (a Win32
/// `SYSTEMTIME`); `None` if it isn't one.
pub fn utc_ms(date: (u16, u16, u16), time: (u16, u16, u16, u16)) -> Option<u64> {
    let (year, month, day) = date;
    let (h, m, s, ms) = time;
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || h > 23
        || m > 59
        || s > 59
        || ms > 999
    {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm).
    let (y, mo, d) = (i64::from(year), i64::from(month), i64::from(day));
    let y = if mo <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + i64::from(h) * 3600 + i64::from(m) * 60 + i64::from(s);
    u64::try_from(secs * 1000 + i64::from(ms)).ok()
}

/// Questions to the spooler not yet answered.
static ASKING: AtomicUsize = AtomicUsize::new(0);

/// Ask the spooler which job the spool file `path` (in the spool `root`,
/// held open as `file` since it was seen written at `seen`) is, and what
/// it says of it; `None` if it can't tell (see [`match_job`]), doesn't
/// answer within [`ASK_LIMIT`], or [`MAX_ASKING`] questions are waiting
/// already. The spooler's word on a job is what the printing program gave
/// it: evidence, not proof.
pub fn ask_spooler(root: &Path, path: &Path, file: &File, seen: SystemTime) -> Option<Job> {
    let name = path.file_name()?.to_str()?;
    let (pooled, n) = spool_number(name)?;
    let id = match pooled {
        false => Some(u32::try_from(n).ok()?),
        true => None,
    };
    let seen_ms = seen
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()?
        .as_millis()
        .try_into()
        .ok()?;
    let asked = std::time::Instant::now();
    let listing = ask(root, id);
    // After the listing: the spooler counts bytes after writing them.
    let size = file.metadata().ok()?.len();
    let job = listing
        .as_ref()
        .and_then(|l| match_job(l, name, seen_ms, size).cloned());
    #[cfg(test)]
    tests::asked(root, name, size, seen_ms, asked.elapsed(), &listing, &job);
    let _ = asked;
    job
}

/// The spooler's jobs (only job `id`, if given), from a thread of its own
/// waited on for [`ASK_LIMIT`] at most.
fn ask(root: &Path, id: Option<u32>) -> Option<Listing> {
    // A test's spooler counts its own questions: one made slow to answer
    // takes up none of another's.
    #[cfg(test)]
    if let Some(asking) = tests::asking_of(root) {
        return ask_with(asking, root, id);
    }
    ask_with(&ASKING, root, id)
}

/// [`ask`], counting questions in `asking` (tests use their own).
fn ask_with(asking: &'static AtomicUsize, root: &Path, id: Option<u32>) -> Option<Listing> {
    struct Asking(&'static AtomicUsize);
    impl Drop for Asking {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    if !is_spooler(root) {
        return None;
    }
    if asking.fetch_add(1, Ordering::SeqCst) >= MAX_ASKING {
        asking.fetch_sub(1, Ordering::SeqCst);
        return None;
    }
    // Let go when the question is answered, or never asked.
    let asking = Asking(asking);
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let root = root.to_path_buf();
    std::thread::Builder::new()
        .name("samara-spooler".into())
        .spawn(move || {
            let listing = list(&root, id);
            // Counted no more by the time the answer is had.
            drop(asking);
            let _ = tx.send(listing);
        })
        .ok()?;
    rx.recv_timeout(ASK_LIMIT).ok().flatten()
}

/// Whether `root` is the spooler's folder, so it can be asked about it.
fn is_spooler(root: &Path) -> bool {
    #[cfg(test)]
    if tests::spooler_of(root).is_some() {
        return true;
    }
    #[cfg(windows)]
    if root == windows_spool() {
        return true;
    }
    let _ = root;
    false
}

/// The spooler's jobs (see [`is_spooler`]).
fn list(root: &Path, id: Option<u32>) -> Option<Listing> {
    #[cfg(test)]
    if let Some((mut listing, delay)) = tests::spooler_of(root) {
        std::thread::sleep(delay);
        if !tests::listed_yet(root) {
            listing.jobs.clear();
        }
        if let Some(id) = id {
            listing.jobs.retain(|j| j.id == id);
        }
        return Some(listing);
    }
    #[cfg(windows)]
    if root == windows_spool() {
        return super::spooler::list(id);
    }
    let _ = (root, id);
    None
}

/// The attributes in a CUPS control file: an IPP message (RFC 8010), a
/// version, an operation and a request id, then groups of attributes, each
/// a value tag, a name and a value with two-byte lengths. A damaged or cut
/// file gives up what comes before the damage.
pub fn parse_control(b: &[u8]) -> Job {
    let mut job = Job::default();
    let mut i = 8;
    let u16_at = |i: usize| {
        b.get(i..i + 2)
            .map(|s| usize::from(u16::from_be_bytes([s[0], s[1]])))
    };
    while let Some(&tag) = b.get(i) {
        i += 1;
        // The end of the attributes; below 0x10, a group begins.
        if tag == 0x03 {
            break;
        }
        if tag < 0x10 {
            continue;
        }
        let Some(n) = u16_at(i) else { break };
        let Some(key) = b.get(i + 2..i + 2 + n) else {
            break;
        };
        i += 2 + n;
        let Some(n) = u16_at(i) else { break };
        let Some(value) = b.get(i + 2..i + 2 + n) else {
            break;
        };
        i += 2 + n;
        // A value with no name is another of the last attribute's: it
        // matches none below, so only the first counts.
        let text = || display_safe(&String::from_utf8_lossy(value), MAX_FIELD);
        let field = match key {
            b"job-name" => &mut job.name,
            b"document-name-supplied" => &mut job.document,
            b"job-originating-user-name" => &mut job.user,
            b"job-originating-host-name" => &mut job.host,
            b"printer-uri" | b"job-printer-uri" => {
                if job.printer.is_empty() {
                    let uri = String::from_utf8_lossy(value);
                    if let Some((_, q)) = uri.rsplit_once("/printers/") {
                        job.printer = display_safe(q, MAX_FIELD);
                    }
                }
                continue;
            }
            _ => continue,
        };
        if field.is_empty() {
            *field = text();
        }
    }
    job
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// What the spooler lists in tests, per spool: (the spool, its jobs,
    /// how long it takes to answer).
    pub(crate) static SPOOLER: std::sync::Mutex<Vec<(PathBuf, Listing, Duration)>> =
        std::sync::Mutex::new(vec![]);

    /// What the spooler was asked and said, for a test that fails to say
    /// why (the last 64, by spool: see [`asked_in`]).
    static ASKED: std::sync::Mutex<Vec<(PathBuf, String)>> = std::sync::Mutex::new(vec![]);

    /// Questions to a test's spooler: (the spool, how many of the first
    /// list no jobs, as the spooler does a moment after it creates a job's
    /// spool file; how many it was asked).
    pub(crate) static QUESTIONS: std::sync::Mutex<Vec<(PathBuf, usize, usize)>> =
        std::sync::Mutex::new(vec![]);

    /// Each test spooler's count of questions waiting on it.
    static ASKING_OF: std::sync::Mutex<Vec<(PathBuf, &'static AtomicUsize)>> =
        std::sync::Mutex::new(vec![]);

    /// Test-only globals stay usable after a test fails holding one.
    fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        m.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// What the spooler of `root` was asked and said, for a test that
    /// fails to say why.
    pub(crate) fn asked_in(root: &Path) -> Vec<String> {
        lock(&ASKED)
            .iter()
            .filter(|(r, _)| r == root)
            .map(|(_, a)| a.clone())
            .collect()
    }

    /// Whether a test's spooler of `root` lists its jobs for this
    /// question (see [`QUESTIONS`]), counting it.
    pub(super) fn listed_yet(root: &Path) -> bool {
        let mut q = lock(&QUESTIONS);
        let Some((_, unlisted, asked)) = q.iter_mut().find(|(r, ..)| r == root) else {
            return true;
        };
        *asked += 1;
        if *unlisted > 0 {
            *unlisted -= 1;
            return false;
        }
        true
    }

    /// How many questions a test spooler of `root` has been asked (see
    /// [`QUESTIONS`]).
    pub(crate) fn questions(root: &Path) -> usize {
        lock(&QUESTIONS)
            .iter()
            .find(|(r, ..)| r == root)
            .map_or(0, |(.., n)| *n)
    }

    /// Where questions to a test's spooler of `root` are counted, if there
    /// is one: its own (leaked, once per spool).
    pub(super) fn asking_of(root: &Path) -> Option<&'static AtomicUsize> {
        spooler_of(root)?;
        let mut all = lock(&ASKING_OF);
        if let Some((_, a)) = all.iter().find(|(r, _)| r == root) {
            return Some(a);
        }
        let a: &'static AtomicUsize = Box::leak(Box::new(AtomicUsize::new(0)));
        all.push((root.to_path_buf(), a));
        Some(a)
    }

    pub(super) fn asked(
        root: &Path,
        name: &str,
        size: u64,
        seen_ms: u64,
        took: Duration,
        listing: &Option<Listing>,
        job: &Option<Job>,
    ) {
        let jobs = listing.as_ref().map(|l| {
            let each: Vec<String> = l
                .jobs
                .iter()
                .map(|j| {
                    let ago = j.submitted_ms.map(|t| seen_ms as i64 - t as i64);
                    format!(
                        "id {} spooling {} size {} submitted {ago:?} ms before",
                        j.id, j.spooling, j.size
                    )
                })
                .collect();
            format!("complete {}: [{}]", l.complete, each.join("; "))
        });
        let mut a = lock(&ASKED);
        if a.len() >= 64 {
            a.remove(0);
        }
        a.push((
            root.to_path_buf(),
            format!(
                "{name} ({size} bytes) took {took:?}: {jobs:?} -> {:?}",
                job.as_ref().map(Job::describe)
            ),
        ));
    }

    /// What the spooler lists for `root` in a test, if one set it, and
    /// how long it takes.
    pub(super) fn spooler_of(root: &Path) -> Option<(Listing, Duration)> {
        lock(&SPOOLER)
            .iter()
            .find(|(r, ..)| r == root)
            .map(|(_, l, d)| (l.clone(), *d))
    }

    /// A job the spooler lists, `size` bytes so far, submitted just now.
    pub(crate) fn listed(id: u32, title: &str, size: u64, spooling: bool) -> SpoolerJob {
        SpoolerJob {
            size,
            spooling,
            submitted_ms: Some(now_ms()),
            ..SpoolerJob::new(id, title, "alice", "Office", "", "")
        }
    }

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    }

    #[test]
    fn spool_files_are_numbered_and_pooled_or_not() {
        assert_eq!(spool_number("00012.SPL"), Some((false, 12)));
        assert_eq!(spool_number("FP00003.spl"), Some((true, 3)));
        assert_eq!(spool_number("9999999999.SPL"), Some((false, 9_999_999_999)));
        for other in [
            "00012.SHD",
            "FP.SPL",
            "x1.SPL",
            "12345678901.SPL",
            "FP-1.SPL",
        ] {
            assert_eq!(spool_number(other), None, "{other}");
        }
    }

    #[test]
    fn a_spool_file_is_matched_to_one_job_or_none() {
        // As `listed` jobs are submitted: now.
        let seen = now_ms();
        let listing = |jobs: Vec<SpoolerJob>| Listing {
            jobs,
            complete: true,
        };
        let done = |id, title: &str, size, submitted_ms| SpoolerJob {
            submitted_ms,
            ..listed(id, title, size, false)
        };
        let title =
            |l: &Listing, name: &str, size| match_job(l, name, seen, size).map(|j| j.name.clone());
        // <n>.SPL is job n, whatever else there is.
        let l = listing(vec![
            done(7, "Other", 10, Some(seen)),
            done(12, "Payroll", 99, None),
        ]);
        assert_eq!(title(&l, "00012.SPL", 10).as_deref(), Some("Payroll"));
        assert_eq!(title(&l, "00013.SPL", 10), None);
        // Even when the listing was cut short.
        let cut = Listing {
            complete: false,
            ..l.clone()
        };
        assert_eq!(title(&cut, "00012.SPL", 10).as_deref(), Some("Payroll"));

        // FP<n>.SPL: n isn't the job's id.
        let l = listing(vec![listed(3, "Spooling", 100, true)]);
        assert_eq!(title(&l, "FP00003.SPL", 150).as_deref(), Some("Spooling"));
        assert_eq!(title(&l, "FP00009.SPL", 100).as_deref(), Some("Spooling"));
        // More bytes than the file: not its job.
        assert_eq!(title(&l, "FP00003.SPL", 99), None);
        // Left spooling for long (a user's job started and never
        // finished, empty): not a file just written, so not its job.
        let stale = SpoolerJob {
            submitted_ms: Some(seen - 60_000),
            ..listed(6, "Lunch menu", 0, true)
        };
        assert_eq!(title(&listing(vec![stale]), "FP00003.SPL", 150), None);
        // Spooled: exactly the file's bytes, submitted lately.
        let l = listing(vec![done(5, "Printed", 100, Some(seen - 2_000))]);
        assert_eq!(title(&l, "FP00001.SPL", 100).as_deref(), Some("Printed"));
        assert_eq!(title(&l, "FP00001.SPL", 101), None);
        for old in [None, Some(seen - 31_000), Some(seen + 6_000)] {
            let l = listing(vec![done(5, "Printed", 100, old)]);
            assert_eq!(title(&l, "FP00001.SPL", 100), None, "{old:?}");
        }
        // Two that could be: neither is guessed.
        let l = listing(vec![
            listed(3, "Mine", 10, true),
            done(4, "Theirs", 100, Some(seen)),
        ]);
        assert_eq!(title(&l, "FP00001.SPL", 100), None);
        assert_eq!(title(&l, "FP00001.SPL", 50).as_deref(), Some("Mine"));
        // One, but a job left out could have been another.
        let cut = Listing {
            jobs: vec![listed(3, "Mine", 10, true)],
            complete: false,
        };
        assert_eq!(title(&cut, "FP00001.SPL", 50), None);
        // Not a spool file's name.
        assert_eq!(
            title(&listing(vec![listed(3, "x", 0, true)]), "x.SPL", 1),
            None
        );
    }

    #[test]
    fn what_the_spooler_says_is_made_safe_and_bounded() {
        let long = "A".repeat(5000);
        let j = SpoolerJob::new(
            1,
            &long,
            "bob\u{1b}[2J",
            "Q\u{202e}gpj.exe",
            "\\\\PC-1",
            "pc-1",
        );
        assert_eq!(j.job.name.chars().count(), MAX_FIELD);
        assert_eq!(j.job.user, "bob\u{FFFD}[2J");
        assert_eq!(j.job.printer, "Q\u{FFFD}gpj.exe");
        // This computer isn't named; another is, made safe too.
        assert_eq!(j.job.host, "");
        let j = SpoolerJob::new(1, "t", "u", "p", "\\\\LAPTOP\n", "pc-1");
        assert_eq!(j.job.host, "LAPTOP\u{FFFD}");
        assert_eq!(j.job.describe(), "\"t\" printed to p from LAPTOP\u{FFFD}");
    }

    #[test]
    fn spooler_times_are_read_as_utc() {
        assert_eq!(utc_ms((1970, 1, 1), (0, 0, 0, 0)), Some(0));
        assert_eq!(
            utc_ms((2026, 12, 6), (12, 34, 56, 789)),
            Some(1_796_560_496_789)
        );
        assert_eq!(utc_ms((2024, 2, 29), (0, 0, 0, 0)), Some(1_709_164_800_000));
        for bad in [(1969, 12, 31), (2026, 0, 1), (2026, 13, 1), (2026, 1, 0)] {
            assert_eq!(utc_ms(bad, (0, 0, 0, 0)), None, "{bad:?}");
        }
        assert_eq!(utc_ms((2026, 1, 1), (24, 0, 0, 0)), None);
        assert_eq!(utc_ms((2026, 1, 1), (0, 0, 0, 1000)), None);
    }

    /// A spooler that doesn't answer is waited on for a time only, and
    /// only so many questions may wait on it: the rest aren't asked.
    #[test]
    fn a_spooler_that_does_not_answer_holds_up_little() {
        static ASKING: AtomicUsize = AtomicUsize::new(0);
        let stuck = std::env::temp_dir().join(format!("samara-stuck-{}", uuid::Uuid::new_v4()));
        let quick = std::env::temp_dir().join(format!("samara-quick-{}", uuid::Uuid::new_v4()));
        let one = Listing {
            jobs: vec![listed(1, "x", 0, true)],
            complete: true,
        };
        lock(&SPOOLER).extend([
            (stuck.clone(), one.clone(), Duration::from_secs(4)),
            (quick.clone(), one.clone(), Duration::ZERO),
        ]);
        let start = std::time::Instant::now();
        let waiting: Vec<_> = (0..MAX_ASKING)
            .map(|_| {
                let stuck = stuck.clone();
                std::thread::spawn(move || ask_with(&ASKING, &stuck, None))
            })
            .collect();
        for w in waiting {
            assert_eq!(w.join().unwrap(), None);
        }
        let took = start.elapsed();
        assert!(took >= ASK_LIMIT && took < ASK_LIMIT * 2, "{took:?}");
        // Both still wait on the spooler: no more are asked, even of one
        // that would answer at once.
        assert_eq!(ASKING.load(Ordering::SeqCst), MAX_ASKING);
        let start = std::time::Instant::now();
        assert_eq!(ask_with(&ASKING, &quick, None), None);
        assert!(start.elapsed() < Duration::from_millis(300));
        // Once answered, they count no more.
        std::thread::sleep(Duration::from_secs(4) - took + Duration::from_millis(500));
        assert_eq!(ASKING.load(Ordering::SeqCst), 0);
        assert_eq!(ask_with(&ASKING, &quick, None), Some(one));
        assert_eq!(ASKING.load(Ordering::SeqCst), 0);
    }

    /// A control file with `attrs` (tag, name, value) in the job group.
    pub(crate) fn control(attrs: &[(u8, &str, &[u8])]) -> Vec<u8> {
        let mut b = vec![2, 0, 0, 5, 0, 0, 0, 4];
        let all = [(0x01, "", &b""[..])]
            .into_iter()
            .chain([
                (0x47, "attributes-charset", &b"utf-8"[..]),
                (0x02, "", &b""[..]),
            ])
            .chain(attrs.iter().copied());
        for (tag, name, value) in all {
            b.push(tag);
            // Group tags stand alone.
            if tag >= 0x10 {
                b.extend_from_slice(&(name.len() as u16).to_be_bytes());
                b.extend_from_slice(name.as_bytes());
                b.extend_from_slice(&(value.len() as u16).to_be_bytes());
                b.extend_from_slice(value);
            }
        }
        b.push(0x03);
        b
    }

    /// A Windows shadow file naming `user`, `title` and `printer`, laid out
    /// as the spooler does: a header of 64-bit offsets, then the strings.
    pub(crate) fn shadow(user: &str, title: &str, printer: &str) -> Vec<u8> {
        let mut b = vec![0u8; 0xE0];
        b[0..4].copy_from_slice(&SHADOW_SIGNATURE.to_le_bytes());
        b[4..8].copy_from_slice(&0xE0u32.to_le_bytes());
        b[0x0C..0x10].copy_from_slice(&7u32.to_le_bytes());
        for (field, s) in [(0x18, user), (0x20, user), (0x28, title), (0x38, printer)] {
            let off = b.len() as u64;
            b[field..field + 8].copy_from_slice(&off.to_le_bytes());
            b.extend(s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
        }
        b
    }

    #[test]
    fn only_windows_spool_files_are_jobs() {
        let root = Path::new("/spool");
        let f = |n: &str| spool_file(root, &root.join(n));
        assert_eq!(f("00012.SPL"), Some(root.join("00012.SHD")));
        assert_eq!(f("FP00001.SPL"), Some(root.join("FP00001.SHD")));
        assert_eq!(f("fp7.spl"), Some(root.join("fp7.SHD")));
        for other in [
            "00012.SHD",
            "00012",
            ".SPL",
            "FP.SPL",
            "x1.SPL",
            "FPx.SPL",
            "00012.SPL.tmp",
            "12345678901.SPL",
            "\u{e9}1.SPL",
        ] {
            assert_eq!(f(other), None, "{other}");
        }
        assert_eq!(spool_file(root, &root.join("sub").join("00012.SPL")), None);
    }

    #[test]
    fn a_windows_job_is_named_from_its_shadow_file() {
        let b = shadow("alice", "Microsoft Word - Payroll.docx", "Office Laser");
        let job = parse_shadow(&b);
        assert_eq!(
            job,
            Job {
                name: "Microsoft Word - Payroll.docx".into(),
                user: "alice".into(),
                printer: "Office Laser".into(),
                ..Job::default()
            }
        );
        assert_eq!(
            job.describe(),
            "\"Microsoft Word - Payroll.docx\" printed to Office Laser"
        );
        // Not a shadow file, or one from before Windows 7: nothing.
        let mut old = b.clone();
        old[0..4].copy_from_slice(&0x4968u32.to_le_bytes());
        assert_eq!(parse_shadow(&old), Job::default());
        assert_eq!(parse_shadow(b""), Job::default());
    }

    #[test]
    fn hostile_shadow_files_are_made_safe_and_bounded() {
        let long = "A".repeat(5000);
        let b = shadow("bob\u{1b}[2J", &long, "Q\u{202e}gpj.exe");
        let job = parse_shadow(&b);
        assert_eq!(job.user, "bob\u{FFFD}[2J");
        assert_eq!(job.name.chars().count(), MAX_FIELD);
        assert_eq!(job.printer, "Q\u{FFFD}gpj.exe");
        // Offsets past the end, at the very end, huge, or into the middle
        // of a string; strings with no end, or bad UTF-16.
        let mut lying = shadow("alice", "title", "printer");
        let len = lying.len() as u64;
        lying[0x18..0x20].copy_from_slice(&len.to_le_bytes());
        lying[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes());
        lying[0x38..0x40].copy_from_slice(&(len - 1).to_le_bytes());
        assert_eq!(parse_shadow(&lying), Job::default());
        let mut open = shadow("", "", "");
        let end = open.len() as u64;
        open[0x28..0x30].copy_from_slice(&end.to_le_bytes());
        open.extend("no end".encode_utf16().flat_map(u16::to_le_bytes));
        // And an odd byte at the end.
        open.push(0x41);
        assert_eq!(parse_shadow(&open).name, "no end");
        let mut bad = shadow("", "", "");
        let end = bad.len() as u64;
        bad[0x28..0x30].copy_from_slice(&end.to_le_bytes());
        bad.extend([0x00, 0xD8, 0x41, 0x00, 0, 0]);
        assert_eq!(parse_shadow(&bad).name, "\u{FFFD}A");
        // A zero offset is no string, not the file's start.
        let mut none = shadow("alice", "title", "printer");
        none[0x18..0x20].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(parse_shadow(&none).user, "");
        assert_eq!(parse_shadow(&none).name, "title");
        // Cut anywhere: no panic.
        let whole = shadow("alice", "title", "printer");
        for n in 0..whole.len() {
            let _ = parse_shadow(&whole[..n]);
        }
    }

    #[test]
    fn only_spooled_documents_are_scanned() {
        let root = Path::new("/var/spool/cups");
        let d = |n: &str| document(root, &root.join(n));
        assert_eq!(d("d00012-001"), Some(root.join("c00012")));
        assert_eq!(d("d123456-002"), Some(root.join("c123456")));
        for other in [
            "c00012",
            "d00012",
            "d-001",
            "d00012-",
            "dx0012-001",
            "d00012-001.tmp",
            "d12345678901-001",
            "job.cache",
        ] {
            assert_eq!(d(other), None, "{other}");
        }
        // Only directly in the spool: not its tmp or cache folders.
        assert_eq!(document(root, &root.join("tmp").join("d00012-001")), None);
    }

    #[test]
    fn a_job_is_named_from_its_attributes() {
        let b = control(&[
            (
                0x45,
                "printer-uri",
                b"ipp://localhost/printers/Office_Laser",
            ),
            (0x42, "job-originating-user-name", b"alice"),
            (0x42, "job-name", b"Payroll Q3.pdf"),
            // Another value of job-name: ignored.
            (0x42, "", b"other"),
            (0x42, "job-originating-host-name", b"localhost"),
            (0x42, "document-name-supplied", b"payroll.pdf"),
            (0x45, "job-printer-uri", b"ipp://host/printers/Elsewhere"),
        ]);
        let job = parse_control(&b);
        assert_eq!(
            job,
            Job {
                name: "Payroll Q3.pdf".into(),
                document: "payroll.pdf".into(),
                user: "alice".into(),
                printer: "Office_Laser".into(),
                host: "localhost".into(),
            }
        );
        assert_eq!(job.describe(), "\"Payroll Q3.pdf\" printed to Office_Laser");
        let remote = Job {
            host: "laptop.example".into(),
            ..job
        };
        assert_eq!(
            remote.describe(),
            "\"Payroll Q3.pdf\" printed to Office_Laser from laptop.example"
        );
        assert_eq!(Job::default().describe(), "a job printed to a printer");
        let file_only = Job {
            document: "x.txt".into(),
            ..Job::default()
        };
        assert_eq!(file_only.describe(), "\"x.txt\" printed to a printer");
    }

    #[test]
    fn hostile_attributes_are_made_safe_and_bounded() {
        let long = "A".repeat(5000);
        let b = control(&[
            (0x42, "job-name", "Q3\u{1b}[2J\n\u{202e}fdp.exe".as_bytes()),
            (0x42, "job-originating-user-name", long.as_bytes()),
            (0x42, "document-name-supplied", b"\xff\xfe bad utf-8"),
            (0x45, "printer-uri", b"ipp://h/printers/Q\x1b]0;x\x07\n"),
            // Named again: the first still counts.
            (0x42, "job-name", b"Innocent.pdf"),
        ]);
        let job = parse_control(&b);
        assert_eq!(job.name, "Q3\u{FFFD}[2J\u{FFFD}\u{FFFD}fdp.exe");
        assert_eq!(job.user.chars().count(), MAX_FIELD);
        assert_eq!(job.document, "\u{FFFD}\u{FFFD} bad utf-8");
        assert_eq!(job.printer, "Q\u{FFFD}]0;x\u{FFFD}\u{FFFD}");
        // Cut anywhere, or with lengths past the end: what came before.
        for n in 0..b.len() {
            let _ = parse_control(&b[..n]);
        }
        let mut lying = control(&[(0x42, "job-name", b"ok")]);
        lying.truncate(lying.len() - 1);
        lying.extend_from_slice(&[0x42, 0xff, 0xff, b'x']);
        assert_eq!(parse_control(&lying).name, "ok");
        assert_eq!(parse_control(b""), Job::default());
    }
}
