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

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;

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
    let (stem, ext) = name.rsplit_once('.')?;
    if !ext.eq_ignore_ascii_case("spl") {
        return None;
    }
    let n = match stem.get(..2) {
        Some(p) if p.eq_ignore_ascii_case("fp") => &stem[2..],
        _ => stem,
    };
    let digits = (1..=10).contains(&n.len()) && n.bytes().all(|c| c.is_ascii_digit());
    digits.then(|| root.join(format!("{stem}.SHD")))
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
#[derive(Debug, Default, PartialEq, Eq)]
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
