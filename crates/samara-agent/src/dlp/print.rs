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

use std::io::Read;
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

/// The attributes of the job a spooled document belongs to, read from
/// `control` as documents are (without following links, within the
/// spool), if they are there yet.
pub fn job(place: super::Place, control: &Path) -> Option<Job> {
    let (file, _) = super::open_inside(place, control).ok()?;
    let mut b = vec![];
    file.take(MAX_CONTROL).read_to_end(&mut b).ok()?;
    Some(parse_control(&b))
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
