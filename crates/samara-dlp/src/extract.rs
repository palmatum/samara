// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Text from file contents, for scanning.
//!
//! The input is untrusted: a file a user is copying out, or one made to
//! hurt the scanner. Everything is bounded by [`Limits`]:
//! - output stops at `max_text`;
//! - all archive entries together inflate at most `max_inflated` bytes,
//!   and any one at most `max_part`, however many entries point at the
//!   same data;
//! - archives listing more than `max_entries` entries aren't opened (their
//!   directory would be loaded whole first);
//! - archives are opened at most [`MAX_DEPTH`] deep.
//!
//! Only stored and deflated entries are read. Encrypted ones, other
//! methods, and entries whose data overlaps another's are skipped and
//! counted. XML is read as a stream: no tree, no DTD, and no entity
//! expansion beyond the five predefined ones and character references.
//! PDFs are read by `extract/pdf.rs`, within the same limits and its own (see
//! there), Windows metafiles and EMF print spool files by
//! `extract/emf.rs`, and email messages' encoded parts by
//! `extract/mime.rs` (decoded parts count as inflated, like entries). Whatever a limit stops from being read is flagged `truncated`.

use std::borrow::Cow;
use std::io::{Cursor, Read};

use quick_xml::events::{BytesStart, Event};

mod emf;
mod mime;
mod pdf;

/// Bounds on extraction.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Total text produced.
    pub max_text: usize,
    /// Bytes read from any one archive entry.
    pub max_part: usize,
    /// Bytes inflated from all archive entries, at every depth.
    pub max_inflated: usize,
    /// Entries an archive may list to be opened.
    pub max_entries: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_text: 32 << 20,
            max_part: 16 << 20,
            max_inflated: 128 << 20,
            max_entries: 10_000,
        }
    }
}

/// Archives inside archives are opened this deep (a zip in a zip: 2).
pub const MAX_DEPTH: u32 = 2;

/// What the input was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Scanned as it is (text, or a binary format's raw bytes).
    Raw,
    /// UTF-16 text (with a byte-order mark), converted.
    Utf16,
    /// A Word, Excel or PowerPoint file: the text of its parts.
    Office,
    /// A zip archive: its entries' text.
    Zip,
    /// A PDF: its pages' text, other strings and embedded files.
    Pdf,
    /// A Windows metafile, or an EMF print spool file: the text it draws.
    Emf,
    /// An email message or mailbox: as it is, then its decoded parts.
    Mime,
}

/// Text to scan, and how complete it is.
#[derive(Debug)]
pub struct Extracted<'a> {
    pub text: Cow<'a, [u8]>,
    pub kind: Kind,
    /// Something was not read because of a limit.
    pub truncated: bool,
    /// Entries that couldn't be read (encrypted, unsupported, overlapping,
    /// corrupt).
    pub skipped: u32,
}

/// The text of `bytes`, within `limits`.
pub fn text(bytes: &[u8], limits: Limits) -> Extracted<'_> {
    let mut x = Extractor {
        limits,
        out: vec![],
        inflated: 0,
        truncated: false,
        skipped: 0,
    };
    let kind = x.any(bytes, 0);
    if kind == Kind::Raw && !x.truncated && x.out.len() == bytes.len() {
        return Extracted {
            text: Cow::Borrowed(bytes),
            kind,
            truncated: false,
            skipped: 0,
        };
    }
    Extracted {
        text: Cow::Owned(x.out),
        kind,
        truncated: x.truncated,
        skipped: x.skipped,
    }
}

struct Extractor {
    limits: Limits,
    out: Vec<u8>,
    inflated: usize,
    truncated: bool,
    skipped: u32,
}

impl Extractor {
    fn room(&self) -> usize {
        self.limits.max_text.saturating_sub(self.out.len())
    }

    /// Append, within the limit.
    fn push(&mut self, b: &[u8]) {
        let room = self.room();
        if b.len() > room {
            self.truncated = true;
        }
        self.out.extend_from_slice(&b[..b.len().min(room)]);
    }

    fn any(&mut self, bytes: &[u8], depth: u32) -> Kind {
        let kind = self.one(bytes, depth);
        // Whatever it was read as, its encoded parts too (an email message
        // is scanned as it is, then decoded): nothing hides by looking like
        // another kind of file.
        if mime::has_parts(bytes) && self.mime(bytes, depth) && kind == Kind::Raw {
            return Kind::Mime;
        }
        kind
    }

    /// `bytes`, read as the one kind of file it looks like.
    fn one(&mut self, bytes: &[u8], depth: u32) -> Kind {
        if pdf::is_pdf(bytes) && self.pdf(bytes, depth) {
            // A file that is also a zip: its entries too.
            if zip_entries(bytes).is_some() && depth < MAX_DEPTH {
                self.push(b"\n");
                let _ = self.zip(bytes, depth);
            }
            return Kind::Pdf;
        }
        if emf::is_emf(bytes) && self.emf(bytes) {
            // A file that is also a zip: its entries too.
            if zip_entries(bytes).is_some() && depth < MAX_DEPTH {
                self.push(b"\n");
                let _ = self.zip(bytes, depth);
            }
            return Kind::Emf;
        }
        if let Some(entries) = zip_entries(bytes) {
            if depth >= MAX_DEPTH {
                // Not opened: say so.
                self.truncated = true;
            } else if entries > self.limits.max_entries as u64 {
                self.truncated = true;
            } else if let Some(kind) = self.zip(bytes, depth) {
                return kind;
            }
        }
        if let Some(le) = utf16_bom(bytes) {
            self.utf16(&bytes[2..], le);
            return Kind::Utf16;
        }
        self.push(bytes);
        Kind::Raw
    }

    /// `None` if it isn't a readable zip (then it's scanned raw).
    fn zip(&mut self, bytes: &[u8], depth: u32) -> Option<Kind> {
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).ok()?;
        let office = archive.index_for_name("[Content_Types].xml").is_some();
        // Data ranges already read: entries sharing data are read once.
        let mut seen: Vec<(u64, u64)> = vec![];
        for i in 0..archive.len() {
            let budget = self.limits.max_inflated.saturating_sub(self.inflated);
            if self.room() == 0 || budget == 0 {
                self.truncated = true;
                break;
            }
            let mut entry = match archive.by_index(i) {
                Ok(e) => e,
                Err(_) => {
                    self.skipped += 1;
                    continue;
                }
            };
            if entry.is_dir() {
                continue;
            }
            let start = entry.header_start();
            let end = entry
                .data_start()
                .unwrap_or(start)
                .saturating_add(entry.compressed_size());
            if seen
                .iter()
                .any(|&(s, e)| start < e && s < end.max(start + 1))
            {
                self.skipped += 1;
                continue;
            }
            seen.push((start, end.max(start + 1)));
            if entry.encrypted()
                || !matches!(
                    entry.compression(),
                    zip::CompressionMethod::Stored | zip::CompressionMethod::Deflated
                )
            {
                self.skipped += 1;
                continue;
            }
            let name = entry.name().map(|n| n.into_owned()).unwrap_or_default();
            let cap = self.limits.max_part.min(budget);
            let mut buf = vec![];
            // One byte more than allowed tells a cut-off entry apart.
            let read = (&mut entry).take(cap as u64 + 1).read_to_end(&mut buf);
            self.inflated += buf.len();
            if read.is_err() {
                self.skipped += 1;
                continue;
            }
            if buf.len() > cap {
                self.truncated = true;
                buf.truncate(cap);
            }
            drop(entry);
            let lower = name.to_ascii_lowercase();
            // XPS pages (`.fpage`), as the spooler keeps XPS jobs, hold
            // their text in attributes.
            if lower.ends_with(".xml") || lower.ends_with(".rels") || lower.ends_with(".fpage") {
                self.xml(&buf);
            } else {
                self.any(&buf, depth + 1);
            }
            self.push(b"\n");
        }
        Some(if office { Kind::Office } else { Kind::Zip })
    }

    /// The text of an XML part: every text node, with Office cells and
    /// paragraphs kept apart so that a label and its value stay on one line
    /// ("SSN<tab>123-45-6789"), then comments and attribute values one to a
    /// line (kept out of the text's flow so they don't come between a label
    /// and its value). What can't be parsed is scanned as it is.
    fn xml(&mut self, xml: &[u8]) {
        let mut reader = quick_xml::Reader::from_reader(xml);
        reader.config_mut().check_end_names = false;
        let mut out: Vec<u8> = vec![];
        let mut extra: Vec<u8> = vec![];
        let attrs = |extra: &mut Vec<u8>, e: &BytesStart| {
            for a in e.attributes().flatten() {
                if a.key.as_ref().starts_with("xmlns") {
                    continue;
                }
                let v = a
                    .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                    .unwrap_or(a.value);
                if !v.is_empty() {
                    extra.extend_from_slice(v.as_bytes());
                    extra.push(b'\n');
                }
            }
        };
        loop {
            let pos = reader.buffer_position() as usize;
            match reader.read_event() {
                Ok(Event::Start(e)) => attrs(&mut extra, &e),
                Ok(Event::End(e)) => match e.local_name().as_ref() {
                    "p" | "tr" | "row" | "si" => out.push(b'\n'),
                    "c" | "tc" => out.push(b'\t'),
                    _ => {}
                },
                Ok(Event::Empty(e)) => {
                    match e.local_name().as_ref() {
                        "br" | "cr" => out.push(b'\n'),
                        "tab" => out.push(b'\t'),
                        _ => {}
                    }
                    attrs(&mut extra, &e);
                }
                Ok(Event::Text(t)) => out.extend_from_slice(t.as_bytes()),
                Ok(Event::CData(t)) => out.extend_from_slice(t.as_bytes()),
                Ok(Event::Comment(t)) => {
                    extra.extend_from_slice(t.as_bytes());
                    extra.push(b'\n');
                }
                Ok(Event::GeneralRef(r)) => {
                    let c = match r.resolve_char_ref() {
                        Ok(Some(c)) => Some(c),
                        Ok(None) => match &*r {
                            "lt" => Some('<'),
                            "gt" => Some('>'),
                            "amp" => Some('&'),
                            "quot" => Some('"'),
                            "apos" => Some('\''),
                            // Entities a DTD would define: never expanded.
                            _ => None,
                        },
                        Err(_) => None,
                    };
                    if let Some(c) = c {
                        out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                    }
                }
                Ok(Event::Eof) => break,
                // Malformed: the rest as it is, so nothing goes unread.
                Err(_) => {
                    out.extend_from_slice(&xml[pos.min(xml.len())..]);
                    break;
                }
                Ok(_) => {}
            }
            if out.len() + extra.len() >= self.room() {
                self.truncated = true;
                break;
            }
        }
        self.push(&out);
        if !extra.is_empty() {
            self.push(b"\n");
            self.push(&extra);
        }
    }

    /// UTF-16 text as UTF-8, decoded only as far as there is room.
    fn utf16(&mut self, bytes: &[u8], le: bool) {
        let units = bytes.as_chunks::<2>().0.iter().map(|&c| {
            if le {
                u16::from_le_bytes(c)
            } else {
                u16::from_be_bytes(c)
            }
        });
        let mut buf = [0; 4];
        for c in char::decode_utf16(units) {
            let c = c.unwrap_or(char::REPLACEMENT_CHARACTER);
            let s = c.encode_utf8(&mut buf);
            if s.len() > self.room() {
                self.truncated = true;
                return;
            }
            self.out.extend_from_slice(s.as_bytes());
        }
    }
}

fn utf16_bom(bytes: &[u8]) -> Option<bool> {
    match bytes {
        [0xFF, 0xFE, ..] => Some(true),
        [0xFE, 0xFF, ..] => Some(false),
        _ => None,
    }
}

/// If `bytes` looks like a zip, how many entries it says it has. A zip is
/// found by its end record, so one with data in front of it (a
/// self-extractor) is found too.
fn zip_entries(bytes: &[u8]) -> Option<u64> {
    const EOCD: &[u8] = b"PK\x05\x06";
    let tail = bytes.len().saturating_sub(22 + 0xFFFF);
    let at = tail + bytes[tail..].windows(4).rposition(|w| w == EOCD)?;
    let eocd = bytes.get(at..at + 22)?;
    let n = u64::from(u16::from_le_bytes([eocd[10], eocd[11]]));
    if n != 0xFFFF {
        return Some(n);
    }
    // Zip64: the locator just before points at the zip64 end record.
    let loc = bytes.get(at.checked_sub(20)?..at)?;
    if !loc.starts_with(b"PK\x06\x07") {
        return Some(n);
    }
    let off = usize::try_from(u64::from_le_bytes(loc[8..16].try_into().ok()?)).ok()?;
    let rec = bytes.get(off..off.checked_add(40)?)?;
    if !rec.starts_with(b"PK\x06\x06") {
        // A zip64 count we can't find: treat it as too many to open.
        return Some(u64::MAX);
    }
    Some(u64::from_le_bytes(rec[32..40].try_into().ok()?))
}
