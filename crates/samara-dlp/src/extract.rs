// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Text from file contents, for scanning.
//!
//! The input is untrusted: a file a user is copying out. Everything is
//! bounded by [`Limits`]. Output stops at `max_text`, each zip entry is
//! read at most `max_part` bytes (so a zip bomb inflates no further than
//! that), at most `max_entries` entries are looked at, and archives are
//! opened at most [`MAX_DEPTH`] deep. Only stored and deflated entries are
//! read; encrypted ones are skipped and counted. XML is read as a stream
//! (no tree, no DTD, no entity expansion beyond the five predefined ones).

use std::borrow::Cow;
use std::io::{Cursor, Read};

use quick_xml::events::Event;

/// Bounds on extraction.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Total text produced.
    pub max_text: usize,
    /// Bytes read from any one archive entry.
    pub max_part: usize,
    /// Entries looked at per archive.
    pub max_entries: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_text: 32 << 20,
            max_part: 16 << 20,
            max_entries: 5_000,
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
}

/// Text to scan, and how complete it is.
#[derive(Debug)]
pub struct Extracted<'a> {
    pub text: Cow<'a, [u8]>,
    pub kind: Kind,
    /// Something was cut off by a limit.
    pub truncated: bool,
    /// Entries that couldn't be read (encrypted, unsupported, corrupt).
    pub skipped: u32,
}

/// The text of `bytes`, within `limits`.
pub fn text(bytes: &[u8], limits: Limits) -> Extracted<'_> {
    let mut x = Extractor {
        limits,
        out: vec![],
        truncated: false,
        skipped: 0,
    };
    match x.any(bytes, 0) {
        Kind::Raw if bytes.len() <= limits.max_text => Extracted {
            text: Cow::Borrowed(bytes),
            kind: Kind::Raw,
            truncated: false,
            skipped: 0,
        },
        kind => Extracted {
            text: Cow::Owned(x.out),
            kind,
            truncated: x.truncated,
            skipped: x.skipped,
        },
    }
}

struct Extractor {
    limits: Limits,
    out: Vec<u8>,
    truncated: bool,
    skipped: u32,
}

const ZIP_MAGIC: &[u8] = b"PK\x03\x04";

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
        if bytes.starts_with(ZIP_MAGIC)
            && depth < MAX_DEPTH
            && let Some(kind) = self.zip(bytes, depth)
        {
            return kind;
        }
        if let Some(text) = utf16(bytes, self.room()) {
            self.push(text.as_bytes());
            return Kind::Utf16;
        }
        self.push(bytes);
        Kind::Raw
    }

    /// `None` if it isn't a readable zip (then it's scanned raw).
    fn zip(&mut self, bytes: &[u8], depth: u32) -> Option<Kind> {
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).ok()?;
        let office = archive.index_for_name("[Content_Types].xml").is_some();
        let n = archive.len();
        if n > self.limits.max_entries {
            self.truncated = true;
        }
        for i in 0..n.min(self.limits.max_entries) {
            if self.room() == 0 {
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
            let name = entry.name().map(|n| n.into_owned()).unwrap_or_default();
            let part = if office {
                office_part(&name)
            } else {
                Part::Any
            };
            if part == Part::Skip {
                continue;
            }
            if entry.encrypted()
                || !matches!(
                    entry.compression(),
                    zip::CompressionMethod::Stored | zip::CompressionMethod::Deflated
                )
            {
                self.skipped += 1;
                continue;
            }
            let cap = self.limits.max_part.min(self.room());
            let mut buf = vec![];
            // One byte more than allowed tells a cut-off entry apart.
            if (&mut entry)
                .take(cap as u64 + 1)
                .read_to_end(&mut buf)
                .is_err()
            {
                self.skipped += 1;
                continue;
            }
            if buf.len() > cap {
                self.truncated = true;
                buf.truncate(cap);
            }
            drop(entry);
            match part {
                Part::Xml => self.xml(&buf),
                _ => {
                    self.any(&buf, depth + 1);
                }
            }
            self.push(b"\n");
        }
        Some(if office { Kind::Office } else { Kind::Zip })
    }

    /// The text of an Office XML part: the contents of text (`t`) and value
    /// (`v`) elements, with cells and paragraphs kept apart so that a
    /// label and its value stay on one line ("SSN<tab>123-45-6789").
    fn xml(&mut self, xml: &[u8]) {
        let mut reader = quick_xml::Reader::from_reader(xml);
        reader.config_mut().check_end_names = false;
        let mut in_text = false;
        let mut out: Vec<u8> = vec![];
        loop {
            match reader.read_event() {
                Ok(Event::Start(e)) => {
                    in_text = matches!(e.local_name().as_ref(), "t" | "v");
                }
                Ok(Event::End(e)) => {
                    in_text = false;
                    match e.local_name().as_ref() {
                        "p" | "tr" | "row" | "si" => out.push(b'\n'),
                        "c" | "tc" => out.push(b'\t'),
                        _ => {}
                    }
                }
                Ok(Event::Empty(e)) => match e.local_name().as_ref() {
                    "br" | "cr" => out.push(b'\n'),
                    "tab" => out.push(b'\t'),
                    _ => {}
                },
                Ok(Event::Text(t)) if in_text => out.extend_from_slice(t.as_bytes()),
                Ok(Event::CData(t)) if in_text => out.extend_from_slice(t.as_bytes()),
                Ok(Event::GeneralRef(r)) if in_text => {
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
                // Cut off or malformed: keep what was read.
                Err(_) => {
                    self.skipped += 1;
                    break;
                }
                Ok(_) => {}
            }
            if out.len() >= self.room() {
                self.truncated = true;
                break;
            }
        }
        self.push(&out);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    /// An Office part holding document text.
    Xml,
    /// Not text (styles, images, settings).
    Skip,
    /// An entry of a plain zip, or a file embedded in an Office file.
    Any,
}

fn office_part(name: &str) -> Part {
    let text_parts = [
        "word/document",
        "word/header",
        "word/footer",
        "word/footnotes",
        "word/endnotes",
        "word/comments",
        "xl/sharedStrings",
        "xl/worksheets/sheet",
        "xl/comments",
        "ppt/slides/slide",
        "ppt/notesSlides/notesSlide",
    ];
    if name.ends_with(".xml") && text_parts.iter().any(|p| name.starts_with(p)) {
        Part::Xml
    } else if name.contains("/embeddings/") {
        // A spreadsheet pasted into a document.
        Part::Any
    } else {
        Part::Skip
    }
}

/// UTF-16 text with a byte-order mark, as UTF-8: at most `max` code units
/// are read (and `push` cuts the rest).
fn utf16(bytes: &[u8], max: usize) -> Option<String> {
    let le = match bytes {
        [0xFF, 0xFE, ..] => true,
        [0xFE, 0xFF, ..] => false,
        _ => return None,
    };
    let units = bytes[2..]
        .as_chunks::<2>()
        .0
        .iter()
        .take(max.saturating_add(1))
        .map(|&c| {
            if le {
                u16::from_le_bytes(c)
            } else {
                u16::from_be_bytes(c)
            }
        });
    Some(
        char::decode_utf16(units)
            .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect(),
    )
}
