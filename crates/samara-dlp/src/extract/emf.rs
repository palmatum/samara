// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Text from Windows metafiles (EMF, [MS-EMF]), and from EMF spool files
//! ([MS-EMFSPOOL]): what the Windows spooler keeps of a job printed through
//! a GDI driver, one EMF per page.
//!
//! An EMF is found by its header record (` EMF` 40 bytes in), anywhere in
//! the input, so a spool file's own records needn't be understood. Its
//! records are then walked in order, each length checked against what is
//! left: a damaged one ends the page, and the search goes on after it.
//! Every byte is looked at a bounded number of times.
//!
//! What isn't drawn text is scanned too, so a file can't hide text by
//! looking like a metafile: everything outside the text records read
//! (other records, bytes between or after pages), as its runs of printable
//! ASCII, single-byte and UTF-16. The output is at most twice the input.
//!
//! Text is what the text-drawing records hold as characters
//! (`EMR_EXTTEXTOUTW`, `EMR_EXTTEXTOUTA`, `EMR_SMALLTEXTOUT`). Text drawn
//! as glyph indices (`ETO_GLYPH_INDEX`, which browsers use), in EMF+
//! records, or as paths, isn't seen. Words and lines are kept apart from
//! where each run is drawn and how far its characters advance.

use super::Extractor;

const EMR_HEADER: u32 = 1;
const EMR_EOF: u32 = 14;
const EMR_EXTTEXTOUTA: u32 = 83;
const EMR_EXTTEXTOUTW: u32 = 84;
const EMR_SMALLTEXTOUT: u32 = 108;
/// The characters are glyph indices, not text.
const ETO_GLYPH_INDEX: u32 = 0x10;
/// Two advances per character (x and y).
const ETO_PDY: u32 = 0x2000;
/// `EMR_SMALLTEXTOUT`: no bounds rectangle.
const ETO_NO_RECT: u32 = 0x100;
/// `EMR_SMALLTEXTOUT`: one byte per character.
const ETO_SMALL_CHARS: u32 = 0x200;
const SIGNATURE: &[u8] = b" EMF";
/// Where the signature is in the header record.
const SIGNATURE_AT: usize = 40;
/// An EMF spool file's first record: its version, 0x00010000.
const SPOOL_VERSION: &[u8] = &[0, 0, 1, 0];
/// The shortest run of characters outside drawn text that is scanned.
const MIN_RUN: usize = 4;

fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    let s = b.get(i..i.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn i32_at(b: &[u8], i: usize) -> Option<i32> {
    u32_at(b, i).map(|v| v as i32)
}

/// Whether an EMF header record starts at `at`.
fn header_at(b: &[u8], at: usize) -> bool {
    u32_at(b, at) == Some(EMR_HEADER)
        && u32_at(b, at + 4).is_some_and(|n| n >= 88 && n.is_multiple_of(4))
        && b.get(at + SIGNATURE_AT..at + SIGNATURE_AT + 4) == Some(SIGNATURE)
}

/// Whether `bytes` is an EMF or an EMF spool file.
pub(super) fn is_emf(bytes: &[u8]) -> bool {
    header_at(bytes, 0) || bytes.starts_with(SPOOL_VERSION)
}

/// A run of text, as drawn.
struct Run<'r> {
    x: i32,
    y: i32,
    /// UTF-16 units (little-endian) or single bytes.
    chars: &'r [u8],
    wide: bool,
    /// The characters' advances, if the record has them.
    advance: Option<i64>,
}

/// Where the last run ended, to tell whether the next is a new word or
/// line.
#[derive(Default)]
struct Pen {
    started: bool,
    y: i32,
    end: Option<i64>,
    /// The last run's average advance per character.
    em: i64,
}

impl Extractor {
    /// The text of every EMF in `bytes`, a page to a line or more, then the
    /// text in everything else. `false` if there is none (then it is
    /// scanned as it is).
    pub(super) fn emf(&mut self, bytes: &[u8]) -> bool {
        let mut found = false;
        let mut from = 0;
        // The text records read, in order: everything else is scanned too.
        let mut read = vec![];
        while let Some(p) = find(bytes, SIGNATURE, from) {
            from = p + 1;
            let Some(at) = p.checked_sub(SIGNATURE_AT) else {
                continue;
            };
            if !header_at(bytes, at) {
                continue;
            }
            if found {
                self.push(b"\n");
            }
            found = true;
            from = from.max(self.page(bytes, at, &mut read));
            if self.room() == 0 {
                self.truncated = true;
                break;
            }
        }
        if found {
            // What isn't drawn text (other records, bytes after a page's
            // end or between pages, anything that only looks like a
            // metafile) isn't left out: its runs of text are scanned.
            let mut at = 0;
            for (start, end) in read.into_iter().chain([(bytes.len(), bytes.len())]) {
                self.strings(&bytes[at..start]);
                at = end;
            }
        }
        found
    }

    /// Runs of at least [`MIN_RUN`] printable ASCII characters in `b`, as
    /// single bytes and as UTF-16, a line each.
    fn strings(&mut self, b: &[u8]) {
        let printable = |c: u8| matches!(c, 0x20..=0x7e | b'\t' | b'\n' | b'\r');
        let mut out = vec![];
        let mut run = vec![];
        let flush = |run: &mut Vec<u8>, out: &mut Vec<u8>| {
            if run.len() >= MIN_RUN {
                out.push(b'\n');
                out.append(run);
            }
            run.clear();
        };
        for &c in b {
            if printable(c) {
                run.push(c);
            } else {
                flush(&mut run, &mut out);
            }
        }
        flush(&mut run, &mut out);
        for align in 0..2 {
            for u in b.get(align..).unwrap_or_default().as_chunks::<2>().0 {
                if u[1] == 0 && printable(u[0]) {
                    run.push(u[0]);
                } else {
                    flush(&mut run, &mut out);
                }
            }
            flush(&mut run, &mut out);
        }
        self.push(&out);
    }

    /// One EMF's text, from its header at `at`; where its records end.
    fn page(&mut self, b: &[u8], at: usize, read: &mut Vec<(usize, usize)>) -> usize {
        let mut i = at;
        let mut pen = Pen::default();
        while let (Some(kind), Some(size)) = (u32_at(b, i), u32_at(b, i + 4)) {
            let size = size as usize;
            if size < 8 || !size.is_multiple_of(4) {
                break;
            }
            let Some(rec) = b.get(i..i.saturating_add(size)) else {
                break;
            };
            let start = i;
            i += size;
            if kind == EMR_EOF {
                break;
            }
            if let Some(run) = run(kind, rec) {
                self.draw(&mut pen, &run);
                read.push((start, i));
            }
        }
        i
    }

    fn draw(&mut self, pen: &mut Pen, run: &Run) {
        let n = if run.wide {
            run.chars.len() / 2
        } else {
            run.chars.len()
        };
        if n == 0 {
            return;
        }
        if pen.started {
            let x = i64::from(run.x);
            if run.y != pen.y {
                self.push(b"\n");
            } else if pen.end.is_none_or(|end| x < end || x - end > pen.em / 4) {
                // A gap, or back to the left (another column): a new word.
                self.push(b" ");
            }
        }
        pen.started = true;
        pen.y = run.y;
        pen.end = run.advance.map(|a| i64::from(run.x) + a);
        pen.em = run.advance.map_or(0, |a| a.abs() / n as i64);
        let mut buf = [0; 4];
        if run.wide {
            let units = run
                .chars
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c));
            for c in char::decode_utf16(units) {
                let c = c.unwrap_or(char::REPLACEMENT_CHARACTER);
                self.push(c.encode_utf8(&mut buf).as_bytes());
            }
        } else {
            for &c in run.chars {
                // The ANSI code page isn't known: Latin-1, which keeps
                // digits and ASCII letters.
                self.push(char::from(c).encode_utf8(&mut buf).as_bytes());
            }
        }
    }
}

/// The text a record draws, if it is a text record holding characters
/// that are all inside it.
fn run(kind: u32, rec: &[u8]) -> Option<Run<'_>> {
    match kind {
        EMR_EXTTEXTOUTW | EMR_EXTTEXTOUTA => {
            // EMRTEXT, after the bounds, graphics mode and scales.
            let x = i32_at(rec, 36)?;
            let y = i32_at(rec, 40)?;
            let n = u32_at(rec, 44)? as usize;
            let off = u32_at(rec, 48)? as usize;
            let options = u32_at(rec, 52)?;
            let off_dx = u32_at(rec, 72)? as usize;
            if options & ETO_GLYPH_INDEX != 0 {
                return None;
            }
            let wide = kind == EMR_EXTTEXTOUTW;
            let len = if wide { n.checked_mul(2)? } else { n };
            let chars = rec.get(off..off.checked_add(len)?)?;
            let per = if options & ETO_PDY != 0 { 2 } else { 1 };
            Some(Run {
                x,
                y,
                chars,
                wide,
                advance: advance(rec, off_dx, n, per),
            })
        }
        EMR_SMALLTEXTOUT => {
            let x = i32_at(rec, 8)?;
            let y = i32_at(rec, 12)?;
            let n = u32_at(rec, 16)? as usize;
            let options = u32_at(rec, 20)?;
            if options & ETO_GLYPH_INDEX != 0 {
                return None;
            }
            let off: usize = if options & ETO_NO_RECT != 0 { 36 } else { 52 };
            let wide = options & ETO_SMALL_CHARS == 0;
            let len = if wide { n.checked_mul(2)? } else { n };
            let chars = rec.get(off..off.checked_add(len)?)?;
            Some(Run {
                x,
                y,
                chars,
                wide,
                advance: None,
            })
        }
        _ => None,
    }
}

/// The sum of a run's `n` horizontal advances at `off`, each followed by
/// `per - 1` others; `None` if they aren't all inside the record.
fn advance(rec: &[u8], off: usize, n: usize, per: usize) -> Option<i64> {
    if off == 0 {
        return None;
    }
    let end = off.checked_add(n.checked_mul(4 * per)?)?;
    let dx = rec.get(off..end)?;
    Some(
        dx.as_chunks::<4>()
            .0
            .iter()
            .step_by(per)
            .map(|&c| i64::from(i32::from_le_bytes(c)))
            .sum(),
    )
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    hay.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

#[cfg(test)]
mod tests;
