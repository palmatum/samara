// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Fonts embedded in metafiles, read for one thing: the character each
//! glyph draws, so that text drawn as glyph indices can be read.
//!
//! The Windows spooler embeds the fonts a job uses that the printer's side
//! might not have (private and downloaded fonts) in the job's EMF pages,
//! as `EMR_COMMENT_EMFSPOOL` records (see [MS-EMFSPOOL]): a whole
//! TrueType font (`EMRI_ENGINE_FONT`), or a subset of one with later
//! glyphs added page by page (`EMRI_SUBSET_FONT`, `EMRI_DELTA_FONT`).
//! Windows' subsetter keeps each glyph's index and the cmap entries of the
//! glyphs it keeps, so a font's cmap, reversed, maps the glyph indices a
//! page draws back to text. A subset and its deltas are merged by their
//! font id. Type 1 fonts, compressed font packages and glyphs no cmap
//! entry reaches (ligatures, alternates) aren't read.
//!
//! Fonts are untrusted, so:
//! - at most [`MAX_FONTS`] are kept, holding at most [`MAX_GLYPHS`]
//!   glyphs between them (and 8 KiB each to know which glyphs it maps);
//! - every step of reading them (a table, a cmap subtable, segment, group
//!   or code, a name) is charged to [`MAX_WORK`] for the whole file;
//! - cmap segments and groups must ascend without overlapping, as the
//!   format requires, so no code is visited twice in a subtable;
//! - everything is read through bounds-checked slices: a font that lies
//!   gives up what it has, never a panic.
//!
//! When a limit stops a font being read, `cut` says so.

use std::collections::HashMap;

/// Fonts kept from one file.
pub const MAX_FONTS: usize = 64;
/// Glyphs mapped to text, in all fonts together.
pub const MAX_GLYPHS: usize = 1 << 18;
/// Steps for reading all of a file's fonts.
pub const MAX_WORK: usize = 1 << 22;
/// Faces read from a TrueType collection.
const MAX_FACES: usize = 16;
/// Names kept for a font (its family and full names).
const MAX_NAMES: usize = 16;
/// Characters kept of a name: a font is asked for by a name of at most 31.
const NAME_LEN: usize = 64;

const EMRI_ENGINE_FONT: u32 = 2;
const EMRI_SUBSET_FONT: u32 = 7;
const EMRI_DELTA_FONT: u32 = 8;

fn u16_be(b: &[u8], i: usize) -> Option<u16> {
    let s = b.get(i..i.checked_add(2)?)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

fn u32_be(b: &[u8], i: usize) -> Option<u32> {
    let s = b.get(i..i.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn u32_le(b: &[u8], i: usize) -> Option<u32> {
    let s = b.get(i..i.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// A font a page asks for: by name and style, and by the id the spooler
/// gave the font (`EMR_FORCEUFIMAPPING`), if it did.
pub struct Want<'w> {
    /// Lowercase, without a leading `@` (vertical writing).
    pub face: &'w str,
    pub bold: bool,
    pub italic: bool,
    pub ufi: Option<u32>,
}

/// A font's name as asked for or as the font has it: lowercase, without
/// a leading `@`, at most [`NAME_LEN`] characters.
pub fn name_key(units: impl Iterator<Item = u16>) -> String {
    let s: String = char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .take_while(|&c| c != '\0')
        .take(NAME_LEN)
        .flat_map(char::to_lowercase)
        .collect();
    s.strip_prefix('@').unwrap_or(&s).to_string()
}

struct Font {
    /// The font's id: the checksum of its file ([MS-EMF] 2.2.27).
    ufi: u32,
    /// The face in a collection.
    face: usize,
    names: Vec<String>,
    bold: bool,
    italic: bool,
    map: HashMap<u16, char>,
    /// The glyphs mapped, a bit each: a glyph met again costs a bit test.
    seen: Vec<u64>,
}

/// The fonts embedded in one file.
#[derive(Default)]
pub struct Fonts {
    fonts: Vec<Font>,
    glyphs: usize,
    work: usize,
    by_ufi: HashMap<u32, Vec<usize>>,
    by_name: HashMap<String, Vec<usize>>,
    /// A limit stopped a font from being read whole.
    pub cut: bool,
}

impl Fonts {
    pub fn is_empty(&self) -> bool {
        self.fonts.is_empty()
    }

    /// Charge `n` steps; `false` once the budget is spent.
    fn charge(&mut self, n: usize) -> bool {
        self.work = self.work.saturating_add(n);
        if self.work > MAX_WORK {
            self.cut = true;
            return false;
        }
        true
    }

    /// The font definition records in an `EMR_COMMENT_EMFSPOOL`'s data.
    pub fn records(&mut self, b: &[u8]) {
        let mut at = 0;
        while let (Some(id), Some(size)) = (u32_le(b, at), u32_le(b, at + 4)) {
            let end = at.saturating_add(8).saturating_add(size as usize);
            let rec = &b[at..end.min(b.len())];
            match id {
                EMRI_ENGINE_FONT => self.engine(rec),
                EMRI_SUBSET_FONT | EMRI_DELTA_FONT => {
                    if let (Some(ufi), Some(data)) = (u32_le(rec, 8), rec.get(16..)) {
                        self.add(data, ufi);
                    }
                }
                _ => {}
            }
            if !self.charge(1) || end >= b.len() {
                break;
            }
            // Records are padded to 4 bytes.
            at = end.next_multiple_of(4);
        }
    }

    /// `EMRI_ENGINE_FONT`: a whole font, the first of its files.
    fn engine(&mut self, rec: &[u8]) {
        let (Some(0), Some(n @ 1..)) = (u32_le(rec, 8), u32_le(rec, 12)) else {
            return;
        };
        let Some(size) = u32_le(rec, 16) else {
            return;
        };
        let Some(start) = (n as usize)
            .checked_mul(4)
            .and_then(|s| s.checked_add(16))
            .map(|s| s.next_multiple_of(8))
        else {
            return;
        };
        let Some(file) = rec.get(start..start.saturating_add(size as usize)) else {
            return;
        };
        if !self.charge(file.len() / 64) {
            return;
        }
        // Its id, as GDI computes it.
        let mut sum = 0u32;
        for w in file.as_chunks::<4>().0 {
            sum = sum.wrapping_mul(257).wrapping_add(u32::from_le_bytes(*w));
        }
        self.add(file, sum.max(2));
    }

    /// A font file (or collection), merged into the font with the same id
    /// and face if there is one: a subset and the deltas that extend it.
    fn add(&mut self, data: &[u8], ufi: u32) {
        let faces: Vec<usize> = if data.starts_with(b"ttcf") {
            let n = u32_be(data, 8).unwrap_or(0) as usize;
            (0..n.min(MAX_FACES))
                .map_while(|i| u32_be(data, 12 + 4 * i).map(|o| o as usize))
                .collect()
        } else {
            vec![0]
        };
        for (face, off) in faces.into_iter().enumerate() {
            let at = match self
                .fonts
                .iter()
                .position(|f| f.ufi == ufi && f.face == face)
            {
                Some(at) => at,
                None if self.fonts.len() < MAX_FONTS => {
                    self.fonts.push(Font {
                        ufi,
                        face,
                        names: vec![],
                        bold: false,
                        italic: false,
                        map: HashMap::new(),
                        seen: vec![0; 1024],
                    });
                    self.fonts.len() - 1
                }
                None => {
                    self.cut = true;
                    return;
                }
            };
            if !self.face(data, off, at) {
                return;
            }
        }
    }

    /// One face, from its table directory at `off`, into font `at`.
    /// `false` once the budget is spent.
    fn face(&mut self, data: &[u8], off: usize, at: usize) -> bool {
        let Some(version) = u32_be(data, off) else {
            return true;
        };
        if !matches!(version, 0x0001_0000 | 0x7472_7565 | 0x4F54_544F) {
            // Not TrueType or OpenType: a compressed package, Type 1.
            return true;
        }
        let n = u16_be(data, off + 4).unwrap_or(0) as usize;
        if !self.charge(n) {
            return false;
        }
        let (mut cmap, mut name, mut head) = (None, None, None);
        for i in 0..n {
            let e = off + 12 + 16 * i;
            let (Some(tag), Some(o), Some(len)) =
                (u32_be(data, e), u32_be(data, e + 8), u32_be(data, e + 12))
            else {
                break;
            };
            let table = data.get(o as usize..(o as usize).saturating_add(len as usize));
            match &tag.to_be_bytes() {
                b"cmap" => cmap = table,
                b"name" => name = table,
                b"head" => head = table,
                _ => {}
            }
        }
        if let Some(style) = head.and_then(|h| u16_be(h, 44)) {
            self.fonts[at].bold = style & 1 != 0;
            self.fonts[at].italic = style & 2 != 0;
        }
        if let Some(t) = name
            && !self.names(t, at)
        {
            return false;
        }
        match cmap {
            Some(t) => self.cmap(t, at),
            None => true,
        }
    }

    /// The family and full names in a `name` table.
    fn names(&mut self, t: &[u8], at: usize) -> bool {
        let n = u16_be(t, 2).unwrap_or(0) as usize;
        let strings = u16_be(t, 4).unwrap_or(0) as usize;
        if !self.charge(n) {
            return false;
        }
        for i in 0..n {
            let r = 6 + 12 * i;
            let (Some(platform), Some(id), Some(len), Some(o)) = (
                u16_be(t, r),
                u16_be(t, r + 6),
                u16_be(t, r + 8),
                u16_be(t, r + 10),
            ) else {
                break;
            };
            if !matches!(id, 1 | 4 | 16) {
                continue;
            }
            let start = strings + o as usize;
            let Some(s) = t.get(start..start + (len as usize).min(2 * NAME_LEN)) else {
                continue;
            };
            let key = match platform {
                // Unicode and Windows: UTF-16, big-endian.
                0 | 3 => name_key(s.as_chunks::<2>().0.iter().map(|&c| u16::from_be_bytes(c))),
                // Macintosh: Roman, which is ASCII as far as names go.
                1 => name_key(s.iter().map(|&c| u16::from(c))),
                _ => continue,
            };
            let names = &mut self.fonts[at].names;
            if !key.is_empty() && !names.contains(&key) && names.len() < MAX_NAMES {
                names.push(key);
            }
        }
        true
    }

    /// The glyph-to-character map, from the `cmap` table's Unicode
    /// subtables (fullest first) then its symbol one. A glyph keeps the
    /// first character found for it: within a subtable, the lowest.
    fn cmap(&mut self, t: &[u8], at: usize) -> bool {
        let n = u16_be(t, 2).unwrap_or(0) as usize;
        if !self.charge(n) {
            return false;
        }
        let mut subtables = vec![];
        for i in 0..n {
            let r = 4 + 8 * i;
            let (Some(platform), Some(encoding), Some(o)) =
                (u16_be(t, r), u16_be(t, r + 2), u32_be(t, r + 4))
            else {
                break;
            };
            let rank = match (platform, encoding) {
                (3, 10) | (0, 4) | (0, 6) => 0,
                (3, 1) | (0, 0..=3) => 1,
                (3, 0) => 2,
                _ => continue,
            };
            subtables.push((rank, o));
        }
        // Each subtable once, however many records name it, and in
        // whichever kind ranks first; then fullest first.
        subtables.sort_unstable_by_key(|&(rank, o)| (o, rank));
        subtables.dedup_by_key(|&mut (_, o)| o);
        subtables.sort_unstable();
        for (rank, o) in subtables {
            let Some(s) = t.get(o as usize..) else {
                continue;
            };
            let symbol = rank == 2;
            let done = match u16_be(s, 0) {
                Some(4) => self.format4(s, at, symbol),
                Some(12) => self.format12(s, at),
                Some(6) => self.format6(s, at, symbol),
                _ => true,
            };
            if !done {
                return false;
            }
        }
        true
    }

    /// Map `glyph` to `code`, if it has no character yet. `false` once a
    /// limit is reached.
    fn put(&mut self, at: usize, glyph: u32, code: u32, symbol: bool) -> bool {
        if !self.charge(1) {
            return false;
        }
        // A symbol font's codes are its characters moved up to 0xF0xx.
        let code = if symbol && (0xF000..=0xF0FF).contains(&code) {
            code - 0xF000
        } else {
            code
        };
        let (Ok(glyph), Some(c)) = (u16::try_from(glyph), char::from_u32(code)) else {
            return true;
        };
        let (word, bit) = (usize::from(glyph / 64), 1u64 << (glyph % 64));
        let font = &mut self.fonts[at];
        if glyph == 0 || c.is_control() || font.seen[word] & bit != 0 {
            return true;
        }
        if self.glyphs >= MAX_GLYPHS {
            self.cut = true;
            return false;
        }
        font.seen[word] |= bit;
        font.map.insert(glyph, c);
        self.glyphs += 1;
        true
    }

    /// Segments of 16-bit codes, each mapped by a delta or through an
    /// array.
    fn format4(&mut self, s: &[u8], at: usize, symbol: bool) -> bool {
        let segs = u16_be(s, 6).unwrap_or(0) as usize / 2;
        let ends = 14;
        let starts = ends + 2 * segs + 2;
        let deltas = starts + 2 * segs;
        let ranges = deltas + 2 * segs;
        let mut last: Option<u16> = None;
        for i in 0..segs {
            if !self.charge(1) {
                return false;
            }
            let (Some(end), Some(start), Some(delta), Some(range)) = (
                u16_be(s, ends + 2 * i),
                u16_be(s, starts + 2 * i),
                u16_be(s, deltas + 2 * i),
                u16_be(s, ranges + 2 * i),
            ) else {
                break;
            };
            // Segments ascend and don't overlap: one that doesn't is
            // dropped, so no code is looked at twice.
            if end < start || last.is_some_and(|l| start <= l) {
                continue;
            }
            last = Some(end);
            // Every code is charged, mapped or not.
            if !self.charge(usize::from(end - start) + 1) {
                return false;
            }
            for c in start..=end {
                let g = if range == 0 {
                    c.wrapping_add(delta)
                } else {
                    let a = ranges + 2 * i + range as usize + 2 * (c - start) as usize;
                    match u16_be(s, a) {
                        Some(0) | None => continue,
                        Some(g) => g.wrapping_add(delta),
                    }
                };
                if c != 0xFFFF && !self.put(at, u32::from(g), u32::from(c), symbol) {
                    return false;
                }
            }
        }
        true
    }

    /// Groups of codes mapped to runs of glyphs.
    fn format12(&mut self, s: &[u8], at: usize) -> bool {
        let n = u32_be(s, 12).unwrap_or(0) as usize;
        let mut last: Option<u32> = None;
        for i in 0..n {
            if !self.charge(1) {
                return false;
            }
            let g = 16 + 12 * i;
            let (Some(start), Some(end), Some(glyph)) =
                (u32_be(s, g), u32_be(s, g + 4), u32_be(s, g + 8))
            else {
                break;
            };
            if end < start || end > 0x10_FFFF || last.is_some_and(|l| start <= l) {
                continue;
            }
            last = Some(end);
            // Glyph indices are 16-bit: codes past the last one map to
            // nothing.
            if glyph > 0xFFFF {
                continue;
            }
            let span = (end - start).min(0xFFFF - glyph);
            for k in 0..=span {
                if !self.put(at, glyph + k, start + k, false) {
                    return false;
                }
            }
        }
        true
    }

    /// One run of codes, each with its glyph.
    fn format6(&mut self, s: &[u8], at: usize, symbol: bool) -> bool {
        let (Some(first), Some(n)) = (u16_be(s, 6), u16_be(s, 8)) else {
            return true;
        };
        for k in 0..n {
            let Some(g) = u16_be(s, 10 + 2 * k as usize) else {
                break;
            };
            let code = u32::from(first) + u32::from(k);
            if !self.put(at, u32::from(g), code, symbol) {
                return false;
            }
        }
        true
    }

    /// Index the fonts by id and name, once they are all read.
    pub fn finish(&mut self) {
        for (i, f) in self.fonts.iter().enumerate() {
            self.by_ufi.entry(f.ufi).or_default().push(i);
            for n in &f.names {
                self.by_name.entry(n.clone()).or_default().push(i);
            }
        }
    }

    /// The font a page means, if exactly one embedded font fits: the one
    /// with its id, else by name; several are told apart by name, then by
    /// style. `None` if none does, or if it can't be told which. Allocates
    /// nothing, and looks at each candidate a bounded number of times.
    pub fn resolve(&self, want: &Want) -> Option<usize> {
        let fit: &[usize] = match want.ufi.and_then(|u| self.by_ufi.get(&u)) {
            Some(by_ufi) => by_ufi,
            None => self.by_name.get(want.face).map_or(&[][..], Vec::as_slice),
        };
        let named = |i: &usize| self.fonts[*i].names.iter().any(|n| n == want.face);
        let styled =
            |i: &usize| self.fonts[*i].bold == want.bold && self.fonts[*i].italic == want.italic;
        // Narrow by name, then by style, each only if some candidate passes.
        let by_name = fit.len() > 1 && fit.iter().any(named);
        let pass = |i: &usize| !by_name || named(i);
        let by_style = fit.len() > 1 && fit.iter().any(|i| pass(i) && styled(i));
        let mut it = fit.iter().filter(|i| pass(i) && (!by_style || styled(i)));
        match (it.next(), it.next()) {
            (Some(&one), None) => Some(one),
            _ => None,
        }
    }

    /// The character glyph `g` of font `font` draws, if its cmap says.
    pub fn glyph(&self, font: usize, g: u16) -> Option<char> {
        self.fonts.get(font)?.map.get(&g).copied()
    }
}
