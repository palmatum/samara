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
//! ASCII, single-byte and UTF-16. The output is at most about twice the
//! input.
//!
//! Text is what the text-drawing records hold as characters
//! (`EMR_EXTTEXTOUTW`, `EMR_EXTTEXTOUTA`, `EMR_SMALLTEXTOUT`, and EMF+'s
//! `EmfPlusDrawString` and `EmfPlusDrawDriverString`). Text drawn as glyph
//! indices (`ETO_GLYPH_INDEX`, which browsers and DirectWrite use) is read
//! through the font it is drawn in if the file embeds that font (see
//! `emf/font.rs`): the page's font objects are followed
//! (`EMR_EXTCREATEFONTINDIRECTW`, `EMR_SELECTOBJECT`, the spooler's
//! `EMR_FORCEUFIMAPPING`, EMF+ font objects) to know which. Without the
//! font (fonts installed on the device usually aren't embedded) there is
//! no telling what glyph indices draw: each page with glyphs it couldn't
//! read counts as skipped, and their records' bytes are scanned like any
//! other. Text drawn as paths isn't seen. Words and lines are kept apart
//! from where each run is drawn and how far its characters advance.

use std::collections::HashMap;

use super::Extractor;

mod font;
use font::{Fonts, Want, name_key};

const EMR_HEADER: u32 = 1;
const EMR_EOF: u32 = 14;
const EMR_SELECTOBJECT: u32 = 37;
const EMR_DELETEOBJECT: u32 = 40;
const EMR_COMMENT: u32 = 70;
const EMR_EXTCREATEFONTINDIRECTW: u32 = 82;
const EMR_EXTTEXTOUTA: u32 = 83;
const EMR_EXTTEXTOUTW: u32 = 84;
const EMR_SMALLTEXTOUT: u32 = 108;
const EMR_FORCEUFIMAPPING: u32 = 109;
/// Records that create a graphics object other than a font, in the same
/// table as fonts (pens, brushes, palettes, color spaces).
const EMR_CREATE_OTHER: [u32; 8] = [38, 39, 49, 93, 94, 95, 99, 122];
/// `EMR_SELECTOBJECT` of a stock object, and the stock objects that are
/// fonts.
const STOCK: u32 = 0x8000_0000;
const STOCK_FONTS: [u32; 7] = [10, 11, 12, 13, 14, 16, 17];
/// Font objects a page's table keeps.
const MAX_OBJECTS: usize = 65_536;
/// `EMR_COMMENT` kinds: spool records (embedded fonts), and EMF+ records.
const COMMENT_EMFSPOOL: u32 = 0;
const SPOOL_FONTS: u32 = 0x544F_4E46;
const COMMENT_EMFPLUS: u32 = 0x2B46_4D45;
const PLUS_OBJECT: u32 = 0x4008;
const PLUS_DRAW_STRING: u32 = 0x401C;
const PLUS_DRAW_DRIVER_STRING: u32 = 0x4036;
/// The EMF+ object type of a font.
const PLUS_FONT: u32 = 6;
/// EMF+ objects a page can have at once.
const PLUS_OBJECTS: usize = 64;
/// `EmfPlusDrawDriverString`: characters, not glyph indices.
const PLUS_CMAP_LOOKUP: u32 = 1;
/// `EmfPlusDrawDriverString`: only the first glyph's position is given.
const PLUS_REALIZED_ADVANCE: u32 = 4;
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

/// UTF-16 units, little-endian.
fn utf16(b: &[u8]) -> impl Iterator<Item = u16> + '_ {
    b.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c))
}

/// What a run draws.
enum Chars<'r> {
    /// UTF-16 units, little-endian.
    Utf16(&'r [u8]),
    /// Single bytes, in a code page that isn't known.
    Bytes(&'r [u8]),
    /// Glyph indices: 16-bit little-endian (`true`), or single bytes.
    Glyphs(&'r [u8], bool),
}

/// A run of text, as drawn.
struct Run<'r> {
    x: i32,
    y: i32,
    chars: Chars<'r>,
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

/// A font a page created, as it asks for it.
#[derive(Clone)]
struct FontObj {
    face: String,
    bold: bool,
    italic: bool,
    /// The font id the spooler said it is.
    ufi: Option<u32>,
    /// The embedded font it is, once looked for.
    found: Option<Option<usize>>,
}

impl FontObj {
    fn new(face: String, bold: bool, italic: bool) -> Self {
        Self {
            face,
            bold,
            italic,
            ufi: None,
            found: None,
        }
    }

    /// The embedded font this is, if exactly one fits.
    fn font(&mut self, fonts: &Fonts) -> Option<usize> {
        *self.found.get_or_insert_with(|| {
            if fonts.is_empty() {
                return None;
            }
            fonts.resolve(&Want {
                face: &self.face,
                bold: self.bold,
                italic: self.italic,
                ufi: self.ufi,
            })
        })
    }
}

/// One page's graphics state, as far as text needs it.
struct Page {
    pen: Pen,
    /// Font objects, by their index in the page's object table.
    objects: HashMap<u32, FontObj>,
    /// The table filled up: an object not in it may be a font.
    full: bool,
    /// The font selected, and its index.
    current: Option<(u32, FontObj)>,
    /// The font id the next text is drawn in (`EMR_FORCEUFIMAPPING`).
    pending: Option<u32>,
    /// EMF+ fonts, by object id (empty until a page has EMF+ objects).
    plus: Vec<Option<FontObj>>,
    /// Glyphs were drawn that couldn't be read.
    unread: bool,
}

impl Page {
    fn new() -> Self {
        Self {
            pen: Pen::default(),
            objects: HashMap::new(),
            full: false,
            current: None,
            pending: None,
            plus: Vec::new(),
            unread: false,
        }
    }

    /// The embedded font text is drawn in: the selected font, bound to the
    /// font id the spooler asked for, if it did.
    fn font(&mut self, fonts: &Fonts) -> Option<usize> {
        let pending = self.pending.take();
        let (ih, obj) = self.current.as_mut()?;
        if let Some(u) = pending {
            for o in [Some(&mut *obj), self.objects.get_mut(ih)]
                .into_iter()
                .flatten()
            {
                o.ufi = Some(u);
                o.found = None;
            }
        }
        obj.font(fonts)
    }

    /// A record that creates, deletes or selects an object, or names the
    /// font id of the next text.
    fn object(&mut self, kind: u32, rec: &[u8], fonts: &Fonts) {
        let Some(ih) = u32_at(rec, 8) else {
            return;
        };
        match kind {
            EMR_EXTCREATEFONTINDIRECTW => {
                // LOGFONTW: the weight, italic, then the face name.
                let (Some(weight), Some(&italic), Some(face)) =
                    (i32_at(rec, 28), rec.get(32), rec.get(40..104))
                else {
                    return;
                };
                if self.objects.len() < MAX_OBJECTS || self.objects.contains_key(&ih) {
                    let obj = FontObj::new(name_key(utf16(face)), weight >= 600, italic != 0);
                    self.objects.insert(ih, obj);
                } else {
                    self.full = true;
                }
            }
            EMR_SELECTOBJECT => {
                if ih & STOCK != 0 {
                    if STOCK_FONTS.contains(&(ih & !STOCK)) {
                        self.current = None;
                    }
                } else if let Some(o) = self.objects.get_mut(&ih) {
                    o.font(fonts);
                    self.current = Some((ih, o.clone()));
                } else if self.full {
                    self.current = None;
                }
            }
            EMR_FORCEUFIMAPPING => self.pending = Some(ih),
            // Deleted, or its index reused for another kind of object.
            _ => {
                self.objects.remove(&ih);
            }
        }
    }
}

impl Extractor {
    /// The text of every EMF in `bytes`, a page to a line or more, then the
    /// text in everything else. `false` if there is none (then it is
    /// scanned as it is).
    pub(super) fn emf(&mut self, bytes: &[u8]) -> bool {
        let fonts = embedded_fonts(bytes);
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
            from = from.max(self.page(bytes, at, &mut read, &fonts));
            if self.room() == 0 {
                self.truncated = true;
                break;
            }
        }
        if found {
            if fonts.cut {
                self.truncated = true;
            }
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

    /// One EMF's text, from its header at `at`; where its records end. A
    /// page with glyphs that couldn't be read counts as skipped.
    fn page(
        &mut self,
        b: &[u8],
        at: usize,
        read: &mut Vec<(usize, usize)>,
        fonts: &Fonts,
    ) -> usize {
        let mut p = Page::new();
        let end = walk(b, at, |kind, rec, start| match kind {
            EMR_EXTCREATEFONTINDIRECTW
            | EMR_SELECTOBJECT
            | EMR_DELETEOBJECT
            | EMR_FORCEUFIMAPPING => p.object(kind, rec, fonts),
            k if EMR_CREATE_OTHER.contains(&k) => p.object(kind, rec, fonts),
            EMR_COMMENT => {
                if u32_at(rec, 12) == Some(COMMENT_EMFPLUS) {
                    self.plus(&mut p, rec, start, read, fonts);
                }
            }
            _ => {
                if let Some(run) = run(kind, rec) {
                    let font = p.font(fonts);
                    let drawn = self.draw(&mut p.pen, &run, fonts, font);
                    if drawn != Drawn::Not {
                        read.push((start, start + rec.len()));
                    }
                    p.unread |= drawn != Drawn::Whole;
                }
            }
        });
        if p.unread {
            self.skipped = self.skipped.saturating_add(1);
        }
        end
    }

    /// The text drawn by the EMF+ records in the comment `rec`, at `start`.
    fn plus(
        &mut self,
        p: &mut Page,
        rec: &[u8],
        start: usize,
        read: &mut Vec<(usize, usize)>,
        fonts: &Fonts,
    ) {
        let end = u32_at(rec, 8).map_or(0, |n| (n as usize).saturating_add(12).min(rec.len()));
        let mut i = 16;
        while let (Some(head), Some(size)) = (u32_at(rec, i), u32_at(rec, i + 4)) {
            let size = size as usize;
            if size < 12 || !size.is_multiple_of(4) || size > end.saturating_sub(i) {
                break;
            }
            let r = &rec[i..i + size];
            let (kind, flags) = (head & 0xFFFF, head >> 16);
            let id = (flags & 0xFF) as usize;
            match kind {
                PLUS_OBJECT if id < PLUS_OBJECTS => {
                    // A font, if it is one and is whole; anything else
                    // takes its place.
                    let font = (flags >> 8) & 0x7F == PLUS_FONT && flags & 0x8000 == 0;
                    if p.plus.is_empty() {
                        p.plus.resize(PLUS_OBJECTS, None);
                    }
                    p.plus[id] = font.then(|| plus_font(r)).flatten();
                }
                PLUS_DRAW_STRING | PLUS_DRAW_DRIVER_STRING => {
                    if let Some(run) = plus_run(kind, r) {
                        let font = match p.plus.get_mut(id) {
                            Some(Some(f)) => f.font(fonts),
                            _ => None,
                        };
                        let drawn = self.draw(&mut p.pen, &run, fonts, font);
                        if drawn != Drawn::Not {
                            read.push((start + i, start + i + size));
                        }
                        p.unread |= drawn != Drawn::Whole;
                    }
                }
                _ => {}
            }
            i += size;
        }
    }

    /// Draw `run`, glyph indices through embedded font `font`. Glyphs with
    /// no font aren't drawn; ones the font doesn't map to text are drawn
    /// as U+FFFD.
    fn draw(&mut self, pen: &mut Pen, run: &Run, fonts: &Fonts, font: Option<usize>) -> Drawn {
        let n = match run.chars {
            Chars::Utf16(c) | Chars::Glyphs(c, true) => c.len() / 2,
            Chars::Bytes(c) | Chars::Glyphs(c, false) => c.len(),
        };
        if n == 0 {
            return Drawn::Whole;
        }
        if matches!(run.chars, Chars::Glyphs(..)) && font.is_none() {
            return Drawn::Not;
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
        let mut all = true;
        match run.chars {
            Chars::Utf16(c) => {
                for c in char::decode_utf16(utf16(c)) {
                    let c = c.unwrap_or(char::REPLACEMENT_CHARACTER);
                    self.push(c.encode_utf8(&mut buf).as_bytes());
                }
            }
            Chars::Bytes(c) => {
                for &c in c {
                    // The ANSI code page isn't known: Latin-1, which keeps
                    // digits and ASCII letters.
                    self.push(char::from(c).encode_utf8(&mut buf).as_bytes());
                }
            }
            Chars::Glyphs(c, wide) => {
                let font = font.unwrap_or(usize::MAX);
                // At most two bytes of text for each byte of glyphs, as
                // for other text, however a font maps them.
                let mut room = 2 * c.len();
                let mut glyph = |g: u16| {
                    let c = fonts.glyph(font, g).unwrap_or_else(|| {
                        all = false;
                        char::REPLACEMENT_CHARACTER
                    });
                    let c = c.encode_utf8(&mut buf).as_bytes();
                    if c.len() > room {
                        all = false;
                    } else {
                        room -= c.len();
                        self.push(c);
                    }
                };
                if wide {
                    utf16(c).for_each(&mut glyph);
                } else {
                    c.iter().for_each(|&g| glyph(u16::from(g)));
                }
            }
        }
        if all { Drawn::Whole } else { Drawn::Partly }
    }
}

/// What of a run was drawn.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Drawn {
    Whole,
    /// Some glyphs couldn't be read; the rest were drawn.
    Partly,
    /// Nothing: glyphs with no font.
    Not,
}

/// The fonts embedded in every EMF in `bytes` (in `EMR_COMMENT_EMFSPOOL`
/// records), read before any text so that a page's font is known
/// wherever in the file it is.
fn embedded_fonts(bytes: &[u8]) -> Fonts {
    let mut fonts = Fonts::default();
    let mut from = 0;
    while let Some(p) = find(bytes, SIGNATURE, from) {
        from = p + 1;
        let Some(at) = p.checked_sub(SIGNATURE_AT) else {
            continue;
        };
        if !header_at(bytes, at) {
            continue;
        }
        let end = walk(bytes, at, |kind, rec, _| {
            if kind == EMR_COMMENT
                && u32_at(rec, 12) == Some(COMMENT_EMFSPOOL)
                && u32_at(rec, 16) == Some(SPOOL_FONTS)
            {
                let end = u32_at(rec, 8).map_or(0, |n| (n as usize).saturating_add(12));
                if let Some(data) = rec.get(20..end.min(rec.len())) {
                    fonts.records(data);
                }
            }
        });
        from = from.max(end);
    }
    fonts.finish();
    fonts
}

/// Walk the records of the EMF whose header is at `at`, giving each (its
/// kind, its bytes, where it starts) to `f`, up to its end record or the
/// first damaged one; where they end.
fn walk(b: &[u8], at: usize, mut f: impl FnMut(u32, &[u8], usize)) -> usize {
    let mut i = at;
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
        f(kind, rec, start);
    }
    i
}

/// The text a record draws, if it is a text record whose characters (or
/// glyph indices) are all inside it.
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
            let wide = kind == EMR_EXTTEXTOUTW;
            let len = if wide { n.checked_mul(2)? } else { n };
            let chars = rec.get(off..off.checked_add(len)?)?;
            let per = if options & ETO_PDY != 0 { 2 } else { 1 };
            Some(Run {
                x,
                y,
                chars: chars_of(chars, wide, options),
                advance: advance(rec, off_dx, n, per),
            })
        }
        EMR_SMALLTEXTOUT => {
            let x = i32_at(rec, 8)?;
            let y = i32_at(rec, 12)?;
            let n = u32_at(rec, 16)? as usize;
            let options = u32_at(rec, 20)?;
            let off: usize = if options & ETO_NO_RECT != 0 { 36 } else { 52 };
            let wide = options & ETO_SMALL_CHARS == 0;
            let len = if wide { n.checked_mul(2)? } else { n };
            let chars = rec.get(off..off.checked_add(len)?)?;
            Some(Run {
                x,
                y,
                chars: chars_of(chars, wide, options),
                advance: None,
            })
        }
        _ => None,
    }
}

fn chars_of(chars: &[u8], wide: bool, options: u32) -> Chars<'_> {
    match (options & ETO_GLYPH_INDEX != 0, wide) {
        (true, wide) => Chars::Glyphs(chars, wide),
        (false, true) => Chars::Utf16(chars),
        (false, false) => Chars::Bytes(chars),
    }
}

/// An `EmfPlusFont` object: its family name and style.
fn plus_font(r: &[u8]) -> Option<FontObj> {
    let style = u32_at(r, 24)?;
    let len = u32_at(r, 32)? as usize;
    let name = r.get(36..36 + len.min(64) * 2)?;
    Some(FontObj::new(
        name_key(utf16(name)),
        style & 1 != 0,
        style & 2 != 0,
    ))
}

/// The text an EMF+ text record draws, if it is all inside it.
fn plus_run(kind: u32, r: &[u8]) -> Option<Run<'_>> {
    // Positions are floats: whole units are enough to tell words apart.
    let f32_at = |i| u32_at(r, i).map(|v| f32::from_bits(v) as i32);
    if kind == PLUS_DRAW_STRING {
        let n = u32_at(r, 20)? as usize;
        let chars = r.get(40..40usize.checked_add(n.checked_mul(2)?)?)?;
        return Some(Run {
            x: f32_at(24)?,
            y: f32_at(28)?,
            chars: Chars::Utf16(chars),
            advance: None,
        });
    }
    let options = u32_at(r, 16)?;
    let n = u32_at(r, 24)? as usize;
    let len = n.checked_mul(2)?;
    let glyphs = r.get(28..28usize.checked_add(len)?)?;
    let pos = 28 + len;
    let (x, y) = (f32_at(pos)?, f32_at(pos + 4)?);
    // Each glyph's position is given (unless only the first one is): the
    // run spans from the first to the last and one more glyph.
    let advance = match n {
        2.. if options & PLUS_REALIZED_ADVANCE == 0 => {
            let last = f32_at(pos.checked_add((n - 1).checked_mul(8)?)?)?;
            let span = i64::from(last) - i64::from(x);
            Some(span + span / (n as i64 - 1))
        }
        _ => None,
    };
    let chars = if options & PLUS_CMAP_LOOKUP != 0 {
        Chars::Utf16(glyphs)
    } else {
        Chars::Glyphs(glyphs, true)
    };
    Some(Run {
        x,
        y,
        chars,
        advance,
    })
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
