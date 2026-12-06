// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Text from PDF files.
//!
//! The input is untrusted, so this reads only what it needs and bounds
//! everything:
//! - objects are found by scanning for `N G obj`, not through the
//!   cross-reference table, so a damaged or cut-off file still gives up
//!   what it has; at most [`MAX_OBJECTS`] are kept, and all of them
//!   together hold at most [`MAX_NODES`] values, nested at most
//!   [`MAX_NESTING`] deep;
//! - finding them is linear in the file's size, whatever the layout:
//!   everything scanned is charged to a budget;
//! - streams are decoded (`FlateDecode`, `LZWDecode`, `ASCII85Decode`,
//!   `ASCIIHexDecode`, chained, with PNG and TIFF predictors: see
//!   `pdf/filter.rs`) within the extractor's part and total limits, the
//!   same as archive entries: every stage's output is charged, and
//!   uncompressed ones are charged to the same limits on every read;
//! - page trees, form XObjects and embedded files are followed with a
//!   visited set and a depth limit, so a loop ends;
//! - a font's ToUnicode map holds at most [`MAX_CMAP`] codes;
//! - a file can name one object any number of times: page resources are
//!   resolved once and kept, and whatever is redone per use comes out of
//!   [`MAX_WORK`].
//!
//! Out comes each page's text, in page order (from the text-showing
//! operators, decoded with the font's ToUnicode map where it has one), then
//! the strings in other objects (form field values, annotations, document
//! information), then embedded files' and XMP metadata's text, then any
//! bytes outside the objects as they are.
//!
//! An encrypted file is decrypted only if it opens without a password (an
//! empty user password, checked against the file before it is used: see
//! `pdf/crypt.rs`): its strings once, its streams on each read, which is
//! charged to the limits like a copy. One that needs a password, or is
//! encrypted some other way, is counted as skipped and nothing of it is
//! read.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use super::{Extractor, MAX_DEPTH};

mod crypt;
mod filter;

use crypt::{Crypt, Method};

/// Objects kept from one file.
pub const MAX_OBJECTS: usize = 200_000;
/// Values (numbers, names, strings, ...) in all kept objects together.
pub const MAX_NODES: usize = 1_000_000;
/// Arrays and dictionaries nested this deep at most.
pub const MAX_NESTING: u32 = 32;
/// Codes a font's ToUnicode map may hold.
pub const MAX_CMAP: usize = 65_536;
/// Form XObjects inside form XObjects, this deep.
const MAX_FORM_DEPTH: u32 = 8;
/// Values in one operand of a content stream.
const OPERAND_NODES: usize = 65_536;
/// `/Parent` links followed to find a page's resources.
const MAX_PARENTS: u32 = 64;
/// Steps for everything done again for each use of a shared object (a
/// stream read, a dictionary looked through, a CMap range or a run of
/// widths filled in), across the whole file: a hostile file can list one
/// object any number of times.
const MAX_WORK: usize = 1 << 22;

/// Whether `bytes` is a PDF: `%PDF-` in its first kilobyte.
pub(super) fn is_pdf(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(1024)];
    head.windows(5).any(|w| w == b"%PDF-")
}

#[derive(Debug, Clone, PartialEq)]
enum Obj {
    Null,
    Bool(bool),
    Int(i64),
    Real(f64),
    Name(Vec<u8>),
    Str(Vec<u8>),
    Arr(Vec<Obj>),
    Dict(Vec<(Vec<u8>, Obj)>),
    Ref(u32),
    /// An operator or other bare word (in content streams).
    Op(Vec<u8>),
}

impl Obj {
    fn get(&self, key: &[u8]) -> Option<&Obj> {
        match self {
            Obj::Dict(d) => d.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn name(&self) -> Option<&[u8]> {
        match self {
            Obj::Name(n) => Some(n),
            _ => None,
        }
    }
    fn num(&self) -> Option<f64> {
        match *self {
            Obj::Int(i) => Some(i as f64),
            Obj::Real(r) => Some(r),
            _ => None,
        }
    }
    fn int(&self) -> Option<i64> {
        match *self {
            Obj::Int(i) => Some(i),
            _ => None,
        }
    }
}

fn is_space(b: u8) -> bool {
    matches!(b, b'\0' | b'\t' | b'\n' | b'\x0c' | b'\r' | b' ')
}

fn is_delim(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

fn is_regular(b: u8) -> bool {
    !is_space(b) && !is_delim(b)
}

/// A PDF tokenizer and object parser over one buffer.
struct Lexer<'a> {
    b: &'a [u8],
    pos: usize,
    /// Values left before the parser stops (shared across a file).
    nodes: usize,
}

impl<'a> Lexer<'a> {
    fn new(b: &'a [u8], pos: usize, nodes: usize) -> Self {
        Self { b, pos, nodes }
    }

    fn skip_space(&mut self) {
        while let Some(&c) = self.b.get(self.pos) {
            if is_space(c) {
                self.pos += 1;
            } else if c == b'%' {
                while let Some(&c) = self.b.get(self.pos) {
                    if c == b'\r' || c == b'\n' {
                        break;
                    }
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
    }

    fn word(&mut self) -> &'a [u8] {
        let start = self.pos;
        while self.b.get(self.pos).is_some_and(|&c| is_regular(c)) {
            self.pos += 1;
        }
        &self.b[start..self.pos]
    }

    /// The next value, `None` at the end, at a closing `]` or `>>`, when the
    /// node budget is spent, or past the nesting limit.
    fn obj(&mut self, depth: u32) -> Option<Obj> {
        self.skip_space();
        let c = *self.b.get(self.pos)?;
        if self.nodes == 0 {
            return None;
        }
        self.nodes -= 1;
        match c {
            b'(' => {
                self.pos += 1;
                Some(Obj::Str(self.literal()))
            }
            b'<' if self.b.get(self.pos + 1) == Some(&b'<') => {
                self.pos += 2;
                if depth >= MAX_NESTING {
                    return None;
                }
                let mut d = vec![];
                loop {
                    self.skip_space();
                    match self.b.get(self.pos) {
                        None => break,
                        Some(b'>') => {
                            self.pos = (self.pos + 2).min(self.b.len());
                            break;
                        }
                        Some(b'/') => {
                            self.pos += 1;
                            let k = name_bytes(self.word());
                            match self.obj(depth + 1) {
                                Some(v) => d.push((k, v)),
                                None => break,
                            }
                        }
                        // Not a key: skip it.
                        Some(_) => {
                            if self.obj(depth + 1).is_none() {
                                break;
                            }
                        }
                    }
                }
                Some(Obj::Dict(d))
            }
            b'<' => {
                self.pos += 1;
                Some(Obj::Str(self.hex()))
            }
            b'[' => {
                self.pos += 1;
                if depth >= MAX_NESTING {
                    return None;
                }
                let mut a = vec![];
                loop {
                    self.skip_space();
                    match self.b.get(self.pos) {
                        None => break,
                        Some(b']') => {
                            self.pos += 1;
                            break;
                        }
                        Some(_) => match self.obj(depth + 1) {
                            Some(v) => a.push(v),
                            None => break,
                        },
                    }
                }
                Some(Obj::Arr(a))
            }
            b'/' => {
                self.pos += 1;
                Some(Obj::Name(name_bytes(self.word())))
            }
            b']' | b'>' | b')' | b'{' | b'}' => {
                // Stray: step over it so the caller moves on.
                self.pos += 1;
                Some(Obj::Op(vec![c]))
            }
            _ => {
                let w = self.word();
                if w.is_empty() {
                    self.pos += 1;
                    return Some(Obj::Op(vec![c]));
                }
                Some(self.number_or_word(w))
            }
        }
    }

    fn number_or_word(&mut self, w: &'a [u8]) -> Obj {
        match w {
            b"true" => return Obj::Bool(true),
            b"false" => return Obj::Bool(false),
            b"null" => return Obj::Null,
            _ => {}
        }
        let s = std::str::from_utf8(w).unwrap_or("");
        if let Ok(i) = s.parse::<i64>() {
            // `N G R`: a reference.
            let save = self.pos;
            self.skip_space();
            let g = self.word();
            if !g.is_empty() && g.iter().all(u8::is_ascii_digit) {
                self.skip_space();
                if self.b.get(self.pos) == Some(&b'R')
                    && !self.b.get(self.pos + 1).is_some_and(|&c| is_regular(c))
                {
                    self.pos += 1;
                    if let Ok(n) = u32::try_from(i) {
                        return Obj::Ref(n);
                    }
                    return Obj::Null;
                }
            }
            self.pos = save;
            return Obj::Int(i);
        }
        if s.bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'.' | b'-' | b'+'))
            && let Ok(r) = s.parse::<f64>()
        {
            return Obj::Real(r);
        }
        Obj::Op(w.to_vec())
    }

    /// A literal string's bytes; the opening parenthesis is consumed.
    fn literal(&mut self) -> Vec<u8> {
        let mut out = vec![];
        let mut level = 1u32;
        while let Some(&c) = self.b.get(self.pos) {
            self.pos += 1;
            match c {
                b'(' => {
                    level += 1;
                    out.push(c);
                }
                b')' => {
                    level -= 1;
                    if level == 0 {
                        break;
                    }
                    out.push(c);
                }
                b'\\' => {
                    let Some(&e) = self.b.get(self.pos) else {
                        break;
                    };
                    self.pos += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'\r' => {
                            if self.b.get(self.pos) == Some(&b'\n') {
                                self.pos += 1;
                            }
                        }
                        b'\n' => {}
                        b'0'..=b'7' => {
                            let mut v = u32::from(e - b'0');
                            for _ in 0..2 {
                                match self.b.get(self.pos) {
                                    Some(&d @ b'0'..=b'7') => {
                                        v = v * 8 + u32::from(d - b'0');
                                        self.pos += 1;
                                    }
                                    _ => break,
                                }
                            }
                            out.push(v as u8);
                        }
                        _ => out.push(e),
                    }
                }
                _ => out.push(c),
            }
        }
        out
    }

    /// A hex string's bytes; the opening `<` is consumed.
    fn hex(&mut self) -> Vec<u8> {
        let mut out = vec![];
        let mut hi: Option<u8> = None;
        while let Some(&c) = self.b.get(self.pos) {
            self.pos += 1;
            let v = match c {
                b'>' => break,
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => continue,
            };
            match hi.take() {
                Some(h) => out.push(h << 4 | v),
                None => hi = Some(v),
            }
        }
        if let Some(h) = hi {
            out.push(h << 4);
        }
        out
    }
}

/// A name's bytes, with `#xx` escapes decoded.
fn name_bytes(w: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(w.len());
    let mut i = 0;
    while i < w.len() {
        if w[i] == b'#'
            && let Some(h) = w.get(i + 1..i + 3)
            && let Ok(s) = std::str::from_utf8(h)
            && let Ok(v) = u8::from_str_radix(s, 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(w[i]);
        i += 1;
    }
    out
}

struct Entry {
    obj: Obj,
    /// Its generation number, which an encrypted file's keys depend on.
    gen_: u16,
    /// Where the stream's data is in the file, if it has one.
    stream: Option<(usize, usize)>,
}

struct Doc<'a> {
    bytes: &'a [u8],
    objects: HashMap<u32, Entry>,
    /// Byte ranges the objects take up.
    covered: Vec<(usize, usize)>,
    trailers: Vec<Obj>,
    /// Something was left out because of a limit.
    truncated: bool,
    nodes: usize,
    /// Bytes left to parse objects from. Objects are looked for everywhere,
    /// even inside others (an unclosed string can't hide the rest of the
    /// file), so this keeps the work linear in the file's size.
    work: usize,
}

/// Search `hay` for `needle` from `from`.
fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    hay.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

impl<'a> Doc<'a> {
    fn parse(bytes: &'a [u8]) -> Self {
        let mut doc = Doc {
            bytes,
            objects: HashMap::new(),
            covered: vec![],
            trailers: vec![],
            truncated: false,
            nodes: MAX_NODES,
            work: bytes.len().saturating_mul(4).saturating_add(1 << 20),
        };
        let mut at = 0;
        while let Some(o) = find(bytes, b"obj", at) {
            at = o + 3;
            // `obj` must end a word, and follow "N G ".
            if bytes.get(o + 3).is_some_and(|&c| is_regular(c)) {
                continue;
            }
            let Some((num, gen_, start)) = object_header(bytes, o) else {
                continue;
            };
            if doc.objects.len() >= MAX_OBJECTS && !doc.objects.contains_key(&num) {
                doc.truncated = true;
                break;
            }
            let Some((obj, mut end)) = doc.parse_at(bytes, o + 3) else {
                break;
            };
            // Scanning past the value is charged too: whitespace, comments
            // and stream data can be what objects found inside others
            // have after them.
            let mut lx = Lexer::new(bytes, end, 0);
            lx.skip_space();
            doc.work = doc.work.saturating_sub(lx.pos - end);
            let mut stream = None;
            if bytes[lx.pos..].starts_with(b"stream") {
                let mut s = lx.pos + 6;
                if bytes.get(s) == Some(&b'\r') {
                    s += 1;
                }
                if bytes.get(s) == Some(&b'\n') {
                    s += 1;
                }
                let (e, scanned) = stream_end(bytes, s, obj.get(b"Length").and_then(Obj::int));
                stream = Some((s, e));
                let after = find(bytes, b"endstream", e);
                end = after.map_or(e, |p| p + 9);
                doc.work = doc
                    .work
                    .saturating_sub(scanned + after.unwrap_or(bytes.len()) - e);
                // Nothing in a stream's data is an object of the file.
                at = at.max(e);
            }
            let mut lx = Lexer::new(bytes, end, 0);
            lx.skip_space();
            doc.work = doc.work.saturating_sub(lx.pos - end);
            if bytes[lx.pos..].starts_with(b"endobj") {
                end = lx.pos + 6;
            }
            doc.covered.push((start, end));
            if doc.nodes == 0 {
                doc.truncated = true;
            }
            doc.objects.insert(num, Entry { obj, gen_, stream });
        }
        // Cross-reference tables: rows of offsets, which can look like card
        // numbers. Up to the trailer (or `startxref`) that ends them.
        let mut at = 0;
        while let Some(x) = find(bytes, b"xref", at) {
            at = x + 4;
            if x > 0 && is_regular(bytes[x - 1]) || !bytes.get(x + 4).is_some_and(|&c| is_space(c))
            {
                continue;
            }
            match find(bytes, b"trailer", at).or_else(|| find(bytes, b"startxref", at)) {
                Some(end) => {
                    doc.covered.push((x, end));
                    at = end;
                }
                // None further on: no need to look again.
                None => break,
            }
        }
        // Trailers (in files without cross-reference streams).
        let mut at = 0;
        while let Some(t) = find(bytes, b"trailer", at) {
            at = t + 7;
            let Some((d, end)) = doc.parse_at(bytes, at) else {
                break;
            };
            if let Obj::Dict(_) = d {
                doc.covered.push((t, end));
                doc.trailers.push(d);
            }
        }
        doc
    }

    /// The value at `at` in `buf` and where it ends, within the node and
    /// work budgets; `None` once the work budget is spent.
    fn parse_at(&mut self, buf: &[u8], at: usize) -> Option<(Obj, usize)> {
        if self.work == 0 {
            self.truncated = true;
            return None;
        }
        let mut lx = Lexer::new(buf, at, self.nodes);
        let obj = lx.obj(0).unwrap_or(Obj::Null);
        self.nodes = lx.nodes;
        self.work = self.work.saturating_sub(lx.pos.saturating_sub(at));
        Some((obj, lx.pos))
    }

    fn get<'s>(&'s self, o: &'s Obj) -> Option<&'s Obj> {
        match o {
            Obj::Ref(n) => self.objects.get(n).map(|e| &e.obj),
            o => Some(o),
        }
    }

    /// How the file is encrypted: `Ok(None)` if it isn't, `Err` if it is
    /// and can't be read (it needs a password, or isn't encrypted in a way
    /// this reads). With the encryption dictionary's object number, if it
    /// is one: its strings aren't encrypted.
    fn crypt(&self) -> Result<Option<(Crypt, Option<u32>)>, ()> {
        let mut xrefs: Vec<(u32, &Obj)> = self
            .objects
            .iter()
            .filter(|(_, e)| e.obj.get(b"Type").and_then(Obj::name) == Some(b"XRef"))
            .map(|(&n, e)| (n, &e.obj))
            .collect();
        xrefs.sort_unstable_by_key(|&(n, _)| n);
        let holders: Vec<&Obj> = self
            .trailers
            .iter()
            .chain(xrefs.into_iter().map(|(_, o)| o))
            .collect();
        let Some(enc) = holders.iter().find_map(|t| t.get(b"Encrypt")) else {
            return Ok(None);
        };
        let num = match enc {
            Obj::Ref(n) => Some(*n),
            _ => None,
        };
        let dict = self.get(enc).ok_or(())?;
        // The identifier's first part (never encrypted).
        let id0 = holders
            .iter()
            .find_map(|t| match t.get(b"ID").and_then(|i| self.get(i)) {
                Some(Obj::Arr(a)) => match a.first().and_then(|s| self.get(s)) {
                    Some(Obj::Str(s)) => Some(s.as_slice()),
                    _ => None,
                },
                _ => None,
            })
            .unwrap_or(&[]);
        let c = Crypt::open(self, dict, id0).ok_or(())?;
        Ok(Some((c, num)))
    }

    /// Decrypt the strings of every object but the encryption dictionary
    /// and cross-reference streams (which aren't encrypted), each once.
    fn decrypt_strings(&mut self, c: &Crypt, enc: Option<u32>) {
        if c.strings == Method::Identity {
            return;
        }
        for (&num, e) in &mut self.objects {
            if Some(num) == enc || e.obj.get(b"Type").and_then(Obj::name) == Some(b"XRef") {
                continue;
            }
            let gen_ = e.gen_;
            let mut stack = vec![&mut e.obj];
            while let Some(o) = stack.pop() {
                match o {
                    Obj::Str(s) => *s = c.decrypt(c.strings, num, gen_, s),
                    Obj::Arr(a) => stack.extend(a.iter_mut()),
                    Obj::Dict(d) => stack.extend(d.iter_mut().map(|(_, v)| v)),
                    _ => {}
                }
            }
        }
    }
}

/// For `obj` at `o`, the object number, its generation and where its
/// header starts.
fn object_header(b: &[u8], o: usize) -> Option<(u32, u16, usize)> {
    let mut i = o;
    let ws = |i: &mut usize| {
        let s = *i;
        while *i > 0 && is_space(b[*i - 1]) {
            *i -= 1;
        }
        *i < s
    };
    let digits = |i: &mut usize| {
        let s = *i;
        while *i > 0 && b[*i - 1].is_ascii_digit() && s - *i < 10 {
            *i -= 1;
        }
        (*i < s).then(|| std::str::from_utf8(&b[*i..s]).ok()?.parse::<u64>().ok())?
    };
    if !ws(&mut i) {
        return None;
    }
    let gen_ = digits(&mut i)?;
    if !ws(&mut i) {
        return None;
    }
    let num = digits(&mut i)?;
    if i > 0 && is_regular(b[i - 1]) {
        return None;
    }
    Some((
        u32::try_from(num).ok()?,
        u16::try_from(gen_).unwrap_or(0),
        i,
    ))
}

/// Where a stream's data ends: by its `/Length` if `endstream` follows it
/// there, otherwise at the next `endstream` (or the end of the file). And
/// how many bytes were scanned to find out.
fn stream_end(b: &[u8], start: usize, length: Option<i64>) -> (usize, usize) {
    let mut scanned = 0;
    if let Some(len) = length.and_then(|l| usize::try_from(l).ok())
        && let Some(e) = start.checked_add(len)
        && e <= b.len()
    {
        let mut lx = Lexer::new(b, e, 0);
        lx.skip_space();
        if b[lx.pos..].starts_with(b"endstream") {
            return (e, lx.pos - e);
        }
        scanned = lx.pos - e;
    }
    let e = match find(b, b"endstream", start) {
        Some(mut e) => {
            // The end-of-line before `endstream` isn't data.
            if e > start && b[e - 1] == b'\n' {
                e -= 1;
            }
            if e > start && b[e - 1] == b'\r' {
                e -= 1;
            }
            e
        }
        None => b.len(),
    };
    (e, scanned + (e - start))
}

/// Where text is being drawn, to tell words and lines apart: a PDF
/// places text, it has no spaces or line breaks of its own to rely on.
struct TextState {
    font: Option<u32>,
    size: f64,
    /// Character spacing (`Tc`).
    tc: f64,
    /// The start of the current line, in page units, and the text
    /// matrix's scale.
    line: (f64, f64),
    scale: f64,
    /// How far text has moved along the line since its start, in text
    /// units.
    adv: f64,
    /// Where the last text shown ended.
    pen: Option<(f64, f64)>,
}

impl Default for TextState {
    fn default() -> Self {
        Self {
            font: None,
            size: 1.0,
            tc: 0.0,
            line: (0.0, 0.0),
            scale: 1.0,
            adv: 0.0,
            pen: None,
        }
    }
}

impl TextState {
    fn begin(&mut self) {
        self.line = (0.0, 0.0);
        self.scale = 1.0;
        self.adv = 0.0;
    }

    /// A new line start at (x, y): a line break if it's on another line
    /// from where the last text ended, a space if it leaves a gap wider
    /// than a narrow space, nothing if it continues the word (text drawn a
    /// glyph or two at a time).
    fn move_to(&mut self, x: f64, y: f64, scale: f64, out: &mut Vec<u8>) {
        if let Some((px, py)) = self.pen {
            let em = self.size * scale;
            if (y - py).abs() > 0.3 * em {
                out.push(b'\n');
            } else {
                let gap = (x - px) / scale;
                if gap > 0.15 * self.size || gap < -0.5 * self.size {
                    out.push(b' ');
                }
            }
        }
        self.line = (x, y);
        self.scale = scale;
        self.adv = 0.0;
    }

    fn next_line(&mut self, out: &mut Vec<u8>) {
        if self.pen.is_some() {
            out.push(b'\n');
        }
        self.adv = 0.0;
        self.pen = None;
    }
}

/// How a font's codes become text.
#[derive(Default)]
struct Font {
    /// Code lengths in bytes from the ToUnicode map's code space; empty for
    /// one byte per code.
    space: Vec<(Vec<u8>, Vec<u8>)>,
    map: HashMap<u32, String>,
    /// A composite (Type0) font: two bytes per code by default.
    composite: bool,
    has_map: bool,
    mac_roman: bool,
    /// Glyph widths by code, in thousandths of the font size.
    widths: HashMap<u32, f64>,
    /// The width of a code not in `widths`.
    default_width: Option<f64>,
}

impl Font {
    /// Append the text of string `s`; return how far it moves along the
    /// line, in units of the font size, and how many codes it had.
    fn decode(&self, s: &[u8], out: &mut Vec<u8>) -> (f64, usize) {
        let mut i = 0;
        let mut advance = 0.0;
        let mut codes = 0;
        while i < s.len() {
            let n = if self.has_map || self.composite {
                self.code_len(&s[i..])
            } else {
                1
            };
            let code = s[i..i + n].iter().fold(0u32, |a, &c| a << 8 | u32::from(c));
            match self.map.get(&code) {
                Some(t) => out.extend_from_slice(t.as_bytes()),
                // Glyph ids with no map to text: nothing to read.
                None if self.composite => {}
                None => push_char(out, single_byte(s[i], self.mac_roman)),
            }
            // Without widths, about half the size: most letters and digits.
            let w = self
                .widths
                .get(&code)
                .copied()
                .or(self.default_width)
                .unwrap_or(500.0);
            advance += w / 1000.0;
            codes += 1;
            i += n;
        }
        (advance, codes)
    }

    fn code_len(&self, s: &[u8]) -> usize {
        for n in 1..=4.min(s.len()) {
            let code = &s[..n];
            if self.space.iter().any(|(lo, hi)| {
                lo.len() == n
                    && code
                        .iter()
                        .zip(lo)
                        .zip(hi)
                        .all(|((c, l), h)| l <= c && c <= h)
            }) {
                return n;
            }
        }
        let n = if self.space.is_empty() {
            if self.composite { 2 } else { 1 }
        } else {
            self.space.iter().map(|(lo, _)| lo.len()).min().unwrap_or(1)
        };
        n.clamp(1, s.len().max(1))
    }
}

fn push_char(out: &mut Vec<u8>, c: char) {
    out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
}

/// A byte in a simple font with no map: ASCII as it is, the rest by
/// Windows-1252 (or Mac Roman), close enough for what detectors look for.
fn single_byte(c: u8, mac: bool) -> char {
    if c < 0x80 {
        return char::from(c);
    }
    if mac {
        const MAC: &str = "ÄÅÇÉÑÖÜáàâäãåçéèêëíìîïñóòôöõúùûü†°¢£§•¶ß®©™´¨≠ÆØ∞±≤≥¥µ∂∑∏π∫ªºΩæø¿¡¬√ƒ≈∆«»…\u{A0}ÀÃÕŒœ–—“”‘’÷◊ÿŸ⁄€‹›ﬁﬂ‡·‚„‰ÂÊÁËÈÍÎÏÌÓÔ\u{F8FF}ÒÚÛÙıˆ˜¯˘˙˚¸˝˛ˇ";
        return MAC.chars().nth(usize::from(c - 0x80)).unwrap_or('\u{FFFD}');
    }
    const CP1252: &str = "€\u{81}‚ƒ„…†‡ˆ‰Š‹Œ\u{8D}Ž\u{8F}\u{90}‘’“”•–—˜™š›œ\u{9D}žŸ";
    if c < 0xA0 {
        return CP1252
            .chars()
            .nth(usize::from(c - 0x80))
            .unwrap_or('\u{FFFD}');
    }
    char::from(c)
}

/// A string outside the page text: UTF-16 with a byte-order mark, UTF-8
/// with one, or PDFDocEncoding (Latin-1 for what matters here).
fn text_string(s: &[u8], out: &mut Vec<u8>) {
    if let Some(rest) = s.strip_prefix(&[0xFE, 0xFF]) {
        let units = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c));
        for c in char::decode_utf16(units) {
            push_char(out, c.unwrap_or('\u{FFFD}'));
        }
    } else if let Some(rest) = s.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        out.extend_from_slice(rest);
    } else {
        for &c in s {
            push_char(out, single_byte(c, false));
        }
    }
}

/// A ToUnicode CMap: its code space and code-to-text map, within
/// [`MAX_CMAP`] codes.
fn parse_cmap(data: &[u8], font: &mut Font, work: &mut usize) {
    let mut lx = Lexer::new(data, 0, MAX_CMAP * 4);
    let mut prev: Vec<Obj> = vec![];
    let utf16 = |s: &[u8]| {
        let units = s.as_chunks::<2>().0.iter().map(|&c| u16::from_be_bytes(c));
        char::decode_utf16(units)
            .map(|c| c.unwrap_or('\u{FFFD}'))
            .collect::<String>()
    };
    let code =
        |s: &[u8]| (s.len() <= 4).then(|| s.iter().fold(0u32, |a, &c| a << 8 | u32::from(c)));
    while let Some(o) = lx.obj(0) {
        match &o {
            Obj::Op(op) if op == b"endcodespacerange" => {
                for p in prev.as_chunks::<2>().0 {
                    if let [Obj::Str(lo), Obj::Str(hi)] = p
                        && lo.len() == hi.len()
                        && (1..=4).contains(&lo.len())
                        && font.space.len() < 64
                    {
                        font.space.push((lo.clone(), hi.clone()));
                    }
                }
                prev.clear();
            }
            Obj::Op(op) if op == b"endbfchar" => {
                for p in prev.as_chunks::<2>().0 {
                    if let [Obj::Str(src), Obj::Str(dst)] = p
                        && let Some(c) = code(src)
                        && font.map.len() < MAX_CMAP
                        && *work > 0
                    {
                        *work -= 1;
                        font.map.insert(c, utf16(dst));
                    }
                }
                prev.clear();
            }
            Obj::Op(op) if op == b"endbfrange" => {
                for p in prev.as_chunks::<3>().0 {
                    let (Obj::Str(lo), Obj::Str(hi)) = (&p[0], &p[1]) else {
                        continue;
                    };
                    let (Some(lo), Some(hi)) = (code(lo), code(hi)) else {
                        continue;
                    };
                    if hi < lo || (hi - lo) as usize >= MAX_CMAP - font.map.len().min(MAX_CMAP) {
                        continue;
                    }
                    for (i, c) in (lo..=hi).enumerate() {
                        // Ranges can repeat, writing over the same codes.
                        if *work == 0 {
                            break;
                        }
                        *work -= 1;
                        let t = match &p[2] {
                            Obj::Str(d) if d.len() >= 2 => {
                                // The last unit counts up through the range.
                                let mut d = d.clone();
                                let n = d.len();
                                let last =
                                    u16::from_be_bytes([d[n - 2], d[n - 1]]).wrapping_add(i as u16);
                                d[n - 2..].copy_from_slice(&last.to_be_bytes());
                                utf16(&d)
                            }
                            Obj::Arr(a) => match a.get(i) {
                                Some(Obj::Str(d)) => utf16(d),
                                _ => continue,
                            },
                            _ => continue,
                        };
                        font.map.insert(c, t);
                    }
                }
                prev.clear();
            }
            Obj::Op(op) if op.starts_with(b"begin") => prev.clear(),
            _ => {
                if prev.len() < 3 * 100 {
                    prev.push(o);
                } else {
                    prev.clear();
                }
            }
        }
    }
    font.has_map = !font.map.is_empty();
}

impl Extractor {
    /// The text of a PDF. `false` if no object was found in it (then it is
    /// read as it is).
    pub(super) fn pdf(&mut self, bytes: &[u8], depth: u32) -> bool {
        let doc = Doc::parse(bytes);
        if doc.objects.is_empty() {
            return false;
        }
        if doc.truncated {
            self.truncated = true;
        }
        let mut doc = doc;
        let crypt = match doc.crypt() {
            Ok(c) => c,
            // It needs a password: its strings and streams are ciphertext,
            // nothing is read from them.
            Err(()) => {
                self.skipped += 1;
                return true;
            }
        };
        if let Some((c, enc)) = &crypt {
            doc.decrypt_strings(c, *enc);
        }
        let mut pdf = Pdf {
            x: self,
            doc,
            enc: crypt.as_ref().and_then(|&(_, n)| n),
            crypt: crypt.map(|(c, _)| c),
            fonts: HashMap::new(),
            forms: HashSet::new(),
            depth,
            work: MAX_WORK,
            res_of: HashMap::new(),
            res: HashMap::new(),
            names: HashMap::new(),
        };
        pdf.objstms();
        pdf.pages();
        pdf.strings();
        pdf.attachments();
        pdf.outside();
        true
    }
}

/// A font's glyph widths: `/FirstChar` and `/Widths` for a simple font,
/// the descendant's `/W` and `/DW` for a composite one. The font is read
/// once, but what it refers to may be shared by many: each step is
/// charged to `work`.
fn widths(doc: &Doc, fo: &Obj, f: &mut Font, work: &mut usize) {
    let mut charge = |n: usize| {
        let ok = *work >= n;
        *work = work.saturating_sub(n);
        ok
    };
    fn arr<'o>(doc: &'o Doc, o: Option<&'o Obj>) -> &'o [Obj] {
        match o.and_then(|o| doc.get(o)) {
            Some(Obj::Arr(a)) => a,
            _ => &[],
        }
    }
    if f.composite {
        let Some(d) = arr(doc, fo.get(b"DescendantFonts"))
            .first()
            .and_then(|d| doc.get(d))
        else {
            return;
        };
        if !charge(dict_len(d)) {
            return;
        }
        f.default_width = Some(d.get(b"DW").and_then(Obj::num).unwrap_or(1000.0));
        let w = arr(doc, d.get(b"W"));
        let mut i = 0;
        while i + 1 < w.len() && f.widths.len() < MAX_CMAP {
            let Some(first) = w[i].int().and_then(|c| u32::try_from(c).ok()) else {
                break;
            };
            match doc.get(&w[i + 1]) {
                // c [w1 w2 ...]
                Some(Obj::Arr(ws)) => {
                    let n = ws.len().min(MAX_CMAP - f.widths.len());
                    if !charge(n + 1) {
                        return;
                    }
                    for (k, v) in ws[..n].iter().enumerate() {
                        if let Some(v) = v.num() {
                            f.widths.insert(first.saturating_add(k as u32), v);
                        }
                    }
                    i += 2;
                }
                // first last w
                Some(last) => {
                    let (Some(last), Some(v)) = (
                        last.int().and_then(|c| u32::try_from(c).ok()),
                        w.get(i + 2).and_then(Obj::num),
                    ) else {
                        break;
                    };
                    if last >= first && ((last - first) as usize) < MAX_CMAP - f.widths.len() {
                        // Runs can repeat, writing over the same codes.
                        if !charge((last - first) as usize + 1) {
                            return;
                        }
                        for c in first..=last {
                            f.widths.insert(c, v);
                        }
                    } else if !charge(1) {
                        return;
                    }
                    i += 3;
                }
                None => break,
            }
        }
    } else {
        let first = fo
            .get(b"FirstChar")
            .and_then(Obj::int)
            .and_then(|c| u32::try_from(c).ok())
            .unwrap_or(0);
        if !charge(256) {
            return;
        }
        for (k, v) in arr(doc, fo.get(b"Widths")).iter().enumerate().take(256) {
            if let Some(v) = v.num() {
                f.widths.insert(first.saturating_add(k as u32), v);
            }
        }
        if let Some(d) = fo.get(b"FontDescriptor").and_then(|d| doc.get(d))
            && charge(dict_len(d))
            && let Some(m) = d.get(b"MissingWidth").and_then(Obj::num)
        {
            f.default_width = Some(m);
        }
    }
}

struct Pdf<'x, 'a> {
    x: &'x mut Extractor,
    doc: Doc<'a>,
    /// How streams are decrypted, if the file is encrypted.
    crypt: Option<Crypt>,
    /// The encryption dictionary's object number, if it is one.
    enc: Option<u32>,
    fonts: HashMap<u32, Font>,
    /// Form XObjects tried, read or not.
    forms: HashSet<u32>,
    depth: u32,
    /// See [`MAX_WORK`].
    work: usize,
    /// For a page (or a page tree node), whose resources it uses: see
    /// [`Pdf::res_key`].
    res_of: HashMap<u32, Option<u64>>,
    /// Resources by key, each looked through once.
    res: HashMap<u64, Rc<Res>>,
    /// Font and XObject dictionaries by object number, for resources that
    /// share them.
    names: HashMap<u32, Rc<HashMap<Vec<u8>, u32>>>,
}

/// The fonts and XObjects a content stream can name.
#[derive(Default)]
struct Res {
    fonts: Rc<HashMap<Vec<u8>, u32>>,
    xobjects: Rc<HashMap<Vec<u8>, u32>>,
}

/// A dictionary's names for the objects it refers to (the last of a name
/// counts, as in [`Obj::get`]).
fn name_map(o: &Obj) -> HashMap<Vec<u8>, u32> {
    let mut m = HashMap::new();
    if let Obj::Dict(d) = o {
        for (k, v) in d {
            match v {
                Obj::Ref(r) => m.insert(k.clone(), *r),
                _ => m.remove(k),
            };
        }
    }
    m
}

/// How many entries a dictionary has: the cost of looking through it.
fn dict_len(o: &Obj) -> usize {
    match o {
        Obj::Dict(d) => d.len(),
        _ => 0,
    }
}

/// A key for the resources an object's `/Resources` names: the referred
/// object's number, or the object's own when they are written in it.
fn res_key(holder: u32, r: &Obj) -> u64 {
    match r {
        Obj::Ref(r) => u64::from(*r) | 1 << 32,
        _ => u64::from(holder),
    }
}

impl Pdf<'_, '_> {
    /// A stream's data, decrypted and decoded within the limits; `None` if
    /// its filters aren't ones this reads (counted as skipped if `count`).
    fn data(&mut self, num: u32, count: bool) -> Option<Vec<u8>> {
        let doc = &self.doc;
        let e = doc.objects.get(&num)?;
        let (s, end) = e.stream?;
        // Every read is charged: one stream can be listed any number of
        // times, by pages, fonts and forms.
        let cost = 1 + dict_len(&e.obj);
        if self.work < cost {
            self.work = 0;
            self.x.truncated = true;
            return None;
        }
        self.work -= cost;
        let raw = doc.bytes.get(s..end.max(s))?;
        let names: Vec<&[u8]> = match e.obj.get(b"Filter").and_then(|f| doc.get(f)) {
            None | Some(Obj::Null) => vec![],
            Some(Obj::Name(n)) => vec![n.as_slice()],
            Some(Obj::Arr(a)) => a
                .iter()
                .map(|f| doc.get(f).and_then(Obj::name).unwrap_or(b"?"))
                .collect(),
            Some(_) => vec![b"?".as_slice()],
        };
        let parms = e.obj.get(b"DecodeParms").and_then(|p| doc.get(p));
        let mut filters: Vec<(&[u8], Option<&Obj>)> = names
            .iter()
            .enumerate()
            .map(|(i, &n)| {
                let p = match parms {
                    // One set for all (it is meant for one filter).
                    Some(p @ Obj::Dict(_)) => Some(p),
                    Some(Obj::Arr(a)) => a.get(i).and_then(|p| doc.get(p)),
                    _ => None,
                };
                (n, p.filter(|p| matches!(p, Obj::Dict(_))))
            })
            .collect();
        // How it is encrypted: as the file says for its kind, or by the
        // crypt filter it names first.
        let method = match &self.crypt {
            None => Method::Identity,
            Some(c) => {
                let ty = e.obj.get(b"Type").and_then(Obj::name);
                if filters.first().is_some_and(|f| f.0 == b"Crypt") {
                    let (_, p) = filters.remove(0);
                    let name = p
                        .and_then(|p| p.get(b"Name"))
                        .and_then(Obj::name)
                        .unwrap_or(b"Identity");
                    match c.named(name) {
                        Some(m) => m,
                        None => {
                            if count {
                                self.x.skipped += 1;
                            }
                            return None;
                        }
                    }
                } else if ty == Some(b"XRef") || (ty == Some(b"Metadata") && !c.metadata) {
                    Method::Identity
                } else if ty == Some(b"EmbeddedFile") {
                    c.embedded
                } else {
                    c.streams
                }
            }
        };
        // Checked first: a stream that won't be read isn't decrypted either.
        let Some(plan) = filter::plan(&filters) else {
            if count {
                self.x.skipped += 1;
            }
            return None;
        };
        let budget = self.x.limits.max_inflated.saturating_sub(self.x.inflated);
        let cap = self.x.limits.max_part.min(budget);
        if cap == 0 {
            if !raw.is_empty() {
                self.x.truncated = true;
            }
            return None;
        }
        // Every read charges what it reads, as far as the limits allow:
        // a stream without filters is copied out like an inflated one, and
        // the input of filters is charged too, or one stream decoding to
        // nothing (8 MB of whitespace, clear codes, empty blocks) could be
        // listed a million times and scanned each time for free.
        let take = if plan.is_empty() { cap } else { budget };
        if raw.len() > take {
            self.x.truncated = true;
        }
        let raw = &raw[..raw.len().min(take)];
        self.x.inflated += raw.len();
        let decrypted;
        let raw = match &self.crypt {
            Some(c) if method != Method::Identity => {
                decrypted = c.decrypt(method, num, e.gen_, raw);
                decrypted.as_slice()
            }
            _ => raw,
        };
        if plan.is_empty() {
            return Some(raw.to_vec());
        }
        let budget = self.x.limits.max_inflated.saturating_sub(self.x.inflated);
        let d = filter::run(raw, &plan, self.x.limits.max_part, budget);
        self.x.inflated = self.x.inflated.saturating_add(d.produced);
        if d.truncated {
            self.x.truncated = true;
        }
        Some(d.data)
    }

    /// Objects packed in object streams.
    fn objstms(&mut self) {
        let mut nums: Vec<u32> = self
            .doc
            .objects
            .iter()
            .filter(|(_, e)| e.obj.get(b"Type").and_then(Obj::name) == Some(b"ObjStm"))
            .map(|(&n, _)| n)
            .collect();
        nums.sort_unstable();
        for n in nums {
            let Some(e) = self.doc.objects.get(&n) else {
                continue;
            };
            let count = e.obj.get(b"N").and_then(Obj::int).unwrap_or(0);
            let first = e.obj.get(b"First").and_then(Obj::int).unwrap_or(0);
            let (Ok(count), Ok(first)) = (usize::try_from(count), usize::try_from(first)) else {
                continue;
            };
            let Some(data) = self.data(n, true) else {
                continue;
            };
            let mut lx = Lexer::new(&data, 0, count.min(MAX_OBJECTS) * 2);
            let mut heads = vec![];
            while heads.len() < count {
                match (lx.obj(0), lx.obj(0)) {
                    (Some(Obj::Int(num)), Some(Obj::Int(off))) => heads.push((num, off)),
                    _ => break,
                }
            }
            // As for the file's objects: linear in the stream's size.
            let mut work = data.len().saturating_mul(2).saturating_add(1 << 16);
            for (num, off) in heads {
                let (Ok(num), Ok(off)) = (u32::try_from(num), usize::try_from(off)) else {
                    continue;
                };
                if self.doc.objects.contains_key(&num) {
                    continue;
                }
                if self.doc.objects.len() >= MAX_OBJECTS || self.doc.nodes == 0 {
                    self.x.truncated = true;
                    return;
                }
                let Some(at) = first.checked_add(off).filter(|&a| a < data.len()) else {
                    continue;
                };
                if work == 0 {
                    self.x.truncated = true;
                    break;
                }
                let mut lx = Lexer::new(&data, at, self.doc.nodes);
                let obj = lx.obj(0).unwrap_or(Obj::Null);
                self.doc.nodes = lx.nodes;
                work = work.saturating_sub(lx.pos - at);
                // Not encrypted of their own: the stream they are in was.
                self.doc.objects.insert(
                    num,
                    Entry {
                        obj,
                        gen_: 0,
                        stream: None,
                    },
                );
            }
        }
    }

    /// Pages in order: through the page tree from the catalog, then any
    /// page it didn't reach.
    fn pages(&mut self) {
        let mut order = vec![];
        let mut seen = HashSet::new();
        let mut roots: Vec<u32> = self
            .doc
            .trailers
            .iter()
            .chain(self.doc.objects.values().map(|e| &e.obj))
            .filter_map(|o| match o.get(b"Root") {
                Some(Obj::Ref(n)) => Some(*n),
                _ => None,
            })
            .collect();
        roots.extend(self.typed(b"Catalog"));
        for r in roots {
            if let Some(Obj::Ref(p)) = self.doc.objects.get(&r).and_then(|e| e.obj.get(b"Pages")) {
                self.walk(*p, &mut seen, &mut order);
            }
        }
        let mut rest: Vec<u32> = self
            .typed(b"Page")
            .into_iter()
            .filter(|n| !seen.contains(n))
            .collect();
        rest.sort_unstable();
        order.extend(rest);
        for p in order {
            if self.x.room() == 0 {
                self.x.truncated = true;
                return;
            }
            self.page(p);
        }
    }

    fn typed(&self, t: &[u8]) -> Vec<u32> {
        let mut v: Vec<u32> = self
            .doc
            .objects
            .iter()
            .filter(|(_, e)| e.obj.get(b"Type").and_then(Obj::name) == Some(t))
            .map(|(&n, _)| n)
            .collect();
        v.sort_unstable();
        v
    }

    fn walk(&self, n: u32, seen: &mut HashSet<u32>, order: &mut Vec<u32>) {
        // An explicit stack: a deep or looping tree can't overflow ours.
        let mut stack = vec![n];
        while let Some(n) = stack.pop() {
            if !seen.insert(n) {
                continue;
            }
            let Some(e) = self.doc.objects.get(&n) else {
                continue;
            };
            match e.obj.get(b"Kids") {
                Some(Obj::Arr(kids)) => {
                    for k in kids.iter().rev() {
                        if let Obj::Ref(k) = k {
                            stack.push(*k);
                        }
                    }
                }
                _ if e.obj.get(b"Type").and_then(Obj::name) == Some(b"Page") => order.push(n),
                _ => {}
            }
        }
    }

    /// The key of a page's resources, inherited through `/Parent` if it
    /// has none. Remembered for every node passed, so a page tree node
    /// with many pages under it is looked through once.
    fn res_key(&mut self, n: u32) -> Option<u64> {
        let mut chain = vec![];
        let mut at = n;
        let found = loop {
            if let Some(&k) = self.res_of.get(&at) {
                break k;
            }
            if chain.len() >= MAX_PARENTS as usize {
                break None;
            }
            chain.push(at);
            let Some(e) = self.doc.objects.get(&at) else {
                break None;
            };
            if let Some(r) = e.obj.get(b"Resources") {
                break Some(res_key(at, r));
            }
            match e.obj.get(b"Parent") {
                Some(Obj::Ref(p)) => at = *p,
                _ => break None,
            }
        };
        for c in chain {
            self.res_of.insert(c, found);
        }
        found
    }

    /// The resources for a key, looked through once.
    fn res(&mut self, key: Option<u64>) -> Rc<Res> {
        let Some(key) = key else {
            return Rc::default();
        };
        if let Some(r) = self.res.get(&key) {
            return r.clone();
        }
        let holder = (key & 0xFFFF_FFFF) as u32;
        let dict = match self.doc.objects.get(&holder).map(|e| &e.obj) {
            Some(o) if key >> 32 == 0 => o.get(b"Resources").and_then(|r| self.doc.get(r)),
            o => o,
        };
        let mut names = |which: &[u8]| match dict.and_then(|d| d.get(which)) {
            Some(Obj::Ref(r)) => self
                .names
                .entry(*r)
                .or_insert_with(|| {
                    Rc::new(
                        self.doc
                            .objects
                            .get(r)
                            .map_or_else(HashMap::new, |e| name_map(&e.obj)),
                    )
                })
                .clone(),
            Some(o) => Rc::new(name_map(o)),
            None => Rc::default(),
        };
        let r = Rc::new(Res {
            fonts: names(b"Font"),
            xobjects: names(b"XObject"),
        });
        self.res.insert(key, r.clone());
        r
    }

    fn page(&mut self, n: u32) {
        let key = self.res_key(n);
        let res = self.res(key);
        // Each listed stream is charged, read or not.
        let work = &mut self.work;
        let mut refs = |a: &[Obj]| {
            let n = a.len().min(*work);
            *work -= n;
            a[..n]
                .iter()
                .filter_map(|o| match o {
                    Obj::Ref(r) => Some(*r),
                    _ => None,
                })
                .collect::<Vec<u32>>()
        };
        let contents: Vec<u32> = match self
            .doc
            .objects
            .get(&n)
            .and_then(|e| e.obj.get(b"Contents"))
        {
            Some(Obj::Ref(c)) => match self.doc.objects.get(c).map(|e| &e.obj) {
                // A reference to an array of streams.
                Some(Obj::Arr(a)) => refs(a),
                _ => vec![*c],
            },
            Some(Obj::Arr(a)) => refs(a),
            _ => vec![],
        };
        // A page's content may be split across streams at any token.
        let mut data = vec![];
        for c in contents {
            if data.len() >= self.x.limits.max_part {
                self.x.truncated = true;
                break;
            }
            if let Some(d) = self.data(c, true) {
                data.extend_from_slice(&d);
                data.push(b'\n');
            }
        }
        self.content(&data, &res, 0);
        self.x.push(b"\n");
    }

    fn font(&mut self, res: &Res, name: &[u8]) -> Option<u32> {
        let r = *res.fonts.get(name)?;
        if !self.fonts.contains_key(&r) {
            let mut f = Font::default();
            let mut tu = None;
            if let Some(fo) = self.doc.objects.get(&r).map(|e| &e.obj) {
                f.composite = fo.get(b"Subtype").and_then(Obj::name) == Some(b"Type0");
                let mac =
                    |e: Option<&Obj>| matches!(e, Some(Obj::Name(e)) if e == b"MacRomanEncoding");
                f.mac_roman = match fo.get(b"Encoding") {
                    Some(Obj::Ref(e)) => {
                        // Possibly shared by every font.
                        let e = self.doc.objects.get(e).map(|e| &e.obj);
                        self.work = self.work.saturating_sub(e.map_or(0, dict_len));
                        mac(e.and_then(|e| e.get(b"BaseEncoding")))
                    }
                    e @ Some(Obj::Name(_)) => mac(e),
                    Some(e) => mac(e.get(b"BaseEncoding")),
                    None => false,
                };
                if let Some(Obj::Ref(t)) = fo.get(b"ToUnicode") {
                    tu = Some(*t);
                }
            }
            if let Some(tu) = tu
                && let Some(d) = self.data(tu, false)
            {
                parse_cmap(&d, &mut f, &mut self.work);
            }
            if let Some(fo) = self.doc.objects.get(&r).map(|e| &e.obj) {
                widths(&self.doc, fo, &mut f, &mut self.work);
            }
            if self.work == 0 {
                self.x.truncated = true;
            }
            self.fonts.insert(r, f);
        }
        Some(r)
    }

    /// The text of a content stream.
    fn content(&mut self, data: &[u8], res: &Res, form_depth: u32) {
        let mut out: Vec<u8> = vec![];
        let mut lx = Lexer::new(data, 0, 0);
        let mut operands: Vec<Obj> = vec![];
        let mut t = TextState::default();
        let room = self.x.room();
        loop {
            // Each operand is bounded; text operators take few.
            lx.nodes = OPERAND_NODES;
            let Some(o) = lx.obj(0) else {
                break;
            };
            let Obj::Op(op) = o else {
                if operands.len() < 8 {
                    operands.push(o);
                }
                continue;
            };
            match op.as_slice() {
                b"BI" => {
                    // An inline image: skip its data to "EI".
                    if let Some(id) = find(data, b"ID", lx.pos) {
                        let mut p = id + 2;
                        loop {
                            match find(data, b"EI", p) {
                                Some(e)
                                    if data
                                        .get(e.wrapping_sub(1))
                                        .is_some_and(|&c| is_space(c))
                                        && !data.get(e + 2).is_some_and(|&c| is_regular(c)) =>
                                {
                                    lx.pos = e + 2;
                                    break;
                                }
                                Some(e) => p = e + 2,
                                None => {
                                    lx.pos = data.len();
                                    break;
                                }
                            }
                        }
                    } else {
                        // No data: nothing further to read.
                        lx.pos = data.len();
                    }
                }
                b"Tf" => {
                    if let Some(Obj::Name(n)) = operands.first() {
                        let n = n.clone();
                        t.font = self.font(res, &n);
                    }
                    if let Some(size) = operands.get(1).and_then(Obj::num).filter(|s| s.is_finite())
                    {
                        t.size = size.abs();
                    }
                }
                b"Tc" => {
                    t.tc = operands
                        .first()
                        .and_then(Obj::num)
                        .filter(|v| v.is_finite())
                        .unwrap_or(0.0)
                }
                b"BT" => t.begin(),
                b"Tj" | b"'" | b"\"" => {
                    if op != b"Tj" {
                        t.next_line(&mut out);
                    }
                    if let Some(Obj::Str(s)) = operands.last() {
                        self.show(&mut t, s, &mut out);
                    }
                }
                b"TJ" => {
                    if let Some(Obj::Arr(a)) = operands.last() {
                        for item in a {
                            match item {
                                Obj::Str(s) => self.show(&mut t, s, &mut out),
                                n => {
                                    let v = n.num().filter(|v| v.is_finite()).unwrap_or(0.0);
                                    // A move of over a quarter of the size: a space.
                                    if v < -250.0 {
                                        out.push(b' ');
                                    }
                                    t.adv -= v / 1000.0 * t.size;
                                }
                            }
                        }
                    }
                }
                b"Td" | b"TD" => {
                    let tx = operands.first().and_then(Obj::num).unwrap_or(0.0);
                    let ty = operands.get(1).and_then(Obj::num).unwrap_or(0.0);
                    let (x, y) = (t.line.0 + tx * t.scale, t.line.1 + ty * t.scale);
                    t.move_to(x, y, t.scale, &mut out);
                }
                b"Tm" => {
                    let v: Vec<f64> = operands.iter().filter_map(Obj::num).collect();
                    if let [a, b, _, _, e, f] = v[..] {
                        let scale = a.hypot(b);
                        t.move_to(e, f, if scale > 0.0 { scale } else { 1.0 }, &mut out);
                    }
                }
                b"T*" => t.next_line(&mut out),
                b"Do" if form_depth < MAX_FORM_DEPTH => {
                    if let Some(Obj::Name(n)) = operands.first() {
                        let n = n.clone();
                        self.x.push(&out);
                        out.clear();
                        self.form(res, &n, form_depth + 1);
                    }
                }
                _ => {}
            }
            operands.clear();
            if out.len() > room {
                self.x.truncated = true;
                break;
            }
        }
        self.x.push(&out);
    }

    fn show(&mut self, t: &mut TextState, s: &[u8], out: &mut Vec<u8>) {
        let (em, codes) = match t.font.and_then(|f| self.fonts.get(&f)) {
            Some(f) => f.decode(s, out),
            None => Font::default().decode(s, out),
        };
        t.adv += em * t.size + codes as f64 * t.tc;
        t.pen = Some((t.line.0 + t.adv * t.scale, t.line.1));
    }

    /// A form XObject the content draws, read once per file.
    fn form(&mut self, res: &Res, name: &[u8], form_depth: u32) {
        let Some(&r) = res.xobjects.get(name) else {
            return;
        };
        // Tried once: drawn again, it isn't looked through again.
        if !self.forms.insert(r) {
            return;
        }
        let Some(e) = self.doc.objects.get(&r) else {
            return;
        };
        if e.obj.get(b"Subtype").and_then(Obj::name) != Some(b"Form") {
            return;
        }
        let own = e.obj.get(b"Resources").map(|o| res_key(r, o));
        let Some(data) = self.data(r, true) else {
            return;
        };
        match own {
            Some(k) => {
                let own = self.res(Some(k));
                self.content(&data, &own, form_depth);
            }
            None => self.content(&data, res, form_depth),
        }
        self.x.push(b"\n");
    }

    /// Strings in objects that aren't page content: form field values,
    /// annotations, bookmarks, document information. Font and image
    /// dictionaries are left out.
    fn strings(&mut self) {
        let mut nums: Vec<u32> = self.doc.objects.keys().copied().collect();
        nums.sort_unstable();
        let mut out = vec![];
        for n in nums {
            let e = &self.doc.objects[&n];
            if matches!(
                e.obj.get(b"Type").and_then(Obj::name),
                Some(b"Font" | b"FontDescriptor" | b"XRef" | b"ObjStm")
            ) || e.obj.get(b"Subtype").and_then(Obj::name) == Some(b"Image")
                // The encryption dictionary: keys and hashes, noise.
                || Some(n) == self.enc
            {
                continue;
            }
            let mut stack = vec![&e.obj];
            while let Some(o) = stack.pop() {
                match o {
                    Obj::Str(s) => {
                        text_string(s, &mut out);
                        out.push(b'\n');
                    }
                    Obj::Arr(a) => stack.extend(a.iter().rev()),
                    Obj::Dict(d) => {
                        // A file identifier is noise.
                        stack.extend(d.iter().rev().filter(|(k, _)| k != b"ID").map(|(_, v)| v));
                    }
                    _ => {}
                }
            }
            if out.len() > self.x.room() {
                break;
            }
        }
        self.x.push(&out);
    }

    /// Embedded files, read like any file, and XMP metadata.
    fn attachments(&mut self) {
        let mut nums: Vec<u32> = self
            .doc
            .objects
            .iter()
            .filter(|(_, e)| {
                e.stream.is_some()
                    && matches!(
                        e.obj.get(b"Type").and_then(Obj::name),
                        Some(b"EmbeddedFile" | b"Metadata")
                    )
            })
            .map(|(&n, _)| n)
            .collect();
        nums.sort_unstable();
        for n in nums {
            let metadata =
                self.doc.objects[&n].obj.get(b"Type").and_then(Obj::name) == Some(b"Metadata");
            let Some(data) = self.data(n, true) else {
                continue;
            };
            self.x.push(b"\n");
            if metadata {
                self.x.xml(&data);
            } else if self.depth >= MAX_DEPTH {
                self.x.truncated = true;
            } else {
                self.x.any(&data, self.depth + 1);
            }
        }
    }

    /// Bytes outside every object (between them, after the end), as they
    /// are: nothing in the file goes unread.
    fn outside(&mut self) {
        let mut spans = std::mem::take(&mut self.doc.covered);
        spans.sort_unstable();
        let b = self.doc.bytes;
        let mut at = 0;
        let mut out = vec![];
        for (s, e) in spans {
            if s > at {
                out.extend_from_slice(&b[at..s]);
                out.push(b'\n');
            }
            at = at.max(e);
        }
        if at < b.len() {
            out.extend_from_slice(&b[at..]);
        }
        // Cross-reference tables and the header are noise, but harmless.
        self.x.push(b"\n");
        self.x.push(&out);
    }
}

#[cfg(test)]
mod tests;
