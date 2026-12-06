// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Text from email messages (MIME, RFC 2045-2047): `.eml` files, Apple
//! Mail's `.emlx`, mailboxes (mbox), and anything else carrying encoded
//! parts.
//!
//! A message is scanned as it is like any file, and its encoded parts
//! decoded and scanned after it: base64 and quoted-printable bodies, each
//! read as a file of its own (a PDF or Word attachment for its text), and
//! encoded words in headers (`=?utf-8?B?...?=`). Decoding only adds text,
//! so nothing hides by looking like a message.
//!
//! The message is read in one pass, line by line, following its structure
//! as mail clients do. A part's headers run to the first empty line. A
//! part whose `Content-Type` is `multipart/*` opens its `boundary` (in its
//! RFC 2231 form too, preferred as Thunderbird prefers it), and its parts
//! begin after each line that is `--` and the boundary; an exact
//! delimiter of an outer multipart closes the inner ones. A container's
//! own encoding is ignored, as clients ignore it. A `message/*` part's
//! body is a message, its headers read as headers. Any
//! `Content-Transfer-Encoding` naming base64 or quoted-printable (its first
//! word, as Thunderbird finds it) makes a leaf's body decoded, to the next
//! delimiter. Where clients may differ (a line that only starts with the
//! boundary, or the plain boundary where an RFC 2231 one is preferred),
//! both readings count: such a line starts a part, and the part before it
//! is decoded on to the next exact delimiter as well (such stretches never
//! overlap). In a mailbox (a file starting `From `), a `From ` line starts
//! the next message. Headers' encoded words are decoded in place, and
//! attachments' names in their RFC 2231 form decoded.
//!
//! Then, so that a structure misread costs nothing: an encoding header
//! that wasn't read as one has the body after it decoded, to the next line
//! starting `--` or the next such header.
//!
//! Every byte is looked at a bounded number of times. Decoders are
//! lenient, as mail clients are: base64 skips what isn't in its alphabet,
//! so stray characters can't end a part early.
//!
//! What's decoded counts against the extraction limits, as archive entries
//! do: at most `max_part` for one part, `max_inflated` for all.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::bytes::Regex;

use super::{Extractor, MAX_DEPTH};

/// Multiparts open inside each other, at most: deeper, a multipart is read
/// as one part, and the message is flagged truncated.
const MAX_NESTING: usize = 32;
/// Characters kept of a boundary (RFC 2046 allows 70).
const MAX_BOUNDARY: usize = 200;

/// A body decoded, as found in the part's headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    /// As it is (7bit, 8bit, binary): already scanned.
    None,
    Base64,
    QuotedPrintable,
}

/// A header naming an encoding to decode, at a line's start: spaces
/// before the colon, and the value folded any number of times (as
/// Thunderbird reads it).
static ENCODED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?im)^content-transfer-encoding[ \t]*:[ \t]*(?:\r?\n[ \t]+)*\x22?(?:base64|quoted-printable)",
    )
    .expect("a valid pattern")
});

/// An encoded word (RFC 2047): its charset, `B` or `Q`, and its text, to
/// the first `?=` on the line (spaces and all, as clients read it).
static WORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"=\?[^?\r\n]+\?([bBqQ])\?([^\r\n]*?)\?=").expect("a valid pattern")
});

/// Whether `bytes` has something to decode: a header naming an encoding,
/// an encoded word, or a parameter in its RFC 2231 form (`filename*=`).
pub(super) fn has_parts(bytes: &[u8]) -> bool {
    static OTHER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)=\?[^?\r\n]+\?[bq]\?|[;\s](?:file)?name\*[0-9]*\*?[ \t]*=")
            .expect("a valid pattern")
    });
    ENCODED.is_match(bytes) || OTHER.is_match(bytes)
}

/// A body being read, to decode at its end.
#[derive(Clone, Copy)]
struct Leaf {
    encoding: Encoding,
    start: usize,
}

/// Where the parse is.
struct Parse {
    mbox: bool,
    /// Open multiparts' boundaries, innermost last.
    stack: Vec<Boundary>,
    /// In a header block (since `header_at`), or a body.
    in_headers: bool,
    header_at: usize,
    header: Vec<u8>,
    /// Where header blocks were, in order.
    headers_seen: Vec<(usize, usize)>,
    leaf: Option<Leaf>,
    /// Decoded on to here already (see the module's docs).
    extended: usize,
    /// Attached messages' encoded bodies decoded on to here already.
    forward: usize,
    words: Vec<u8>,
    decoded: bool,
}

impl Extractor {
    /// The decoded parts of a message (see the module's docs), after what
    /// has been pushed already. False if nothing was decoded.
    pub(super) fn mime(&mut self, bytes: &[u8], depth: u32) -> bool {
        if depth >= MAX_DEPTH {
            // Not decoded: say so.
            self.truncated = true;
            return false;
        }
        let mut p = Parse {
            mbox: bytes.starts_with(b"From "),
            stack: vec![],
            in_headers: true,
            header_at: 0,
            header: vec![],
            headers_seen: vec![],
            leaf: None,
            extended: 0,
            forward: 0,
            words: vec![],
            decoded: false,
        };
        let mut lines = Lines { bytes, at: 0 };
        while let Some((at, line)) = lines.next_at() {
            if p.mbox && line.starts_with(b"From ") {
                self.end_part(&mut p, bytes, at, true, depth);
                p.stack.clear();
                p.in_headers = true;
                p.header_at = lines.at;
                continue;
            }
            if let Some((level, close, exact)) = delimiter(line, &p.stack) {
                self.end_part(&mut p, bytes, at, exact, depth);
                p.stack.truncate(level + 1);
                if close {
                    // What follows is the epilogue: as it is.
                    p.stack.pop();
                    p.in_headers = false;
                } else {
                    p.in_headers = true;
                    p.header_at = lines.at;
                }
                continue;
            }
            if !p.in_headers {
                continue;
            }
            if !line.is_empty() {
                p.header.extend_from_slice(line);
                p.header.push(b'\n');
                continue;
            }
            // The headers end: what the body is.
            self.end_headers(&mut p, at);
            let unfolded = unfolded(&p.header);
            let fields = fields(&unfolded);
            let encoding = fields
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case(b"content-transfer-encoding"))
                .map(|(_, v)| encoding_of(v))
                .find(|&e| e != Encoding::None)
                .unwrap_or(Encoding::None);
            let (kind, boundary) = fields
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(b"content-type"))
                .map(|(_, v)| content_type(v))
                .unwrap_or_default();
            p.header.clear();
            p.in_headers = false;
            // A container's own encoding is ignored, as clients ignore it:
            // its parts say theirs.
            if kind.starts_with(b"multipart/") && !boundary.is_empty() {
                if p.stack.len() < MAX_NESTING {
                    p.stack.push(boundary);
                } else {
                    self.truncated = true;
                }
            } else if kind.starts_with(b"message/") {
                // An attached message: its headers next. Encoded all the
                // same (which clients may decode), decoded too.
                p.in_headers = true;
                p.header_at = lines.at;
                if encoding != Encoding::None && lines.at >= p.forward {
                    let end = next_exact(bytes, lines.at, &p);
                    p.forward = end;
                    p.decoded |= self.decode(&bytes[lines.at.min(end)..end], encoding, depth);
                }
            } else if encoding != Encoding::None {
                p.leaf = Some(Leaf {
                    encoding,
                    start: lines.at,
                });
            }
        }
        self.end_part(&mut p, bytes, bytes.len(), true, depth);
        self.unread_encodings(&mut p, bytes, depth);
        if !p.words.is_empty() {
            self.push(b"\n");
            self.push(&p.words);
            p.decoded = true;
        }
        p.decoded
    }

    /// A header block ends at `at` (an empty line, a delimiter or the end):
    /// what it says that isn't plain, and where it was. Its lines, unfolded.
    fn end_headers(&mut self, p: &mut Parse, at: usize) {
        header_text(&p.header, &unfolded(&p.header), &mut p.words);
        p.headers_seen.push((p.header_at, at));
    }

    /// The part being read ends at `at`, at a delimiter (`exact` if it is
    /// one for every client) or the end: its body decoded.
    fn end_part(&mut self, p: &mut Parse, bytes: &[u8], at: usize, exact: bool, depth: u32) {
        if p.in_headers {
            self.end_headers(p, at);
            p.header.clear();
        }
        let Some(leaf) = p.leaf.take() else {
            return;
        };
        let mut end = at;
        if !exact && leaf.start >= p.extended {
            // On to the next exact delimiter, as a client matching
            // boundaries exactly reads it.
            end = next_exact(bytes, at, p);
            p.extended = end;
        }
        let body = &bytes[leaf.start.min(end)..end];
        p.decoded |= self.decode(body, leaf.encoding, depth);
    }

    /// Encoding headers not read as headers (the structure misread, or a
    /// message pasted into another file): the body after each, to the next
    /// line starting `--`, or the next such header.
    fn unread_encodings(&mut self, p: &mut Parse, bytes: &[u8], depth: u32) {
        // The match ends with the encoding's name (no captures: they'd
        // make the search slower).
        let found: Vec<(usize, Encoding)> = ENCODED
            .find_iter(bytes)
            .map(|m| {
                let e = if m.as_bytes().ends_with(b"4") {
                    Encoding::Base64
                } else {
                    Encoding::QuotedPrintable
                };
                (m.start(), e)
            })
            .collect();
        for (i, &(at, encoding)) in found.iter().enumerate() {
            let read = p.headers_seen.partition_point(|&(s, _)| s <= at);
            if read > 0 && at < p.headers_seen[read - 1].1 {
                continue;
            }
            let limit = found.get(i + 1).map_or(bytes.len(), |f| f.0);
            let mut lines = Lines {
                bytes: &bytes[..limit],
                at,
            };
            if lines.next_at().is_none() {
                continue;
            }
            // The rest of its headers, then the body.
            let mut start = None;
            let mut end = limit;
            while let Some((at, line)) = lines.next_at() {
                match start {
                    None if line.is_empty() => start = Some(lines.at),
                    Some(_)
                        if line.starts_with(b"--") || (p.mbox && line.starts_with(b"From ")) =>
                    {
                        end = at;
                        break;
                    }
                    _ => {}
                }
            }
            if let Some(start) = start {
                p.decoded |= self.decode(&bytes[start.min(end)..end], encoding, depth);
            }
        }
    }

    /// A body, decoded and read as a file of its own; false if it wasn't.
    fn decode(&mut self, body: &[u8], encoding: Encoding, depth: u32) -> bool {
        if encoding == Encoding::None {
            return false;
        }
        let budget = self.limits.max_inflated.saturating_sub(self.inflated);
        if budget == 0 || self.room() == 0 {
            self.truncated = true;
            return false;
        }
        let cap = self.limits.max_part.min(budget);
        let (out, cut) = match encoding {
            Encoding::Base64 => base64(body, cap),
            _ => quoted_printable(body, cap),
        };
        self.inflated += out.len();
        if cut {
            self.truncated = true;
        }
        self.push(b"\n");
        self.any(&out, depth + 1);
        true
    }
}

/// Lines, without their `\n` or `\r\n`.
struct Lines<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Lines<'a> {
    /// The next line and where it starts.
    fn next_at(&mut self) -> Option<(usize, &'a [u8])> {
        if self.at >= self.bytes.len() {
            return None;
        }
        let start = self.at;
        let rest = &self.bytes[start..];
        let (line, used) = match rest.iter().position(|&c| c == b'\n') {
            Some(n) => (&rest[..n], n + 1),
            None => (rest, rest.len()),
        };
        self.at += used;
        Some((start, line.strip_suffix(b"\r").unwrap_or(line)))
    }
}

impl<'a> Iterator for Lines<'a> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<&'a [u8]> {
        self.next_at().map(|(_, l)| l)
    }
}

/// Where the next line from `at` is that delimits for every client (an
/// exact delimiter of an open multipart, or a mailbox's `From ` line), or
/// the end.
fn next_exact(bytes: &[u8], at: usize, p: &Parse) -> usize {
    let mut rest = Lines { bytes, at };
    while let Some((at, line)) = rest.next_at() {
        if (p.mbox && line.starts_with(b"From "))
            || matches!(delimiter(line, &p.stack), Some((_, _, true)))
        {
            return at;
        }
    }
    bytes.len()
}

/// A header block's lines, folded lines unfolded (only those copied).
fn unfolded(header: &[u8]) -> Vec<Cow<'_, [u8]>> {
    let mut out: Vec<Cow<[u8]>> = vec![];
    for line in header.split(|&c| c == b'\n') {
        if line.first().is_some_and(|c| *c == b' ' || *c == b'\t')
            && let Some(last) = out.last_mut()
        {
            let last = last.to_mut();
            last.push(b' ');
            last.extend_from_slice(line.trim_ascii());
            continue;
        }
        if !line.is_empty() {
            out.push(Cow::Borrowed(line));
        }
    }
    out
}

/// The fields in a header block's lines (unfolded): (name, value).
fn fields<'a>(lines: &'a [Cow<'_, [u8]>]) -> Vec<(&'a [u8], &'a [u8])> {
    lines
        .iter()
        .filter_map(|line| {
            let colon = line.iter().position(|&c| c == b':')?;
            Some((line[..colon].trim_ascii(), &line[colon + 1..]))
        })
        .collect()
}

/// The encoding a `Content-Transfer-Encoding` value names: its first word,
/// as Thunderbird reads it (`base64; x` and `base64,x` are base64).
fn encoding_of(value: &[u8]) -> Encoding {
    let v = value.trim_ascii();
    let v = v.strip_prefix(b"\"").unwrap_or(v);
    let end = v
        .iter()
        .position(|&c| matches!(c, b';' | b',' | b'(' | b'"') || c.is_ascii_whitespace())
        .unwrap_or(v.len());
    match v[..end].to_ascii_lowercase().as_slice() {
        b"base64" => Encoding::Base64,
        b"quoted-printable" => Encoding::QuotedPrintable,
        _ => Encoding::None,
    }
}

/// A multipart's boundary: the one Thunderbird reads first, then any
/// other a client may read (see [`param`]).
type Boundary = Vec<Vec<u8>>;

/// A `Content-Type` value's type (`multipart/mixed`, in lower case) and
/// its boundary, each reading of at most [`MAX_BOUNDARY`] (empty if none).
fn content_type(value: &[u8]) -> (Vec<u8>, Boundary) {
    let (kind, list) = params(value);
    let (first, plain) = param(&list, b"boundary");
    let mut boundary: Boundary = vec![];
    for b in [first, plain].into_iter().flatten() {
        if !b.is_empty() && b.len() <= MAX_BOUNDARY && !boundary.contains(&b) {
            boundary.push(b);
        }
    }
    (kind, boundary)
}

/// A header value's parameters, in order: (name in lower case, value
/// unquoted).
type Params = Vec<(Vec<u8>, Vec<u8>)>;

/// A header value's first word (in lower case) and its parameters.
fn params(value: &[u8]) -> (Vec<u8>, Params) {
    let v = value.trim_ascii();
    let semi = v.iter().position(|&c| c == b';').unwrap_or(v.len());
    let kind = v[..semi].trim_ascii().to_ascii_lowercase();
    // Where the next `;` from `j` is, or the end.
    let next_semi = |j: usize| {
        v.get(j..)
            .and_then(|r| r.iter().position(|&c| c == b';'))
            .map_or(v.len(), |n| j + n)
    };
    let mut list = vec![];
    let mut i = semi;
    while i < v.len() {
        // `; name=value` or `; name="value"`.
        i += 1;
        let eq = v[i..].iter().position(|&c| c == b'=' || c == b';');
        let Some(eq) = eq.map(|e| i + e) else { break };
        let name = v[i..eq].trim_ascii().to_ascii_lowercase();
        if v[eq] == b';' {
            i = eq;
            continue;
        }
        let mut j = eq + 1;
        while v.get(j).is_some_and(|c| *c == b' ' || *c == b'\t') {
            j += 1;
        }
        let value: Vec<u8>;
        if v.get(j) == Some(&b'"') {
            let mut out = vec![];
            j += 1;
            while let Some(&c) = v.get(j) {
                j += 1;
                match c {
                    b'"' => break,
                    b'\\' => {
                        if let Some(&n) = v.get(j) {
                            out.push(n);
                            j += 1;
                        }
                    }
                    _ => out.push(c),
                }
            }
            value = out;
            i = next_semi(j);
        } else {
            let end = next_semi(j);
            value = v[j.min(end)..end].trim_ascii().to_vec();
            i = end;
        }
        list.push((name, value));
    }
    (kind, list)
}

/// A parameter's value as Thunderbird reads it: its RFC 2231 form if it
/// has one (`name*=utf-8''%41`, or continued: `name*0`, `name*1*`, ...,
/// joined while they run on), else the first `name=`. Then that first
/// `name=` itself, which other clients read.
fn param(list: &[(Vec<u8>, Vec<u8>)], base: &[u8]) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let plain = list.iter().find(|(n, _)| n == base).map(|(_, v)| v.clone());
    // (which piece, percent-encoded, value)
    let mut pieces: Vec<(u32, bool, &[u8])> = vec![];
    for (n, v) in list {
        let Some(rest) = n.strip_prefix(base).and_then(|r| r.strip_prefix(b"*")) else {
            continue;
        };
        if rest.is_empty() {
            pieces.push((0, true, v));
            continue;
        }
        let (num, ext) = match rest.strip_suffix(b"*") {
            Some(d) => (d, true),
            None => (rest, false),
        };
        if (1..=4).contains(&num.len()) && num.iter().all(u8::is_ascii_digit) {
            let n = num.iter().fold(0u32, |a, d| a * 10 + u32::from(d - b'0'));
            pieces.push((n, ext, v));
        }
    }
    // In order; the first of each number counts, and a gap ends them.
    pieces.sort_by_key(|p| p.0);
    let mut joined: Option<Vec<u8>> = None;
    let mut next = 0;
    for (n, ext, v) in pieces {
        if n < next {
            continue;
        }
        if n != next {
            break;
        }
        let mut v = v;
        if ext && n == 0 {
            // `charset'language'` first.
            let quotes: Vec<usize> = v
                .iter()
                .enumerate()
                .filter(|(_, c)| **c == b'\'')
                .map(|(i, _)| i)
                .take(2)
                .collect();
            if let [_, second] = quotes[..] {
                v = &v[second + 1..];
            }
        }
        let out = joined.get_or_insert_with(Vec::new);
        if ext {
            out.extend(percent_decoded(v));
        } else {
            out.extend_from_slice(v);
        }
        next += 1;
    }
    (joined.or_else(|| plain.clone()), plain)
}

/// `%XX` as the byte it names; anything else as it is.
fn percent_decoded(v: &[u8]) -> Vec<u8> {
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    while i < v.len() {
        if v[i] == b'%'
            && let (Some(h), Some(l)) = (
                v.get(i + 1).and_then(|&c| hex(c)),
                v.get(i + 2).and_then(|&c| hex(c)),
            )
        {
            out.push(h << 4 | l);
            i += 3;
        } else {
            out.push(v[i]);
            i += 1;
        }
    }
    out
}

/// Whether `line` delimits a part of an open multipart: which (its index
/// in `stack`), whether it closes it (`--b--`), and whether it is exactly
/// a delimiter for every client (the boundary Thunderbird reads, nothing
/// but spaces after) or only for some (another reading of the boundary,
/// or a line only starting with it). An exact delimiter of any open
/// multipart comes first, as clients match exactly; then the innermost.
fn delimiter(line: &[u8], stack: &[Boundary]) -> Option<(usize, bool, bool)> {
    let rest = line.strip_prefix(b"--")?;
    let read = |b: &[u8]| {
        let after = rest.strip_prefix(b)?;
        let close = after.starts_with(b"--");
        let tail = if close { &after[2..] } else { after };
        Some((close, tail.iter().all(|&c| c == b' ' || c == b'\t')))
    };
    let exact = stack.iter().enumerate().rev().find_map(|(i, b)| {
        let (close, exact) = read(b.first()?)?;
        exact.then_some((i, close, true))
    });
    exact.or_else(|| {
        stack.iter().enumerate().rev().find_map(|(i, b)| {
            b.iter()
                .find_map(|b| read(b))
                .map(|(close, _)| (i, close, false))
        })
    })
}

/// What a header block says that isn't plain in it, onto `out`, a line
/// each: lines with encoded words (RFC 2047), decoded in place (words next
/// to each other, only space between, join); and attachments' names in
/// their RFC 2231 form or quoted, as clients show them.
fn header_text(header: &[u8], lines: &[Cow<'_, [u8]>], out: &mut Vec<u8>) {
    // Only where a word may be (folded, it may match only unfolded).
    static START: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"=\?").expect("a valid pattern"));
    let words = START.is_match(header);
    for line in lines.iter().filter(|_| words) {
        if WORD.is_match(line) {
            decode_words(line, out);
            out.push(b'\n');
        }
    }
    for (name, value) in fields(lines) {
        if !name.eq_ignore_ascii_case(b"content-type")
            && !name.eq_ignore_ascii_case(b"content-disposition")
        {
            continue;
        }
        let (_, list) = params(value);
        for base in [&b"name"[..], b"filename"] {
            if let (Some(v), _) = param(&list, base) {
                out.extend_from_slice(&v);
                out.push(b'\n');
            }
        }
    }
}

/// `line` with its encoded words decoded in place.
fn decode_words(line: &[u8], out: &mut Vec<u8>) {
    let mut at = 0;
    let mut after_word = false;
    for c in WORD.captures_iter(line) {
        let (Some(all), Some(kind), Some(text)) = (c.get(0), c.get(1), c.get(2)) else {
            continue;
        };
        let between = &line[at..all.start()];
        if !(after_word && between.iter().all(u8::is_ascii_whitespace)) {
            out.extend_from_slice(between);
        }
        let text = text.as_bytes();
        let decoded = if kind.as_bytes().eq_ignore_ascii_case(b"b") {
            base64(text, text.len()).0
        } else {
            let under: Vec<u8> = text
                .iter()
                .map(|&c| if c == b'_' { b' ' } else { c })
                .collect();
            quoted_printable(&under, under.len()).0
        };
        out.extend_from_slice(&decoded);
        at = all.end();
        after_word = true;
    }
    out.extend_from_slice(&line[at..]);
}

/// Base64, leniently: what isn't in the alphabet is skipped, and padding
/// ends a group (encoders that join encoded chunks). At most `cap` bytes;
/// true if more were cut.
fn base64(b: &[u8], cap: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity((b.len() / 4 * 3).min(cap));
    let mut group = 0u32;
    let mut n = 0;
    let flush = |out: &mut Vec<u8>, group: u32, n: u32| {
        let bytes = (group << (6 * (4 - n))).to_be_bytes();
        let keep = match n {
            2 => 1,
            3 => 2,
            4 => 3,
            _ => 0,
        };
        out.extend_from_slice(&bytes[1..1 + keep]);
    };
    let alphabet = |c: &u8| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/';
    for (i, &c) in b.iter().enumerate() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                flush(&mut out, group, n);
                (group, n) = (0, 0);
                continue;
            }
            _ => continue,
        };
        group = group << 6 | u32::from(v);
        n += 1;
        if n == 4 {
            flush(&mut out, group, 4);
            (group, n) = (0, 0);
        }
        if out.len() >= cap {
            let cut = out.len() > cap || b[i + 1..].iter().any(alphabet);
            out.truncate(cap);
            return (out, cut);
        }
    }
    flush(&mut out, group, n);
    let cut = out.len() > cap;
    out.truncate(cap);
    (out, cut)
}

/// Quoted-printable: `=XX` is a byte, `=` at a line's end joins it to the
/// next, and anything else is as it is. At most `cap` bytes; true if more
/// were cut.
fn quoted_printable(b: &[u8], cap: usize) -> (Vec<u8>, bool) {
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(b.len().min(cap));
    let mut i = 0;
    while i < b.len() {
        if out.len() >= cap {
            return (out, true);
        }
        let c = b[i];
        if c != b'=' {
            out.push(c);
            i += 1;
            continue;
        }
        // A soft line break: `=`, maybe spaces, then the line's end.
        let rest = &b[i + 1..];
        let blanks = rest
            .iter()
            .take_while(|&&c| c == b' ' || c == b'\t')
            .count();
        match rest.get(blanks..) {
            Some([b'\r', b'\n', ..]) => {
                i += 1 + blanks + 2;
                continue;
            }
            Some([b'\n', ..]) => {
                i += 1 + blanks + 1;
                continue;
            }
            Some([]) => break,
            _ => {}
        }
        match (
            rest.first().and_then(|&c| hex(c)),
            rest.get(1).and_then(|&c| hex(c)),
        ) {
            (Some(h), Some(l)) => {
                out.push(h << 4 | l);
                i += 3;
            }
            _ => {
                out.push(b'=');
                i += 1;
            }
        }
    }
    (out, false)
}

#[cfg(test)]
mod tests;
