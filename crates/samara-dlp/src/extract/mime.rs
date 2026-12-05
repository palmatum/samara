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
//! part whose `Content-Type` is `multipart/*` opens its `boundary`, and
//! its parts begin after each line starting `--` and the boundary (a
//! prefix, as Thunderbird matches it); a line for an outer boundary closes
//! the inner ones. A `message/*` part's body is a message, its headers
//! read as headers. Any `Content-Transfer-Encoding` naming base64 or
//! quoted-printable (its first word) makes a part's body decoded, to the
//! next delimiter. Where a delimiter only starts with the boundary, a
//! client matching boundaries exactly reads on: the part is decoded on to
//! the next exact delimiter as well (such stretches never overlap). In a
//! mailbox (a file starting `From `), a `From ` line starts the next
//! message.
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

/// A header naming an encoding to decode, at a line's start.
static ENCODED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?im)^content-transfer-encoding:[ \t]*(?:\r?\n[ \t]+)?\x22?(?:base64|quoted-printable)",
    )
    .expect("a valid pattern")
});

/// Whether `bytes` has an encoded part to decode: a header naming one.
pub(super) fn has_parts(bytes: &[u8]) -> bool {
    static WORD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"=\?[^?\s]{1,64}\?[bBqQ]\?").expect("a valid pattern"));
    ENCODED.is_match(bytes) || WORD.is_match(bytes)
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
    stack: Vec<Vec<u8>>,
    /// In a header block (since `header_at`), or a body.
    in_headers: bool,
    header_at: usize,
    header: Vec<u8>,
    /// Where header blocks were, in order.
    headers_seen: Vec<(usize, usize)>,
    leaf: Option<Leaf>,
    /// Decoded on to here already (see the module's docs).
    extended: usize,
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
            let fields = fields(&p.header);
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
            if encoding != Encoding::None {
                p.leaf = Some(Leaf {
                    encoding,
                    start: lines.at,
                });
            } else if kind.starts_with(b"multipart/")
                && let Some(b) = boundary
            {
                if p.stack.len() < MAX_NESTING {
                    p.stack.push(b);
                } else {
                    self.truncated = true;
                }
            } else if kind.starts_with(b"message/") {
                // An attached message: its headers next.
                p.in_headers = true;
                p.header_at = lines.at;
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
    /// its encoded words, and where it was.
    fn end_headers(&mut self, p: &mut Parse, at: usize) {
        encoded_words(&p.header, &mut p.words);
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
            let mut rest = Lines { bytes, at };
            end = bytes.len();
            while let Some((at, line)) = rest.next_at() {
                if (p.mbox && line.starts_with(b"From "))
                    || matches!(delimiter(line, &p.stack), Some((_, _, true)))
                {
                    end = at;
                    break;
                }
            }
            p.extended = end;
        }
        let body = &bytes[leaf.start.min(end)..end];
        p.decoded |= self.decode(body, leaf.encoding, depth);
    }

    /// Encoding headers not read as headers (the structure misread, or a
    /// message pasted into another file): the body after each, to the next
    /// line starting `--`, or the next such header.
    fn unread_encodings(&mut self, p: &mut Parse, bytes: &[u8], depth: u32) {
        let found: Vec<usize> = ENCODED.find_iter(bytes).map(|m| m.start()).collect();
        for (i, &at) in found.iter().enumerate() {
            let read = p.headers_seen.partition_point(|&(s, _)| s <= at);
            if read > 0 && at < p.headers_seen[read - 1].1 {
                continue;
            }
            let limit = found.get(i + 1).copied().unwrap_or(bytes.len());
            let mut lines = Lines {
                bytes: &bytes[..limit],
                at,
            };
            let Some((_, line)) = lines.next_at() else {
                continue;
            };
            let encoding = line
                .iter()
                .position(|&c| c == b':')
                .map_or(Encoding::None, |c| encoding_of(&line[c + 1..]));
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

/// A header block's fields, folded lines unfolded: (name, value).
fn fields(header: &[u8]) -> Vec<(&[u8], Vec<u8>)> {
    let mut out: Vec<(&[u8], Vec<u8>)> = vec![];
    for line in header.split(|&c| c == b'\n') {
        if line.first().is_some_and(|c| *c == b' ' || *c == b'\t') {
            if let Some((_, v)) = out.last_mut() {
                v.push(b' ');
                v.extend_from_slice(line.trim_ascii());
            }
            continue;
        }
        if let Some(colon) = line.iter().position(|&c| c == b':') {
            out.push((line[..colon].trim_ascii(), line[colon + 1..].to_vec()));
        }
    }
    out
}

/// The encoding a `Content-Transfer-Encoding` value names: its first word,
/// as Thunderbird reads it (`base64; x` is base64).
fn encoding_of(value: &[u8]) -> Encoding {
    let v = value.trim_ascii();
    let v = v.strip_prefix(b"\"").unwrap_or(v);
    let end = v
        .iter()
        .position(|&c| c == b';' || c == b'(' || c == b'"' || c.is_ascii_whitespace())
        .unwrap_or(v.len());
    match v[..end].to_ascii_lowercase().as_slice() {
        b"base64" => Encoding::Base64,
        b"quoted-printable" => Encoding::QuotedPrintable,
        _ => Encoding::None,
    }
}

/// A `Content-Type` value's type (`multipart/mixed`, in lower case) and
/// its `boundary`, if it has one (of at most [`MAX_BOUNDARY`]).
fn content_type(value: &[u8]) -> (Vec<u8>, Option<Vec<u8>>) {
    let v = value.trim_ascii();
    let semi = v.iter().position(|&c| c == b';').unwrap_or(v.len());
    let kind = v[..semi].trim_ascii().to_ascii_lowercase();
    // Where the next `;` from `j` is, or the end.
    let next_semi = |j: usize| {
        v.get(j..)
            .and_then(|r| r.iter().position(|&c| c == b';'))
            .map_or(v.len(), |n| j + n)
    };
    let mut boundary = None;
    let mut i = semi;
    while i < v.len() {
        // `; name=value` or `; name="value"`.
        i += 1;
        let eq = v[i..].iter().position(|&c| c == b'=' || c == b';');
        let Some(eq) = eq.map(|e| i + e) else { break };
        let name = v[i..eq].trim_ascii();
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
        if boundary.is_none() && name.eq_ignore_ascii_case(b"boundary") {
            boundary = Some(value);
        }
    }
    let boundary = boundary.filter(|b| !b.is_empty() && b.len() <= MAX_BOUNDARY);
    (kind, boundary)
}

/// Whether `line` delimits a part of an open multipart: which (its index
/// in `stack`, the innermost tried first), whether it closes it (`--b--`),
/// and whether it is exactly a delimiter (nothing but spaces after), not
/// one only by starting with the boundary.
fn delimiter(line: &[u8], stack: &[Vec<u8>]) -> Option<(usize, bool, bool)> {
    let rest = line.strip_prefix(b"--")?;
    stack.iter().enumerate().rev().find_map(|(i, b)| {
        let after = rest.strip_prefix(b.as_slice())?;
        let close = after.starts_with(b"--");
        let tail = if close { &after[2..] } else { after };
        Some((i, close, tail.iter().all(|&c| c == b' ' || c == b'\t')))
    })
}

/// Encoded words (RFC 2047) in a header block, decoded onto `out`, one
/// header to a line; words next to each other (only space between) join.
fn encoded_words(header: &[u8], out: &mut Vec<u8>) {
    static WORD: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"=\?[^?\s]{1,64}\?([bBqQ])\?([^?\s]*)\?=").expect("a valid pattern")
    });
    let mut last: Option<usize> = None;
    for c in WORD.captures_iter(header) {
        let (Some(all), Some(kind), Some(text)) = (c.get(0), c.get(1), c.get(2)) else {
            continue;
        };
        let next_to =
            last.is_some_and(|e| header[e..all.start()].iter().all(u8::is_ascii_whitespace));
        if last.is_some() && !next_to {
            out.push(b'\n');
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
        last = Some(all.end());
    }
    if last.is_some() {
        out.push(b'\n');
    }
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
