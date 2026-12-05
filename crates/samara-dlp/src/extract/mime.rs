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
//! The message is read in one pass, line by line. A part starts at the
//! top, after a line delimiting a multipart boundary declared earlier, or
//! (in a mailbox, a file starting `From `) after a `From ` line. Its
//! headers run to the first empty line and its body to the next such
//! line, so parts don't overlap and every byte is looked at a bounded
//! number of times. Decoders are lenient, as mail clients are: base64
//! skips what isn't in its alphabet, so stray characters can't end a part
//! early.
//!
//! What's decoded counts against the extraction limits, as archive entries
//! do: at most `max_part` for one part, `max_inflated` for all.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::bytes::Regex;

use super::{Extractor, MAX_DEPTH};

/// Boundaries remembered, at most: more, and the message is flagged
/// truncated.
const MAX_BOUNDARIES: usize = 10_000;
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

/// Whether `bytes` has an encoded part to decode: a header naming one.
pub(super) fn has_parts(bytes: &[u8]) -> bool {
    static ENCODED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?im)^content-transfer-encoding:[ \t]*(?:\r?\n[ \t]+)?(?:base64|quoted-printable)",
        )
        .expect("a valid pattern")
    });
    static WORD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"=\?[^?\s]{1,64}\?[bBqQ]\?").expect("a valid pattern"));
    ENCODED.is_match(bytes) || WORD.is_match(bytes)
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
        let mbox = bytes.starts_with(b"From ");
        let mut boundaries: HashSet<Vec<u8>> = HashSet::new();
        let mut words: Vec<u8> = vec![];
        let mut decoded = false;
        let mut lines = Lines { bytes, at: 0 };
        // Each part: its headers, then its body.
        'parts: loop {
            let mut header = vec![];
            let mut encoding = Encoding::None;
            let mut ended = true;
            for line in lines.by_ref() {
                if line.is_empty() {
                    ended = false;
                    break;
                }
                header.extend_from_slice(line);
                header.push(b'\n');
            }
            for (name, value) in fields(&header) {
                if name.eq_ignore_ascii_case(b"content-transfer-encoding") {
                    encoding = match value.trim_ascii().to_ascii_lowercase().as_slice() {
                        b"base64" => Encoding::Base64,
                        b"quoted-printable" => Encoding::QuotedPrintable,
                        _ => Encoding::None,
                    };
                }
            }
            for b in boundaries_in(&header) {
                if boundaries.len() >= MAX_BOUNDARIES {
                    self.truncated = true;
                    break;
                }
                boundaries.insert(b);
            }
            encoded_words(&header, &mut words);
            if ended {
                break;
            }
            // The body, to a delimiter (or a mailbox's next message).
            let start = lines.at;
            let mut end = bytes.len();
            let mut more = false;
            while let Some(line) = lines.next_at() {
                let (at, line) = line;
                if is_delimiter(line, &boundaries) || (mbox && line.starts_with(b"From ")) {
                    end = at;
                    more = true;
                    break;
                }
            }
            let body = &bytes[start..end.max(start)];
            if encoding != Encoding::None {
                let budget = self.limits.max_inflated.saturating_sub(self.inflated);
                if budget == 0 || self.room() == 0 {
                    self.truncated = true;
                    break 'parts;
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
                decoded = true;
            }
            if !more {
                break;
            }
        }
        if !words.is_empty() {
            self.push(b"\n");
            self.push(&words);
            decoded = true;
        }
        decoded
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

/// The `boundary` parameters in a header block.
fn boundaries_in(header: &[u8]) -> Vec<Vec<u8>> {
    static BOUNDARY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)[;\s]boundary[ \t]*=[ \t]*(?:"([^"\r\n]*)"|([^;\s"]+))"#)
            .expect("a valid pattern")
    });
    BOUNDARY
        .captures_iter(header)
        .filter_map(|c| c.get(1).or_else(|| c.get(2)))
        .map(|m| m.as_bytes())
        .filter(|b| !b.is_empty() && b.len() <= MAX_BOUNDARY)
        .map(<[u8]>::to_vec)
        .collect()
}

/// Whether `line` delimits a part of a known boundary (`--b`, or `--b--`
/// at the end).
fn is_delimiter(line: &[u8], boundaries: &HashSet<Vec<u8>>) -> bool {
    let Some(rest) = line.strip_prefix(b"--") else {
        return false;
    };
    let rest = rest.trim_ascii_end();
    boundaries.contains(rest)
        || rest
            .strip_suffix(b"--")
            .is_some_and(|b| boundaries.contains(b))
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
