// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Stream filters: `FlateDecode`, `LZWDecode`, `ASCII85Decode` and
//! `ASCIIHexDecode`, in chains of at most [`MAX_FILTERS`], with PNG and
//! TIFF predictors after Flate and LZW.
//!
//! Every stage stops once it has produced one byte more than the cap (which
//! tells a cut-off stream apart), so a decompression bomb, an LZW code
//! bomb, a run of ASCII85 `z`s or a chain of them costs no more than the
//! cap per stage. Each stage is one pass over its input. Predictors never
//! make data larger, and keep no row buffer of their own: a row declared
//! huge costs nothing.

use std::io::Read;

use super::Obj;

/// Filters one stream may chain.
pub(super) const MAX_FILTERS: usize = 8;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Flate,
    Lzw,
    A85,
    AHex,
}

fn kind(name: &[u8]) -> Option<Kind> {
    Some(match name {
        b"FlateDecode" | b"Fl" => Kind::Flate,
        b"LZWDecode" | b"LZW" => Kind::Lzw,
        b"ASCII85Decode" | b"A85" => Kind::A85,
        b"ASCIIHexDecode" | b"AHx" => Kind::AHex,
        _ => return None,
    })
}

/// How a predictor undoes itself.
#[derive(Clone, Copy, Debug)]
enum Predictor {
    None,
    Tiff {
        colors: usize,
        bpc: usize,
        /// Samples in a row.
        samples: usize,
        row: usize,
    },
    Png {
        /// Bytes per pixel (at least one).
        bpp: usize,
        row: usize,
    },
}

fn predictor(parms: Option<&Obj>) -> Option<Predictor> {
    let Some(p) = parms else {
        return Some(Predictor::None);
    };
    let int = |k: &[u8], d: i64| p.get(k).and_then(Obj::int).unwrap_or(d);
    let predictor = int(b"Predictor", 1);
    if predictor == 1 {
        return Some(Predictor::None);
    }
    let colors = usize::try_from(int(b"Colors", 1))
        .ok()
        .filter(|c| (1..=32).contains(c))?;
    let bpc = usize::try_from(int(b"BitsPerComponent", 8))
        .ok()
        .filter(|b| matches!(b, 1 | 2 | 4 | 8 | 16))?;
    let columns = usize::try_from(int(b"Columns", 1))
        .ok()
        .filter(|&c| c >= 1)?;
    let samples = colors.checked_mul(columns)?;
    let row = samples.checked_mul(bpc)?.checked_add(7)? / 8;
    match predictor {
        2 => Some(Predictor::Tiff {
            colors,
            bpc,
            samples,
            row,
        }),
        10..=15 => Some(Predictor::Png {
            bpp: (colors * bpc).div_ceil(8),
            row,
        }),
        _ => None,
    }
}

/// One filter of a chain, checked before any work is done.
pub(super) struct Stage {
    kind: Kind,
    predictor: Predictor,
    early_change: bool,
}

/// What decoding gave.
pub(super) struct Decoded {
    pub data: Vec<u8>,
    /// Bytes every stage produced together, to charge to the limits.
    pub produced: usize,
    /// A stage was cut off at a limit.
    pub truncated: bool,
}

/// The stages for `filters` (each with its parameters); `None` if a filter
/// isn't one this reads, or its parameters aren't, or there are more than
/// [`MAX_FILTERS`].
pub(super) fn plan(filters: &[(&[u8], Option<&Obj>)]) -> Option<Vec<Stage>> {
    if filters.len() > MAX_FILTERS {
        return None;
    }
    filters
        .iter()
        .map(|&(name, parms)| {
            let kind = kind(name)?;
            let predictor = match kind {
                Kind::Flate | Kind::Lzw => predictor(parms)?,
                _ => Predictor::None,
            };
            let early_change = parms
                .and_then(|p| p.get(b"EarlyChange"))
                .and_then(Obj::int)
                .unwrap_or(1)
                != 0;
            Some(Stage {
                kind,
                predictor,
                early_change,
            })
        })
        .collect()
}

/// `data` through the stages, each stage's output at most `max_part`
/// bytes, and all of them together at most `budget`.
pub(super) fn run(data: &[u8], stages: &[Stage], max_part: usize, budget: usize) -> Decoded {
    let mut cur = std::borrow::Cow::Borrowed(data);
    let mut produced = 0usize;
    let mut truncated = false;
    for s in stages {
        let cap = max_part.min(budget.saturating_sub(produced));
        // One more than the cap tells a cut-off stage apart.
        let limit = cap.saturating_add(1);
        let mut out = match s.kind {
            Kind::Flate => inflate(&cur, limit),
            Kind::Lzw => lzw(&cur, s.early_change, limit),
            Kind::A85 => ascii85(&cur, limit),
            Kind::AHex => ascii_hex(&cur, limit),
        };
        if out.len() > cap {
            truncated = true;
            out.truncate(cap);
        }
        out = unpredict(out, s.predictor);
        produced += out.len();
        cur = out.into();
    }
    Decoded {
        data: cur.into_owned(),
        produced,
        truncated,
    }
}

/// Zlib, or raw deflate if that gives nothing. A damaged stream gives up
/// what inflated before the damage.
fn inflate(raw: &[u8], limit: usize) -> Vec<u8> {
    let mut buf = vec![];
    let _ = flate2::read::ZlibDecoder::new(raw)
        .take(limit as u64)
        .read_to_end(&mut buf);
    if buf.is_empty() && !raw.is_empty() {
        let _ = flate2::read::DeflateDecoder::new(raw)
            .take(limit as u64)
            .read_to_end(&mut buf);
    }
    buf
}

/// LZW codes of 9 to 12 bits, most significant bit first, with a clear
/// code (256) and an end code (257). With `early`, the code width grows
/// one code early (the default). What decoded before a bad code is kept.
fn lzw(data: &[u8], early: bool, limit: usize) -> Vec<u8> {
    const MAX: usize = 4096;
    // Each entry: the entry it extends, its last byte, its first byte and
    // its length (at most 4096).
    let mut prefix = [0u16; MAX];
    let mut last = [0u8; MAX];
    let mut first = [0u8; MAX];
    let mut len = [0u16; MAX];
    for i in 0..256 {
        last[i] = i as u8;
        first[i] = i as u8;
        len[i] = 1;
    }
    let early = usize::from(early);
    let mut next = 258usize;
    let mut width = 9u32;
    let mut prev: Option<usize> = None;
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut bytes = data.iter();
    let mut out = vec![];
    while out.len() < limit {
        while bits < width {
            let Some(&b) = bytes.next() else {
                return out;
            };
            acc = acc << 8 | u32::from(b);
            bits += 8;
        }
        let code = ((acc >> (bits - width)) & ((1 << width) - 1)) as usize;
        bits -= width;
        acc &= (1 << bits) - 1;
        if code == 256 {
            next = 258;
            width = 9;
            prev = None;
            continue;
        }
        if code == 257 {
            break;
        }
        let known = code < 256 || (258..next).contains(&code);
        let entry = match prev {
            // A code made from the previous one and its own first byte.
            Some(p) if code == next && next < MAX => (p, first[p]),
            Some(p) if known => (p, first[code]),
            None if known => {
                emit(&mut out, code, &prefix, &last, &len);
                prev = Some(code);
                continue;
            }
            _ => break,
        };
        if next < MAX {
            let (p, b) = entry;
            prefix[next] = p as u16;
            last[next] = b;
            first[next] = first[p];
            len[next] = len[p] + 1;
            next += 1;
        }
        emit(&mut out, code, &prefix, &last, &len);
        prev = Some(code);
        if next + early >= 1 << width && width < 12 {
            width += 1;
        }
    }
    out
}

/// Append an LZW table entry's bytes.
fn emit(out: &mut Vec<u8>, mut code: usize, prefix: &[u16], last: &[u8], len: &[u16]) {
    let n = usize::from(len[code]);
    let start = out.len();
    out.resize(start + n, 0);
    for i in (start..start + n).rev() {
        out[i] = last[code];
        code = usize::from(prefix[code]);
    }
}

/// ASCII base-85: groups of five characters for four bytes, `z` for four
/// zeros, up to `~>`. What decoded before a bad character is kept.
fn ascii85(data: &[u8], limit: usize) -> Vec<u8> {
    let mut data = data;
    while let [c, rest @ ..] = data
        && super::is_space(*c)
    {
        data = rest;
    }
    let data = data.strip_prefix(b"<~").unwrap_or(data);
    let mut out = vec![];
    let mut acc = 0u64;
    let mut n = 0;
    for &c in data {
        if out.len() >= limit {
            return out;
        }
        match c {
            b'~' => break,
            c if super::is_space(c) => {}
            b'z' if n == 0 => out.extend_from_slice(&[0; 4]),
            b'!'..=b'u' => {
                acc = acc * 85 + u64::from(c - b'!');
                n += 1;
                if n == 5 {
                    let Ok(v) = u32::try_from(acc) else {
                        return out;
                    };
                    out.extend_from_slice(&v.to_be_bytes());
                    acc = 0;
                    n = 0;
                }
            }
            _ => break,
        }
    }
    // A last, short group: padded with the highest digit.
    if n > 1 {
        for _ in n..5 {
            acc = acc * 85 + 84;
        }
        let v = u32::try_from(acc).unwrap_or(u32::MAX);
        out.extend_from_slice(&v.to_be_bytes()[..n - 1]);
    }
    out
}

/// Hex digits, up to `>`; a last odd digit is followed by a zero.
fn ascii_hex(data: &[u8], limit: usize) -> Vec<u8> {
    let mut out = vec![];
    let mut hi: Option<u8> = None;
    for &c in data {
        if out.len() >= limit {
            return out;
        }
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            c if super::is_space(c) => continue,
            _ => break,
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

fn unpredict(data: Vec<u8>, p: Predictor) -> Vec<u8> {
    match p {
        Predictor::None => data,
        Predictor::Png { bpp, row } => png(&data, bpp, row),
        Predictor::Tiff {
            colors,
            bpc,
            samples,
            row,
        } => tiff(data, colors, bpc, samples, row),
    }
}

/// PNG rows: a filter-type byte, then the row. The row above is what was
/// already written out, so no buffer is kept of it.
fn png(data: &[u8], bpp: usize, row: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let Some(stride) = row.checked_add(1) else {
        return out;
    };
    for r in data.chunks(stride) {
        let (t, r) = (r[0], &r[1..]);
        let start = out.len();
        for (i, &x) in r.iter().enumerate() {
            let k = start + i;
            let a = if i >= bpp { out[k - bpp] } else { 0 };
            let b = if start >= row { out[k - row] } else { 0 };
            let c = if i >= bpp && start >= row {
                out[k - row - bpp]
            } else {
                0
            };
            let v = match t {
                1 => x.wrapping_add(a),
                2 => x.wrapping_add(b),
                3 => x.wrapping_add(((u16::from(a) + u16::from(b)) / 2) as u8),
                4 => x.wrapping_add(paeth(a, b, c)),
                // None, or a type there isn't: as it is.
                _ => x,
            };
            out.push(v);
        }
    }
    out
}

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let (ia, ib, ic) = (i16::from(a), i16::from(b), i16::from(c));
    let p = ia + ib - ic;
    let (pa, pb, pc) = ((p - ia).abs(), (p - ib).abs(), (p - ic).abs());
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

/// TIFF predictor 2: each sample is the difference from the one of the
/// same color before it in the row.
fn tiff(mut data: Vec<u8>, colors: usize, bpc: usize, samples: usize, row: usize) -> Vec<u8> {
    if row == 0 {
        return data;
    }
    let mask = (1u32 << bpc) - 1;
    let get = |r: &[u8], j: usize| -> u32 {
        if bpc == 16 {
            u32::from(u16::from_be_bytes([r[2 * j], r[2 * j + 1]]))
        } else {
            let bit = j * bpc;
            u32::from(r[bit / 8]) >> (8 - bpc - bit % 8) & mask
        }
    };
    let set = |r: &mut [u8], j: usize, v: u32| {
        if bpc == 16 {
            r[2 * j..2 * j + 2].copy_from_slice(&(v as u16).to_be_bytes());
        } else {
            let bit = j * bpc;
            let shift = 8 - bpc - bit % 8;
            let b = &mut r[bit / 8];
            *b = (*b & !((mask as u8) << shift)) | ((v as u8) << shift);
        }
    };
    for r in data.chunks_mut(row) {
        let n = samples.min(r.len() * 8 / bpc);
        for j in colors..n {
            let v = (get(r, j - colors) + get(r, j)) & mask;
            set(r, j, v);
        }
    }
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    /// LZW codes that build one entry of 3,839 bytes and name it `n` times.
    fn lzw_bomb(n: usize) -> Vec<u8> {
        let mut out = vec![];
        let (mut acc, mut bits, mut width) = (0u64, 0u32, 9u32);
        let mut put = |code: u32, width: u32| {
            acc = acc << width | u64::from(code);
            bits += width;
            while bits >= 8 {
                out.push((acc >> (bits - 8)) as u8);
                bits -= 8;
            }
            acc &= (1 << bits) - 1;
        };
        put(256, width);
        put(u32::from(b'a'), width);
        for next in 258..4096u32 {
            put(next, width);
            if next + 2 >= 1 << width && width < 12 {
                width += 1;
            }
        }
        for _ in 0..n {
            put(4095, 12);
        }
        put(257, 12);
        put(0, 7);
        out
    }

    #[test]
    fn every_stage_stops_at_its_limit() {
        let full = lzw(&lzw_bomb(1), true, usize::MAX);
        assert_eq!(
            full.len(),
            (1..=3839).sum::<usize>() + 3839,
            "the bomb is what it says"
        );
        assert!(full.iter().all(|&c| c == b'a'));
        // Uncapped, these would be 380 MB, 4 MB, 1 MB and 16 MB.
        let bomb = lzw_bomb(100_000);
        assert!(lzw(&bomb, true, 1000).len() <= 1000 + 4096);
        assert!(ascii85(&b"z".repeat(1 << 20), 1000).len() <= 1004);
        assert!(ascii_hex(&b"00".repeat(1 << 20), 1000).len() <= 1001);
        let mut e = flate2::write::ZlibEncoder::new(vec![], flate2::Compression::fast());
        std::io::Write::write_all(&mut e, &vec![0; 16 << 20]).unwrap();
        assert!(inflate(&e.finish().unwrap(), 1000).len() <= 1000);
        // And a chain as a whole: no more than the budget, whatever each
        // stage could give.
        let stages = plan(&[(b"AHx", None), (b"LZW", None)]).unwrap();
        let hex: Vec<u8> = bomb
            .iter()
            .flat_map(|b| format!("{b:02x}").into_bytes())
            .collect();
        let d = run(&hex, &stages, 1 << 20, 1500);
        assert!(d.truncated && d.produced <= 1500, "{}", d.produced);
    }

    #[test]
    fn predictors_keep_no_row_of_their_own() {
        // Rows declared far longer than the data: one pass over the data.
        let p = Obj::Dict(vec![
            (b"Predictor".to_vec(), Obj::Int(12)),
            (b"Colors".to_vec(), Obj::Int(32)),
            (b"BitsPerComponent".to_vec(), Obj::Int(16)),
            (b"Columns".to_vec(), Obj::Int(i64::from(i32::MAX))),
        ]);
        let pred = predictor(Some(&p)).unwrap();
        assert_eq!(unpredict(vec![2, 1, 2, 3], pred), [1, 2, 3]);
        let p = Obj::Dict(vec![
            (b"Predictor".to_vec(), Obj::Int(2)),
            (b"Columns".to_vec(), Obj::Int(i64::MAX)),
        ]);
        assert!(predictor(Some(&p)).is_none(), "a row that overflows");
    }
}
