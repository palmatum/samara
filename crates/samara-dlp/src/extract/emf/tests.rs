// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
use std::time::{Duration, Instant};

use super::super::{Kind, Limits, text};
use super::*;

mod glyphs;

fn rec(kind: u32, body: &[u8]) -> Vec<u8> {
    let mut body = body.to_vec();
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }
    let mut r = kind.to_le_bytes().to_vec();
    r.extend_from_slice(&(8 + body.len() as u32).to_le_bytes());
    r.extend_from_slice(&body);
    r
}

fn header() -> Vec<u8> {
    let mut body = vec![0; 80];
    body[32..36].copy_from_slice(SIGNATURE);
    rec(EMR_HEADER, &body)
}

fn eof() -> Vec<u8> {
    rec(EMR_EOF, &[0; 12])
}

/// `EMR_EXTTEXTOUTW` drawing `s` at (x, y), each character `adv` wide
/// (no advances if 0), with `options`.
fn text_w(x: i32, y: i32, s: &str, adv: i32, options: u32) -> Vec<u8> {
    text_units(x, y, &s.encode_utf16().collect::<Vec<_>>(), adv, options)
}

/// `EMR_EXTTEXTOUTW` drawing 16-bit `units` (characters or glyphs).
fn text_units(x: i32, y: i32, units: &[u16], adv: i32, options: u32) -> Vec<u8> {
    let mut body = vec![0u8; 68];
    let put =
        |b: &mut Vec<u8>, at: usize, v: u32| b[at - 8..at - 4].copy_from_slice(&v.to_le_bytes());
    put(&mut body, 36, x as u32);
    put(&mut body, 40, y as u32);
    put(&mut body, 44, units.len() as u32);
    put(&mut body, 48, 76);
    put(&mut body, 52, options);
    for u in units {
        body.extend_from_slice(&u.to_le_bytes());
    }
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }
    if adv != 0 {
        let off = 8 + body.len() as u32;
        put(&mut body, 72, off);
        for _ in units {
            body.extend_from_slice(&adv.to_le_bytes());
        }
    }
    rec(EMR_EXTTEXTOUTW, &body)
}

fn text_a(x: i32, y: i32, s: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8; 68];
    let put =
        |b: &mut Vec<u8>, at: usize, v: u32| b[at - 8..at - 4].copy_from_slice(&v.to_le_bytes());
    put(&mut body, 36, x as u32);
    put(&mut body, 40, y as u32);
    put(&mut body, 44, s.len() as u32);
    put(&mut body, 48, 76);
    body.extend_from_slice(s);
    rec(EMR_EXTTEXTOUTA, &body)
}

fn small(x: i32, y: i32, s: &str, options: u32) -> Vec<u8> {
    let mut body = vec![0u8; 28];
    let put =
        |b: &mut Vec<u8>, at: usize, v: u32| b[at - 8..at - 4].copy_from_slice(&v.to_le_bytes());
    put(&mut body, 8, x as u32);
    put(&mut body, 12, y as u32);
    put(&mut body, 20, options);
    let n = if options & ETO_SMALL_CHARS != 0 {
        body.extend_from_slice(s.as_bytes());
        s.len()
    } else {
        let u: Vec<u16> = s.encode_utf16().collect();
        u.iter()
            .for_each(|c| body.extend_from_slice(&c.to_le_bytes()));
        u.len()
    };
    put(&mut body, 16, n as u32);
    if options & ETO_NO_RECT == 0 {
        // The bounds come before the text.
        let tail = body.split_off(28);
        body.extend_from_slice(&[0; 16]);
        body.extend_from_slice(&tail);
    }
    rec(EMR_SMALLTEXTOUT, &body)
}

fn page(records: &[Vec<u8>]) -> Vec<u8> {
    let mut b = header();
    records.iter().for_each(|r| b.extend_from_slice(r));
    b.extend_from_slice(&eof());
    b
}

/// The text drawn, the kind, and whether it was cut short. What follows
/// the drawn text (the rest's strings, starting with the first header's
/// signature) is left out.
fn read(b: &[u8]) -> (String, Kind, bool) {
    let x = text(b, Limits::default());
    let t = String::from_utf8_lossy(&x.text).into_owned();
    let drawn = t.split_once("\n EMF").map_or(t.as_str(), |(d, _)| d);
    (drawn.to_string(), x.kind, x.truncated)
}

fn all(b: &[u8]) -> String {
    String::from_utf8_lossy(&text(b, Limits::default()).text).into_owned()
}

#[test]
fn runs_are_read_as_words_and_lines() {
    // One glyph at a time, as many apps print: no gap, one word.
    let mut recs: Vec<Vec<u8>> = "SSN"
        .chars()
        .enumerate()
        .map(|(i, c)| text_w(100 + 10 * i as i32, 50, &c.to_string(), 10, 0))
        .collect();
    // A gap of a character's width: a new word.
    recs.push(text_w(140, 50, "123-45-6789", 10, 0));
    // Lower down: a new line.
    recs.push(text_w(100, 80, "Name: ", 10, 0));
    // Right after, with no gap: the same word.
    recs.push(text_w(160, 80, "Alic", 10, 0));
    // A little gap (kerning): still the same word.
    recs.push(text_w(201, 80, "e", 10, 0));
    // Back to the left on the same line, and runs with no advances: each
    // a word, wherever the next starts.
    recs.push(text_w(0, 80, "x", 0, 0));
    recs.push(text_w(84, 80, "y", 0, 0));
    let (t, kind, truncated) = read(&page(&recs));
    assert_eq!(t, "SSN 123-45-6789\nName: Alice x y");
    assert_eq!(kind, Kind::Emf);
    assert!(!truncated);
}

#[test]
fn every_kind_of_text_record_is_read() {
    let b = page(&[
        text_a(0, 0, b"ansi \xe9"),
        small(0, 20, "wide", 0),
        small(0, 40, "norect", ETO_NO_RECT),
        small(0, 60, "bytes", ETO_SMALL_CHARS | ETO_NO_RECT),
        small(0, 80, "bytes+rect", ETO_SMALL_CHARS),
        // Advances in pairs (x and y): only x counts.
        {
            let mut r = text_w(0, 100, "ab", 0, ETO_PDY);
            let off = r.len() as u32;
            r[72..76].copy_from_slice(&off.to_le_bytes());
            r.extend_from_slice(&[10, 0, 0, 0, 99, 0, 0, 0, 10, 0, 0, 0, 99, 0, 0, 0]);
            let n = r.len() as u32;
            r[4..8].copy_from_slice(&n.to_le_bytes());
            r
        },
        text_w(20, 100, "cd", 10, 0),
    ]);
    let (t, ..) = read(&b);
    assert_eq!(t, "ansi é\nwide\nnorect\nbytes\nbytes+rect\nabcd");
}

#[test]
fn glyph_indices_without_their_font_are_skipped() {
    let b = page(&[
        text_w(0, 0, "seen", 10, 0),
        text_w(0, 20, "hidden", 10, ETO_GLYPH_INDEX),
        small(0, 40, "hidden", ETO_GLYPH_INDEX),
    ]);
    assert_eq!(read(&b).0, "seen");
    // The page counts as one part that couldn't be read.
    assert_eq!(text(&b, Limits::default()).skipped, 1);
    // Each page that has some counts.
    let mut two = page(&[text_w(0, 0, "x", 10, ETO_GLYPH_INDEX)]);
    two.extend(page(&[text_w(0, 0, "seen", 10, 0)]));
    two.extend(page(&[small(0, 0, "y", ETO_GLYPH_INDEX)]));
    assert_eq!(text(&two, Limits::default()).skipped, 2);
    // A page with none doesn't.
    assert_eq!(
        text(&page(&[text_w(0, 0, "seen", 10, 0)]), Limits::default()).skipped,
        0
    );
}

#[test]
fn a_spool_file_gives_up_each_page() {
    // The spool file's own records (header, document name, devmode) come
    // first, and between pages; only the EMFs in it are read.
    let mut b = SPOOL_VERSION.to_vec();
    b.extend_from_slice(&[0x40, 0, 0, 0]);
    b.extend_from_slice(
        &"Doc name"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    b.extend_from_slice(&[0x0C, 0, 0, 0, 0, 1, 0, 0]);
    b.extend(page(&[text_w(0, 0, "page one", 10, 0)]));
    // After a page's end, records aren't its.
    b.extend(text_w(0, 0, "trailing", 10, 0));
    b.extend_from_slice(&[0x0D, 0, 0, 0, 8, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
    b.extend(page(&[text_w(0, 0, "page two", 10, 0)]));
    let (t, kind, _) = read(&b);
    assert_eq!(t, "page one\npage two");
    assert_eq!(kind, Kind::Emf);
    // Something else that starts like a spool file (an icon) is raw.
    let ico = [0, 0, 1, 0, 1, 0, 16, 16, b'1', b'2'];
    let x = text(&ico, Limits::default());
    assert_eq!(x.kind, Kind::Raw);
    assert_eq!(&*x.text, &ico[..]);
}

#[test]
fn damaged_records_end_the_page_and_nothing_is_read_outside() {
    // A text record whose characters run past it.
    let mut lying = text_w(0, 0, "abcd", 10, 0);
    lying[44..48].copy_from_slice(&1000u32.to_le_bytes());
    // Advances past it: the text still counts, without them.
    let mut far = text_w(0, 20, "ok", 10, 0);
    far[72..76].copy_from_slice(&u32::MAX.to_le_bytes());
    // A record size past the end, then one of 0: the page stops.
    let mut b = page(&[lying, far, text_w(0, 40, "kept", 10, 0)]);
    let tail = b.len() - eof().len();
    b.truncate(tail);
    b.extend_from_slice(&[84, 0, 0, 0, 0xF0, 0xFF, 0, 0]);
    assert_eq!(read(&b).0, "ok\nkept");
    let mut zero = page(&[text_w(0, 0, "before", 10, 0)]);
    let tail = zero.len() - eof().len();
    zero.truncate(tail);
    zero.extend_from_slice(&[84, 0, 0, 0, 0, 0, 0, 0]);
    zero.extend(text_w(0, 20, "after", 10, 0));
    assert_eq!(read(&zero).0, "before");
    // A misaligned record ends the page too.
    let mut odd = page(&[text_w(0, 0, "before", 10, 0)]);
    let tail = odd.len() - eof().len();
    odd.truncate(tail);
    odd.extend_from_slice(&[84, 0, 0, 0, 10, 0, 0, 0, 0, 0]);
    odd.extend(text_w(0, 20, "after", 10, 0));
    assert_eq!(read(&odd).0, "before");
    // A signature in a record too small to be a header: not a page.
    let mut small_header = rec(EMR_HEADER, &[0; 40]);
    small_header[40..44].copy_from_slice(SIGNATURE);
    small_header.extend(text_w(0, 0, "not a page", 10, 0));
    assert_eq!(read(&small_header).1, Kind::Raw);
    // A page cut anywhere: no panic, and nothing beyond what's there.
    let whole = page(&[text_w(0, 0, "123-45-6789", 10, 0), small(0, 9, "x", 0)]);
    for n in 0..whole.len() {
        let _ = read(&whole[..n]);
    }
    // Mangled: no panic.
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    for _ in 0..2000 {
        let mut m = whole.clone();
        for _ in 0..4 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let i = (seed as usize) % m.len();
            m[i] = (seed >> 32) as u8;
        }
        let _ = read(&m);
    }
}

#[test]
fn text_stops_at_the_limit() {
    let b = page(&[text_w(0, 0, &"A".repeat(1000), 10, 0)]);
    let x = text(
        &b,
        Limits {
            max_text: 100,
            ..Limits::default()
        },
    );
    assert_eq!(x.text.len(), 100);
    assert!(x.truncated);
}

#[test]
fn hostile_layouts_stay_linear() {
    let budget = Duration::from_secs(if cfg!(debug_assertions) { 3 } else { 1 });
    let n = 1 << 20;
    // Signatures everywhere, with no header around them.
    let sigs = SIGNATURE.repeat(n);
    // Headers everywhere, each a page with no records.
    let headers = header().repeat(n / 16);
    // One page of one-character runs, each on its own line.
    let runs = page(
        &(0..n / 64)
            .map(|i| text_w(0, i as i32, "1", 10, 0))
            .collect::<Vec<_>>(),
    );
    for b in [sigs, headers, runs] {
        let t = Instant::now();
        let x = text(&b, Limits::default());
        assert!(t.elapsed() < budget, "{:?}", t.elapsed());
        assert!(x.text.len() <= b.len());
    }
}

#[test]
fn nothing_hides_by_looking_like_a_metafile() {
    let ssn = "SSN 123-45-6789";
    // Text after a header, which reads as a record too long to be one.
    let mut after = header();
    after.extend_from_slice(ssn.as_bytes());
    assert!(all(&after).contains(ssn));
    // After a page's end, or before it in what looks like a spool file.
    let mut spool = SPOOL_VERSION.to_vec();
    spool.extend_from_slice(b"\x00SSN 234-56-7890\x00");
    spool.extend(page(&[]));
    spool.extend_from_slice(ssn.as_bytes());
    let t = all(&spool);
    assert!(t.contains("SSN 234-56-7890") && t.contains(ssn), "{t:?}");
    // In a record that isn't text (a comment), as UTF-16 at either
    // alignment, or as glyph indices.
    let utf16: Vec<u8> = ssn.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut odd = vec![0];
    odd.extend_from_slice(&utf16);
    let b = page(&[
        rec(70, &utf16),
        rec(70, &odd),
        text_w(0, 0, ssn, 10, ETO_GLYPH_INDEX),
    ]);
    assert_eq!(all(&b).matches(ssn).count(), 3, "{:?}", all(&b));
    // Drawn text isn't counted twice, even as single bytes.
    let b = page(&[text_a(0, 0, ssn.as_bytes())]);
    assert_eq!(all(&b).matches(ssn).count(), 1);
    // A zip behind a metafile's header: its entries are read.
    let mut zip = vec![];
    {
        use std::io::Write;
        let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut zip));
        let o = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        w.start_file("a.txt", o).unwrap();
        w.write_all(ssn.repeat(20).as_bytes()).unwrap();
        w.finish().unwrap();
    }
    let mut b = page(&[]);
    b.extend_from_slice(&zip);
    let x = text(&b, Limits::default());
    assert_eq!(x.kind, Kind::Emf);
    assert!(String::from_utf8_lossy(&x.text).contains(&ssn.repeat(20)));
}
