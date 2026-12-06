// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Text drawn as glyph indices, read through fonts embedded in the file.
//! The fonts are built here: a table directory, a `name`, a `head` and a
//! `cmap`, which is all that is read of them.

use super::super::font::{MAX_FONTS, MAX_GLYPHS};
use super::*;

const SSN: &str = "SSN 123-45-6789";

/// An sfnt from its tables.
fn sfnt(tables: &[(&[u8; 4], Vec<u8>)]) -> Vec<u8> {
    let mut f = 0x0001_0000u32.to_be_bytes().to_vec();
    f.extend_from_slice(&(tables.len() as u16).to_be_bytes());
    f.extend_from_slice(&[0; 6]);
    let mut at = 12 + 16 * tables.len();
    let mut data = vec![];
    for (tag, t) in tables {
        f.extend_from_slice(*tag);
        f.extend_from_slice(&[0; 4]);
        f.extend_from_slice(&(at as u32).to_be_bytes());
        f.extend_from_slice(&(t.len() as u32).to_be_bytes());
        let mut t = t.clone();
        while !t.len().is_multiple_of(4) {
            t.push(0);
        }
        at += t.len();
        data.extend(t);
    }
    f.extend(data);
    f
}

fn be16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_be_bytes());
}

fn be32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_be_bytes());
}

/// A `name` table with the family name, for Windows.
fn name_table(family: &str) -> Vec<u8> {
    let s: Vec<u8> = family.encode_utf16().flat_map(u16::to_be_bytes).collect();
    let mut t = vec![];
    for v in [0, 1, 18, 3, 1, 0x409, 1, s.len() as u16, 0] {
        be16(&mut t, v);
    }
    t.extend(s);
    t
}

/// A `head` table with its style (bold 1, italic 2).
fn head(style: u16) -> Vec<u8> {
    let mut t = vec![0; 54];
    t[44..46].copy_from_slice(&style.to_be_bytes());
    t
}

/// A format 4 subtable: segments of (first code, last code, delta, glyph
/// array or none).
fn format4(segs: &[(u16, u16, u16, &[u16])]) -> Vec<u8> {
    let mut segs = segs.to_vec();
    segs.push((0xFFFF, 0xFFFF, 1, &[]));
    let n = segs.len();
    let mut t = vec![];
    for v in [4, 0, 0, 2 * n as u16, 0, 0, 0] {
        be16(&mut t, v);
    }
    segs.iter().for_each(|s| be16(&mut t, s.1));
    be16(&mut t, 0);
    segs.iter().for_each(|s| be16(&mut t, s.0));
    segs.iter().for_each(|s| be16(&mut t, s.2));
    // Range offsets: from each one's own place to its glyphs, after them.
    let mut arrays = vec![];
    for (i, s) in segs.iter().enumerate() {
        if s.3.is_empty() {
            be16(&mut t, 0);
        } else {
            be16(&mut t, (2 * (n - i) + arrays.len()) as u16);
            s.3.iter().for_each(|&g| be16(&mut arrays, g));
        }
    }
    t.extend(arrays);
    let len = t.len() as u16;
    t[2..4].copy_from_slice(&len.to_be_bytes());
    t
}

/// A format 12 subtable: groups of (first code, last code, first glyph).
fn format12(groups: &[(u32, u32, u32)]) -> Vec<u8> {
    let mut t = vec![];
    be16(&mut t, 12);
    be16(&mut t, 0);
    be32(&mut t, 16 + 12 * groups.len() as u32);
    be32(&mut t, 0);
    be32(&mut t, groups.len() as u32);
    for &(a, b, g) in groups {
        be32(&mut t, a);
        be32(&mut t, b);
        be32(&mut t, g);
    }
    t
}

/// A `cmap` table: subtables by (platform, encoding).
fn cmap(subtables: &[(u16, u16, Vec<u8>)]) -> Vec<u8> {
    let mut t = vec![];
    be16(&mut t, 0);
    be16(&mut t, subtables.len() as u16);
    let mut at = 4 + 8 * subtables.len();
    let mut data = vec![];
    for (p, e, s) in subtables {
        be16(&mut t, *p);
        be16(&mut t, *e);
        be32(&mut t, at as u32);
        at += s.len();
        data.extend_from_slice(s);
    }
    t.extend(data);
    t
}

/// A font named `family` whose glyph for each printable ASCII character
/// is the character's code plus `shift`, as fonts' usually are (less 29).
fn font(family: &str, style: u16, shift: u16) -> Vec<u8> {
    sfnt(&[
        (
            b"cmap",
            cmap(&[(3, 1, format4(&[(0x20, 0x7E, shift, &[])]))]),
        ),
        (b"head", head(style)),
        (b"name", name_table(family)),
    ])
}

/// The glyphs `s` is drawn with in a font made by [`font`].
fn glyphs(s: &str, shift: u16) -> Vec<u16> {
    s.encode_utf16().map(|c| c + shift).collect()
}

/// An `EMR_COMMENT_EMFSPOOL` holding font definition records.
fn spool_fonts(records: &[Vec<u8>]) -> Vec<u8> {
    let data: Vec<u8> = records.concat();
    let mut body = (8 + data.len() as u32).to_le_bytes().to_vec();
    body.extend_from_slice(&COMMENT_EMFSPOOL.to_le_bytes());
    body.extend_from_slice(&SPOOL_FONTS.to_le_bytes());
    body.extend(data);
    rec(EMR_COMMENT, &body)
}

fn padded(mut v: Vec<u8>) -> Vec<u8> {
    while !v.len().is_multiple_of(4) {
        v.push(0);
    }
    v
}

/// `EMRI_SUBSET_FONT` (7) or `EMRI_DELTA_FONT` (8).
fn subset(kind: u32, ufi: u32, font: &[u8]) -> Vec<u8> {
    let mut r = kind.to_le_bytes().to_vec();
    r.extend_from_slice(&(8 + font.len() as u32).to_le_bytes());
    r.extend_from_slice(&ufi.to_le_bytes());
    r.extend_from_slice(&[0; 4]);
    r.extend_from_slice(font);
    padded(r)
}

/// `EMRI_ENGINE_FONT`: one file, after its size and padding to 8.
fn engine(font: &[u8]) -> Vec<u8> {
    let mut r = 2u32.to_le_bytes().to_vec();
    r.extend_from_slice(&(16 + font.len() as u32).to_le_bytes());
    r.extend_from_slice(&0u32.to_le_bytes());
    r.extend_from_slice(&1u32.to_le_bytes());
    r.extend_from_slice(&(font.len() as u32).to_le_bytes());
    r.extend_from_slice(&[0; 4]);
    r.extend_from_slice(font);
    padded(r)
}

/// A font's id, as GDI computes it ([MS-EMF] 2.2.27).
fn checksum(font: &[u8]) -> u32 {
    let mut sum = 0u32;
    for w in font.as_chunks::<4>().0 {
        sum = sum
            .wrapping_add(sum.wrapping_mul(256))
            .wrapping_add(u32::from_le_bytes(*w));
    }
    sum.max(2)
}

/// `EMR_EXTCREATEFONTINDIRECTW`: font object `ih` asking for `face`.
fn create_font(ih: u32, face: &str, weight: i32, italic: bool) -> Vec<u8> {
    let mut body = vec![0u8; 96];
    body[0..4].copy_from_slice(&ih.to_le_bytes());
    body[20..24].copy_from_slice(&weight.to_le_bytes());
    body[24] = u8::from(italic);
    for (i, u) in face.encode_utf16().enumerate() {
        body[32 + 2 * i..34 + 2 * i].copy_from_slice(&u.to_le_bytes());
    }
    rec(EMR_EXTCREATEFONTINDIRECTW, &body)
}

fn select(ih: u32) -> Vec<u8> {
    rec(EMR_SELECTOBJECT, &ih.to_le_bytes())
}

fn force_ufi(ufi: u32) -> Vec<u8> {
    rec(EMR_FORCEUFIMAPPING, &[ufi.to_le_bytes(), [0; 4]].concat())
}

/// Glyphs `g` drawn at (x, y), each 10 wide.
fn draw(x: i32, y: i32, g: &[u16]) -> Vec<u8> {
    text_units(x, y, g, 10, ETO_GLYPH_INDEX)
}

fn skipped(b: &[u8]) -> u32 {
    text(b, Limits::default()).skipped
}

#[test]
fn glyph_indices_are_read_through_the_embedded_font() {
    let secret = font("Secret Sans", 0, 3);
    let b = page(&[
        spool_fonts(&[subset(7, 0x1234_5678, &secret)]),
        create_font(1, "Secret Sans", 400, false),
        select(1),
        draw(0, 0, &glyphs(SSN, 3)),
        // EMR_SMALLTEXTOUT too, as glyph indices.
        {
            let g = glyphs("Name: Alice", 3);
            let mut r = small(0, 20, &String::from_utf16_lossy(&g), ETO_GLYPH_INDEX);
            r[20..24].copy_from_slice(&(ETO_GLYPH_INDEX | ETO_NO_RECT).to_le_bytes());
            let tail = r.split_off(36 + 16);
            r.truncate(36);
            r.extend(tail);
            let n = r.len() as u32;
            r[4..8].copy_from_slice(&n.to_le_bytes());
            r
        },
    ]);
    let (t, kind, truncated) = read(&b);
    assert_eq!(t, format!("{SSN}\nName: Alice"));
    assert_eq!((kind, truncated, skipped(&b)), (Kind::Emf, false, 0));
    // The face is matched whatever its case, and a vertical one (`@`).
    let b = page(&[
        spool_fonts(&[subset(7, 1, &secret)]),
        create_font(1, "@SECRET sans", 400, false),
        select(1),
        draw(0, 0, &glyphs(SSN, 3)),
    ]);
    assert_eq!(read(&b).0, SSN);
    // A whole font (EMRI_ENGINE_FONT) is read the same way.
    let b = page(&[
        spool_fonts(&[engine(&secret)]),
        create_font(1, "Secret Sans", 400, false),
        select(1),
        draw(0, 0, &glyphs(SSN, 3)),
    ]);
    assert_eq!((read(&b).0.as_str(), skipped(&b)), (SSN, 0));
}

#[test]
fn every_kind_of_cmap_is_read() {
    let digits: Vec<u16> = (40..50).collect();
    let tables = [
        // Characters through a glyph array, and a delta added to it.
        cmap(&[(
            3,
            1,
            format4(&[(0x30, 0x39, 0, &digits), (0x41, 0x5A, 100, &[])]),
        )]),
        // 32-bit groups.
        cmap(&[(
            3,
            10,
            format12(&[(0x30, 0x39, 40), (0x41, 0x5A, 100 + 0x41)]),
        )]),
        // A symbol font: characters moved up to 0xF0xx.
        cmap(&[(
            3,
            0,
            format4(&[
                (0xF030, 0xF039, 0, &digits),
                (0xF041, 0xF05A, 100u16.wrapping_sub(0xF000), &[]),
            ]),
        )]),
    ];
    for t in tables {
        let f = sfnt(&[(b"cmap", t), (b"name", name_table("F"))]);
        let mut g: Vec<u16> = "123".bytes().map(|c| 40 + u16::from(c - b'0')).collect();
        g.extend("AB".bytes().map(|c| 100 + u16::from(c)));
        let b = page(&[
            spool_fonts(&[subset(7, 9, &f)]),
            create_font(1, "F", 400, false),
            select(1),
            draw(0, 0, &g),
        ]);
        assert_eq!(read(&b).0, "123AB");
    }
    // A glyph two characters map to reads as the lower (a space, not a
    // no-break space), and the fuller subtable comes first.
    let f = sfnt(&[
        (
            b"cmap",
            cmap(&[
                (
                    3,
                    1,
                    format4(&[
                        (0xA0, 0xA0, 5u16.wrapping_sub(0xA0), &[]),
                        (0x41, 0x41, 6u16.wrapping_sub(0x41), &[]),
                    ]),
                ),
                (3, 10, format12(&[(0x20, 0x20, 5), (0x1F600, 0x1F600, 6)])),
            ]),
        ),
        (b"name", name_table("F")),
    ]);
    let b = page(&[
        spool_fonts(&[subset(7, 9, &f)]),
        create_font(1, "F", 400, false),
        select(1),
        draw(0, 0, &[6, 5, 6]),
    ]);
    assert_eq!(read(&b).0, "\u{1F600} \u{1F600}");
}

#[test]
fn a_subset_grows_with_its_deltas_wherever_they_are() {
    // The subset has the digits up to 5; a delta, without a name, on a
    // later page brings the rest.
    let ufi = 0xBEEF;
    let low = sfnt(&[
        (b"cmap", cmap(&[(3, 1, format4(&[(0x20, 0x35, 3, &[])]))])),
        (b"name", name_table("Secret Sans")),
    ]);
    let high = sfnt(&[(b"cmap", cmap(&[(3, 1, format4(&[(0x36, 0x7E, 3, &[])]))]))]);
    let mut b = page(&[
        spool_fonts(&[subset(7, ufi, &low)]),
        create_font(1, "Secret Sans", 400, false),
        select(1),
        draw(0, 0, &glyphs(SSN, 3)),
    ]);
    b.extend(page(&[
        spool_fonts(&[subset(8, ufi, &high)]),
        create_font(1, "Secret Sans", 400, false),
        select(1),
        draw(0, 0, &glyphs("987", 3)),
    ]));
    let t = all(&b);
    assert!(t.starts_with(&format!("{SSN}\n987")), "{t:?}");
    assert_eq!(skipped(&b), 0);
    // A delta for another font doesn't add to it.
    let other = page(&[
        spool_fonts(&[subset(7, ufi, &low), subset(8, ufi + 1, &high)]),
        create_font(1, "Secret Sans", 400, false),
        select(1),
        draw(0, 0, &glyphs(SSN, 3)),
    ]);

    // `low` maps only the digits, the space and the dash.
    let t = all(&other);
    assert!(
        t.starts_with("\u{FFFD}\u{FFFD}\u{FFFD} 123-45-\u{FFFD}\u{FFFD}\u{FFFD}\u{FFFD}\n"),
        "{t:?}"
    );
    assert_eq!(skipped(&other), 1);
}

#[test]
fn the_font_drawn_in_is_the_one_meant() {
    // Two fonts by one name, telling glyphs apart differently: which one
    // is meant can't be told, so nothing is guessed.
    let a = font("Twin", 0, 3);
    let b2 = font("Twin", 0, 7);
    let (ua, ub) = (checksum(&a), checksum(&b2));
    let fonts = spool_fonts(&[engine(&a), engine(&b2)]);
    let twin = |g: Vec<u16>, pre: Vec<Vec<u8>>| {
        let mut r = vec![fonts.clone(), create_font(1, "Twin", 400, false)];
        r.extend(pre);
        r.push(select(1));
        r.push(draw(0, 0, &g));
        page(&r)
    };
    let b = twin(glyphs(SSN, 3), vec![]);
    assert_eq!((read(&b).0.as_str(), skipped(&b)), ("", 1));
    // The spooler says which, by the font's id: before the font is
    // created, or after it is selected.
    let b = twin(glyphs(SSN, 7), vec![force_ufi(ub)]);
    assert_eq!((read(&b).0.as_str(), skipped(&b)), (SSN, 0));
    let mut r = page(&[
        fonts.clone(),
        create_font(1, "Twin", 400, false),
        select(1),
        force_ufi(ua),
        draw(0, 0, &glyphs(SSN, 3)),
    ]);
    assert_eq!(read(&r).0, SSN);
    // An id no embedded font has: back to the name, which is ambiguous.
    r = twin(glyphs(SSN, 3), vec![force_ufi(0x5151)]);
    assert_eq!(skipped(&r), 1);
    // Bold and regular, told apart by style.
    let fonts = spool_fonts(&[
        subset(7, 1, &font("Face", 0, 3)),
        subset(7, 2, &font("Face", 1, 7)),
    ]);
    let b = page(&[
        fonts.clone(),
        create_font(1, "Face", 700, false),
        create_font(2, "Face", 400, false),
        select(1),
        draw(0, 0, &glyphs("bold", 7)),
        select(2),
        draw(0, 20, &glyphs("regular", 3)),
    ]);
    assert_eq!(read(&b).0, "bold\nregular");
    // A font of another name isn't used, nor one for a stock font.
    let b = page(&[
        fonts,
        create_font(1, "Other", 400, false),
        select(1),
        draw(0, 0, &glyphs("x", 3)),
    ]);
    assert_eq!(skipped(&b), 1);
    let b = page(&[
        spool_fonts(&[subset(7, 1, &font("Face", 0, 3))]),
        create_font(1, "Face", 400, false),
        select(1),
        select(STOCK | 13),
        draw(0, 0, &glyphs("x", 3)),
    ]);
    assert_eq!(skipped(&b), 1);
}

#[test]
fn font_objects_are_followed() {
    let fonts = spool_fonts(&[subset(7, 1, &font("Secret Sans", 0, 3))]);
    // A font's index reused for a pen: selecting it selects the pen, and
    // the font drawn in is still the one before (none).
    let pen = rec(
        38,
        &[1u32.to_le_bytes(), [0; 4], [0; 4], [0; 4], [0; 4]].concat(),
    );
    let b = page(&[
        fonts.clone(),
        create_font(1, "Secret Sans", 400, false),
        pen,
        select(1),
        draw(0, 0, &glyphs("x", 3)),
    ]);
    assert_eq!(skipped(&b), 1);
    // Deleted, then selected: nothing to select.
    let b = page(&[
        fonts.clone(),
        create_font(1, "Secret Sans", 400, false),
        rec(EMR_DELETEOBJECT, &1u32.to_le_bytes()),
        select(1),
        draw(0, 0, &glyphs("x", 3)),
    ]);
    assert_eq!(skipped(&b), 1);
    // Selecting a pen leaves the font selected.
    let b = page(&[
        fonts.clone(),
        create_font(1, "Secret Sans", 400, false),
        select(1),
        select(2),
        select(STOCK | 7),
        draw(0, 0, &glyphs(SSN, 3)),
    ]);
    assert_eq!((read(&b).0.as_str(), skipped(&b)), (SSN, 0));
    // Each page has its own objects.
    let mut b = page(&[
        fonts.clone(),
        create_font(1, "Secret Sans", 400, false),
        select(1),
    ]);
    b.extend(page(&[draw(0, 0, &glyphs("x", 3))]));
    assert_eq!(skipped(&b), 1);
    // Past the object table's limit, a font that couldn't be kept is
    // selected: what it draws isn't read in the font selected before.
    let mut recs = vec![
        fonts.clone(),
        create_font(1, "Secret Sans", 400, false),
        select(1),
    ];
    recs.extend((2..=MAX_OBJECTS as u32 + 1).map(|i| create_font(i, "Other Sans", 400, false)));
    recs.push(select(MAX_OBJECTS as u32 + 1));
    recs.push(draw(0, 0, &glyphs(SSN, 3)));
    let b = page(&recs);
    assert!(!all(&b).contains("123-45-6789"), "{:?}", all(&b));
    assert_eq!(skipped(&b), 1);
}

/// An EMF+ comment holding `records`.
fn plus(records: &[Vec<u8>]) -> Vec<u8> {
    let data = records.concat();
    let mut body = (4 + data.len() as u32).to_le_bytes().to_vec();
    body.extend_from_slice(&COMMENT_EMFPLUS.to_le_bytes());
    body.extend(data);
    rec(EMR_COMMENT, &body)
}

fn plus_rec(kind: u32, flags: u32, data: &[u8]) -> Vec<u8> {
    let data = padded(data.to_vec());
    let mut r = (kind | flags << 16).to_le_bytes().to_vec();
    r.extend_from_slice(&(12 + data.len() as u32).to_le_bytes());
    r.extend_from_slice(&(data.len() as u32).to_le_bytes());
    r.extend(data);
    r
}

fn le_units(s: &[u16]) -> Vec<u8> {
    s.iter().flat_map(|u| u.to_le_bytes()).collect()
}

fn plus_font_object(id: u32, family: &str, style: u32) -> Vec<u8> {
    let name: Vec<u16> = family.encode_utf16().collect();
    let mut d = vec![];
    for v in [0xDBC0_1002, 12f32.to_bits(), 3, style, 0, name.len() as u32] {
        d.extend_from_slice(&v.to_le_bytes());
    }
    d.extend(le_units(&name));
    plus_rec(PLUS_OBJECT, id | PLUS_FONT << 8, &d)
}

fn plus_string(x: f32, y: f32, s: &str) -> Vec<u8> {
    let u: Vec<u16> = s.encode_utf16().collect();
    let mut d = vec![];
    for v in [0, 0, u.len() as u32, x.to_bits(), y.to_bits(), 0, 0] {
        d.extend_from_slice(&v.to_le_bytes());
    }
    d.extend(le_units(&u));
    plus_rec(PLUS_DRAW_STRING, 0x8000, &d)
}

/// `EmfPlusDrawDriverString` in font `id`, each glyph 10 apart.
fn plus_driver(id: u32, x: f32, y: f32, g: &[u16], options: u32) -> Vec<u8> {
    let mut d = vec![];
    for v in [0, options, 0, g.len() as u32] {
        d.extend_from_slice(&v.to_le_bytes());
    }
    d.extend(le_units(g));
    for i in 0..g.len() {
        d.extend_from_slice(&(x + 10.0 * i as f32).to_bits().to_le_bytes());
        d.extend_from_slice(&y.to_bits().to_le_bytes());
    }
    plus_rec(PLUS_DRAW_DRIVER_STRING, id | 0x8000, &d)
}

#[test]
fn emf_plus_text_is_read() {
    let units: Vec<u16> = "Zoë 123-45-6789".encode_utf16().collect();
    let b = page(&[
        spool_fonts(&[subset(7, 1, &font("Secret Sans", 0, 3))]),
        plus(&[
            plus_string(0.0, 0.0, "Name: Zoë"),
            plus_driver(0, 0.0, 20.0, &units, PLUS_CMAP_LOOKUP),
            plus_font_object(3, "Secret Sans", 0),
            plus_driver(3, 0.0, 40.0, &glyphs("SSN", 3), 0),
            plus_driver(3, 40.0, 40.0, &glyphs("123-45-6789", 3), 0),
        ]),
    ]);
    let (t, ..) = read(&b);
    assert_eq!(t, "Name: Zoë\nZoë 123-45-6789\nSSN 123-45-6789");
    assert_eq!(skipped(&b), 0);
    // Glyphs in a font that isn't embedded, or no font at all: skipped.
    let b = page(&[plus(&[
        plus_font_object(3, "Arial", 0),
        plus_driver(3, 0.0, 0.0, &glyphs("SSN", 3), 0),
    ])]);
    assert_eq!(skipped(&b), 1);
    let b = page(&[plus(&[plus_driver(9, 0.0, 0.0, &glyphs("SSN", 3), 0)])]);
    assert_eq!(skipped(&b), 1);
    // An object put in a font's place replaces it.
    let b = page(&[
        spool_fonts(&[subset(7, 1, &font("Secret Sans", 0, 3))]),
        plus(&[
            plus_font_object(3, "Secret Sans", 0),
            plus_rec(PLUS_OBJECT, 3 | 1 << 8, &[0; 8]),
            plus_driver(3, 0.0, 0.0, &glyphs("SSN", 3), 0),
        ]),
    ]);
    assert_eq!(skipped(&b), 1);
    // EMF+ text isn't read twice.
    let b = page(&[plus(&[plus_string(0.0, 0.0, SSN)])]);
    assert_eq!(all(&b).matches(SSN).count(), 1);
}

#[test]
fn glyphs_a_font_doesnt_map_are_skipped() {
    // A ligature, or a glyph past the cmap: the rest is read.
    let mut g = glyphs("SSN 123", 3);
    g.push(500);
    let b = page(&[
        spool_fonts(&[subset(7, 1, &font("Secret Sans", 0, 3))]),
        create_font(1, "Secret Sans", 400, false),
        select(1),
        draw(0, 0, &g),
    ]);
    assert_eq!(read(&b).0, "SSN 123\u{FFFD}");
    assert_eq!(skipped(&b), 1);
    // A font that isn't TrueType (compressed, Type 1), or has no cmap.
    for f in [
        b"\x00\x02compressed".to_vec(),
        sfnt(&[(b"name", name_table("Secret Sans"))]),
    ] {
        let b = page(&[
            spool_fonts(&[subset(7, 1, &f)]),
            create_font(1, "Secret Sans", 400, false),
            select(1),
            draw(0, 0, &glyphs("x", 3)),
        ]);
        assert_eq!(skipped(&b), 1);
    }
}

#[test]
fn glyph_text_stays_within_twice_the_input() {
    // One-byte glyphs a font maps to three-byte characters, and glyphs it
    // doesn't map (three-byte U+FFFD), by the thousand.
    let wide = sfnt(&[
        (
            b"cmap",
            cmap(&[(
                3,
                1,
                format4(&[(0x4E00, 0x4EFF, 0x41u16.wrapping_sub(0x4E00), &[])]),
            )]),
        ),
        (b"head", head(0)),
        (b"name", name_table("Secret Sans")),
    ]);
    let narrow = ETO_SMALL_CHARS | ETO_GLYPH_INDEX | ETO_NO_RECT;
    for (s, mapped) in [("A".repeat(10_000), true), ("z".repeat(10_000), false)] {
        let b = page(&[
            spool_fonts(&[subset(7, 1, &wide)]),
            create_font(1, "Secret Sans", 400, false),
            select(1),
            small(0, 0, &s, narrow),
        ]);
        let x = text(&b, Limits::default());
        assert!(
            x.text.len() <= 2 * b.len(),
            "{} > 2 * {}",
            x.text.len(),
            b.len()
        );
        // As much as fits is read, and the rest counts as skipped.
        assert_eq!(x.text.starts_with("\u{4E00}\u{4E00}".as_bytes()), mapped);
        assert_eq!(x.skipped, 1);
    }
}

#[test]
fn a_collection_gives_each_face() {
    let (a, b2) = (font("Mincho", 0, 3), font("PMincho", 0, 7));
    let mut ttc = b"ttcf".to_vec();
    ttc.extend_from_slice(&0x0001_0000u32.to_be_bytes());
    ttc.extend_from_slice(&2u32.to_be_bytes());
    let base = 20;
    ttc.extend_from_slice(&(base as u32).to_be_bytes());
    ttc.extend_from_slice(&((base + a.len()) as u32).to_be_bytes());
    // Each face's table offsets are from the collection's start.
    for (f, at) in [(&a, base), (&b2, base + a.len())] {
        let mut f = f.clone();
        let n = u16::from_be_bytes([f[4], f[5]]) as usize;
        for i in 0..n {
            let o = 12 + 16 * i + 8;
            let v = u32::from_be_bytes(f[o..o + 4].try_into().unwrap()) + at as u32;
            f[o..o + 4].copy_from_slice(&v.to_be_bytes());
        }
        ttc.extend(f);
    }
    let b = page(&[
        spool_fonts(&[engine(&ttc)]),
        create_font(1, "PMincho", 400, false),
        create_font(2, "Mincho", 400, false),
        select(1),
        draw(0, 0, &glyphs("p", 7)),
        select(2),
        draw(0, 20, &glyphs("m", 3)),
    ]);
    assert_eq!(read(&b).0, "p\nm");
    // The spooler's id names the collection: its name tells the face.
    let b = page(&[
        spool_fonts(&[engine(&ttc)]),
        create_font(1, "PMincho", 400, false),
        select(1),
        force_ufi(checksum(&ttc)),
        draw(0, 0, &glyphs("p", 7)),
    ]);
    assert_eq!(read(&b).0, "p");
    assert_eq!(skipped(&b), 0);
}

#[test]
fn fonts_are_bounded() {
    // Fonts past the limit aren't kept, and say so.
    let mut recs: Vec<Vec<u8>> = (0..MAX_FONTS as u32 + 2)
        .map(|i| spool_fonts(&[subset(7, 100 + i, &font(&format!("F{i}"), 0, 3))]))
        .collect();
    recs.push(create_font(1, "F0", 400, false));
    recs.push(select(1));
    recs.push(draw(0, 0, &glyphs("kept", 3)));
    recs.push(create_font(2, &format!("F{}", MAX_FONTS + 1), 400, false));
    recs.push(select(2));
    recs.push(draw(0, 20, &glyphs("dropped", 3)));
    let b = page(&recs);
    let x = text(&b, Limits::default());
    let t = String::from_utf8_lossy(&x.text);
    assert!(t.starts_with("kept\n"), "{t:?}");
    assert!(!t.contains("dropped"));
    assert!(x.truncated);
    assert_eq!(x.skipped, 1);
    // Glyphs: fonts of 65,535 glyphs each, until the limit stops one.
    let big = |i: u32| {
        sfnt(&[
            (
                b"cmap",
                cmap(&[(3, 10, format12(&[(0x10000, 0x1FFFE, 1)]))]),
            ),
            (b"name", name_table(&format!("Big{i}"))),
        ])
    };
    let n = MAX_GLYPHS / 0xFFFF + 1;
    let mut recs: Vec<Vec<u8>> = (0..n as u32)
        .map(|i| spool_fonts(&[subset(7, 100 + i, &big(i))]))
        .collect();
    recs.push(create_font(1, &format!("Big{}", n - 1), 400, false));
    recs.push(select(1));
    recs.push(draw(0, 0, &[0xFFF0]));
    let b = page(&recs);
    let x = text(&b, Limits::default());
    assert!(x.truncated);
    assert_eq!(x.skipped, 1);
}

#[test]
fn hostile_fonts_never_panic() {
    let f = sfnt(&[
        (
            b"cmap",
            cmap(&[
                (
                    3,
                    1,
                    format4(&[
                        (0x20, 0x39, 3, &[]),
                        (0x41, 0x5A, 0, &(1..27).collect::<Vec<_>>()),
                    ]),
                ),
                (3, 10, format12(&[(0x30, 0x39, 200)])),
                (3, 0, format4(&[(0xF020, 0xF07E, 3, &[])])),
            ]),
        ),
        (b"head", head(3)),
        (b"name", name_table("Secret Sans")),
    ]);
    let whole = page(&[
        spool_fonts(&[subset(7, 1, &f), engine(&f)]),
        create_font(1, "Secret Sans", 700, true),
        select(1),
        force_ufi(1),
        draw(0, 0, &glyphs("123-45", 3)),
        plus(&[
            plus_font_object(3, "Secret Sans", 3),
            plus_driver(3, 0.0, 0.0, &glyphs("SSN", 3), 0),
            plus_string(0.0, 0.0, "x"),
        ]),
    ]);
    assert!(all(&whole).starts_with("123-45"), "{:?}", all(&whole));
    // Cut anywhere.
    for n in 0..whole.len() {
        let _ = text(&whole[..n], Limits::default());
    }
    // Mangled.
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    for _ in 0..3000 {
        let mut m = whole.clone();
        for _ in 0..4 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let i = (seed as usize) % m.len();
            m[i] = (seed >> 32) as u8;
        }
        let _ = text(&m, Limits::default());
    }
    // Offsets and counts at their largest.
    let mut lies = f.clone();
    for o in [4, 12 + 8, 12 + 12, 12 + 16 + 8] {
        lies[o..o + 4].copy_from_slice(&[0xFF; 4]);
    }
    let _ = text(
        &page(&[spool_fonts(&[subset(7, 1, &lies), engine(&lies)])]),
        Limits::default(),
    );
    let mut huge = spool_fonts(&[]);
    huge.extend_from_slice(&[
        2, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0x3F,
    ]);
    let _ = text(&page(&[huge]), Limits::default());
}

#[test]
fn hostile_fonts_stay_linear() {
    let budget = Duration::from_secs(if cfg!(debug_assertions) { 6 } else { 2 });
    // Segments that all cover every code: only the first is read.
    let wide: Vec<(u16, u16, u16, &[u16])> = (0..4000).map(|i| (0, 0xFFFE, i, &[][..])).collect();
    let overlapping4 = sfnt(&[(b"cmap", cmap(&[(3, 1, format4(&wide))]))]);
    // Groups that all cover every code.
    let groups: Vec<(u32, u32, u32)> = (0..20_000).map(|i| (0, 0x10_FFFF, i)).collect();
    let overlapping12 = sfnt(&[(b"cmap", cmap(&[(3, 10, format12(&groups))]))]);
    // One small font of 65,535 glyphs, sent thousands of times: each
    // costs reading again, out of one budget.
    let full = sfnt(&[(
        b"cmap",
        cmap(&[(3, 10, format12(&[(0x10000, 0x1FFFE, 1)]))]),
    )]);
    let repeated: Vec<Vec<u8>> = (0..10_000).map(|_| subset(7, 1, &full)).collect();
    // Thousands of small subtables, each of 65,535 glyphs, and thousands
    // of records naming one of them.
    let one = format12(&[(0x10000, 0x1FFFE, 1)]);
    let mut subtables: Vec<(u16, u16, Vec<u8>)> = (0..8000).map(|_| (3, 10, one.clone())).collect();
    let mut pointing = cmap(&subtables);
    subtables.truncate(1);
    let mut same = vec![];
    be16(&mut same, 0);
    be16(&mut same, 8000);
    for _ in 0..8000 {
        be16(&mut same, 3);
        be16(&mut same, 10);
        be32(&mut same, 4 + 8 * 8000);
    }
    same.extend(one);
    pointing = sfnt(&[(b"cmap", pointing)]);
    let same = sfnt(&[(b"cmap", same)]);
    // Thousands of small format 4 subtables, each a segment of every code
    // through a glyph array past the table's end, each named as three
    // kinds of subtable, in a font sent again and again.
    let (tables, names) = (2700, 3);
    let mut empty = vec![];
    be16(&mut empty, 0);
    be16(&mut empty, tables * names);
    for i in 0..u32::from(tables) {
        for (platform, encoding) in [(3, 1), (3, 0), (3, 10)] {
            be16(&mut empty, platform);
            be16(&mut empty, encoding);
            be32(&mut empty, 4 + 8 * u32::from(tables * names) + 24 * i);
        }
    }
    for _ in 0..tables {
        for v in [4, 24, 0, 2, 2, 0, 0, 0xFFFE, 0, 0, 0, 0xFFFE] {
            be16(&mut empty, v);
        }
    }
    let empty = sfnt(&[(b"cmap", empty)]);
    let empty: Vec<Vec<u8>> = (0..20).map(|_| subset(7, 1, &empty)).collect();
    // Whether the font budget runs out: a font that breaks the rules is
    // read only as far as they allow, without spending it.
    for (name, b, cut) in [
        (
            "format 4",
            page(&[spool_fonts(&[subset(7, 1, &overlapping4)])]),
            false,
        ),
        (
            "format 12",
            page(&[spool_fonts(&[subset(7, 1, &overlapping12)])]),
            false,
        ),
        ("repeated", page(&[spool_fonts(&repeated)]), true),
        (
            "subtables",
            page(&[spool_fonts(&[subset(7, 1, &pointing)])]),
            true,
        ),
        (
            "same subtable",
            page(&[spool_fonts(&[subset(7, 1, &same)])]),
            false,
        ),
        ("empty arrays", page(&[spool_fonts(&empty)]), true),
    ] {
        let t = Instant::now();
        let x = text(&b, Limits::default());
        assert!(t.elapsed() < budget, "{name}: {:?}", t.elapsed());
        assert!(x.text.len() <= 2 * b.len());
        assert_eq!(x.truncated, cut, "{name}");
    }
    // Font objects, selections and font ids by the ten thousand, with
    // fonts to look through.
    let fonts: Vec<Vec<u8>> = (0..MAX_FONTS as u32)
        .map(|i| subset(7, i, &font("Same", 0, 3)))
        .collect();
    let mut recs = vec![spool_fonts(&fonts)];
    for i in 0..30_000u32 {
        recs.push(create_font(i, "Same", 400, false));
        recs.push(select(i));
        recs.push(force_ufi(i % 70));
        recs.push(draw(0, i as i32, &[0x24]));
    }
    let b = page(&recs);
    let t = Instant::now();
    let _ = text(&b, Limits::default());
    assert!(t.elapsed() < budget, "objects: {:?}", t.elapsed());
}
