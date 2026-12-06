// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
use std::io::{Cursor, Write};

use super::*;
use crate::Engine;
use crate::extract::{self, Kind, Limits};

mod encrypt;

use encrypt::{ENC, Enc, Opts, Scheme};

// --- Building PDFs ---

fn flate(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(vec![], flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn obj(n: u32, body: &str) -> Vec<u8> {
    format!("{n} 0 obj\n{body}\nendobj\n").into_bytes()
}

/// A stream object; `dict` holds any keys besides the length and filter.
fn stream(n: u32, dict: &str, data: &[u8], compress: bool) -> Vec<u8> {
    let (data, filter) = if compress {
        (flate(data), "/Filter /FlateDecode ")
    } else {
        (data.to_vec(), "")
    };
    let mut out = format!(
        "{n} 0 obj\n<< {filter}{dict} /Length {} >>\nstream\n",
        data.len()
    )
    .into_bytes();
    out.extend_from_slice(&data);
    out.extend_from_slice(b"\nendstream\nendobj\n");
    out
}

fn pdf(objects: &[Vec<u8>]) -> Vec<u8> {
    let mut out = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
    for o in objects {
        out.extend_from_slice(o);
    }
    out.extend_from_slice(
        b"xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Root 1 0 R >>\nstartxref\n0\n%%EOF\n",
    );
    out
}

/// Catalog 1, pages 2, a page 3 drawing content 4 with font 5 as /F1.
fn one_page(content: &[u8], font: &str, compress: bool) -> Vec<Vec<u8>> {
    vec![
        obj(1, "<< /Type /Catalog /Pages 2 0 R >>"),
        obj(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
        obj(
            3,
            "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        ),
        stream(4, "", content, compress),
        obj(5, font),
    ]
}

const HELVETICA: &str =
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>";

struct Out {
    text: Vec<u8>,
    truncated: bool,
}

fn ext(bytes: &[u8], limits: Limits) -> Out {
    let x = extract::text(bytes, limits);
    Out {
        text: x.text.into_owned(),
        truncated: x.truncated,
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&extract::text(bytes, Limits::default()).text).into_owned()
}

fn found(bytes: &[u8], id: &str) -> bool {
    let x = extract::text(bytes, Limits::default());
    Engine::all().scan(&x.text).iter().any(|f| f.detector == id)
}

// --- Page text ---

#[test]
fn page_text_is_read_with_words_and_lines_apart() {
    // Lines placed by Tm (as macOS writes them), a value drawn a glyph or
    // two at a time with Td (as Chrome does), words split by TJ kerning,
    // and a label and value in separate text objects on one line.
    let content = b"BT /F1 12 Tf 1 0 0 1 72 700 Tm (Employee record) Tj ET \
        BT /F1 12 Tf 1 0 0 1 72 680 Tm (SSN) Tj ET \
        BT /F1 12 Tf 1 0 0 1 120 680 Tm (123-45-6789) Tj ET \
        BT /F1 10 Tf 72 660 Td (41) Tj 11 0 Td (1) Tj 5.5 0 Td (1 1) Tj 13.5 0 Td (111) Tj \
        0 -20 Td [(Pass)-30(word)-400(here)] TJ T* (next \\(line\\)) Tj ET";
    for compress in [false, true] {
        let doc = pdf(&one_page(content, HELVETICA, compress));
        let x = extract::text(&doc, Limits::default());
        let t = String::from_utf8_lossy(&x.text);
        assert_eq!(x.kind, Kind::Pdf);
        assert!(
            t.contains("Employee record\nSSN 123-45-6789\n4111 1111\nPassword here\nnext (line)"),
            "{t:?}"
        );
        assert!(found(&doc, "us_ssn"));
    }
}

#[test]
fn simple_fonts_without_maps_read_as_their_encoding() {
    let mac = "<< /Type /Font /Subtype /TrueType /Encoding /MacRomanEncoding >>";
    let doc = pdf(&one_page(b"BT /F1 1 Tf (Caf\\216 \\351) Tj ET", mac, true));
    assert!(text(&doc).contains("Café È"), "{:?}", text(&doc));
    let doc = pdf(&one_page(
        b"BT /F1 1 Tf (Caf\\351 \\200) Tj ET",
        HELVETICA,
        true,
    ));
    assert!(text(&doc).contains("Café €"), "{:?}", text(&doc));
}

const TOUNICODE: &[u8] = b"/CIDInit /ProcSet findresource begin 12 dict begin begincmap\n\
    1 begincodespacerange <0000> <FFFF> endcodespacerange\n\
    3 beginbfchar <0036> <0053> <0037> <004E> <0003> <0020> endbfchar\n\
    2 beginbfrange <0010> <0019> <0030> <0020> <0021> [<002D> <00E9>] endbfrange\n\
    endcmap CMapName currentdict /CMap defineresource pop end end";

#[test]
fn composite_fonts_are_read_through_their_tounicode_map() {
    let font = "<< /Type /Font /Subtype /Type0 /Encoding /Identity-H /ToUnicode 6 0 R /DescendantFonts [7 0 R] >>";
    // "SSN 123-45-6789", the hyphen from a range given as an array.
    let content = b"BT /F1 12 Tf 1 0 0 1 72 700 Tm <0036003600370003> Tj <001100120013002000140015> Tj <00200016001700180019> Tj <000300210021> Tj ET";
    let mut objects = one_page(content, font, true);
    objects.push(stream(6, "", TOUNICODE, true));
    objects.push(obj(
        7,
        "<< /Type /Font /Subtype /CIDFontType2 /DW 500 /W [3 [250] 16 25 556] >>",
    ));
    let doc = pdf(&objects);
    let t = text(&doc);
    assert!(t.contains("SSN 123-45-6789 éé"), "{t:?}");
    assert!(found(&doc, "us_ssn"));
    // Without a map, glyph ids are nothing to read: no noise from them.
    let font = "<< /Type /Font /Subtype /Type0 /Encoding /Identity-H >>";
    let t = text(&pdf(&one_page(content, font, true)));
    assert!(!t.contains('6') && !t.contains('\u{36}'), "{t:?}");
}

#[test]
fn objects_in_object_streams_are_found() {
    // The catalog, page tree, page and font packed in one object stream,
    // as most PDFs written since 2003 are.
    let packed = [
        (1, "<< /Type /Catalog /Pages 2 0 R >>"),
        (2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
        (
            3,
            "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        ),
        (5, HELVETICA),
    ];
    let mut head = String::new();
    let mut body = String::new();
    for (n, o) in packed {
        head += &format!("{n} {} ", body.len());
        body += o;
        body += "\n";
    }
    let data = format!("{head}{body}");
    let objects = [
        stream(
            9,
            &format!("/Type /ObjStm /N 4 /First {}", head.len()),
            data.as_bytes(),
            true,
        ),
        stream(4, "", b"BT /F1 12 Tf (SSN 123-45-6789) Tj ET", true),
    ];
    let doc = pdf(&objects);
    assert!(found(&doc, "us_ssn"), "{:?}", text(&doc));
}

#[test]
fn pages_come_in_page_tree_order_with_inherited_resources() {
    let objects = [
        obj(1, "<< /Type /Catalog /Pages 2 0 R >>"),
        // Resources on the tree, not the pages; the second page first in
        // the file.
        obj(
            2,
            "<< /Type /Pages /Kids [4 0 R 3 0 R] /Count 2 /Resources << /Font << /F1 5 0 R >> >> >>",
        ),
        obj(3, "<< /Type /Page /Parent 2 0 R /Contents [6 0 R 7 0 R] >>"),
        obj(4, "<< /Type /Page /Parent 2 0 R /Contents 8 0 R >>"),
        obj(5, HELVETICA),
        // A page's content split across streams between an operator's
        // operands and the operator.
        stream(6, "", b"BT /F1 12 Tf (second page)", true),
        stream(7, "", b"Tj ET", true),
        stream(8, "", b"BT /F1 12 Tf (first page) Tj ET", true),
    ];
    let t = text(&pdf(&objects));
    let (a, b) = (
        t.find("first page").unwrap(),
        t.find("second page").unwrap(),
    );
    assert!(a < b, "{t:?}");
}

#[test]
fn form_xobjects_are_read_once() {
    let objects = [
        obj(1, "<< /Type /Catalog /Pages 2 0 R >>"),
        obj(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
        obj(
            3,
            "<< /Type /Page /Parent 2 0 R /Resources << /XObject << /X1 6 0 R >> >> /Contents 4 0 R >>",
        ),
        stream(4, "", b"/X1 Do /X1 Do", true),
        obj(5, HELVETICA),
        // It draws itself too: read once all the same.
        stream(
            6,
            "/Type /XObject /Subtype /Form /Resources << /Font << /F1 5 0 R >> /XObject << /X1 6 0 R >> >>",
            b"BT /F1 12 Tf (SSN 123-45-6789) Tj ET /X1 Do",
            true,
        ),
    ];
    let doc = pdf(&objects);
    assert_eq!(
        text(&doc).matches("123-45-6789").count(),
        1,
        "{:?}",
        text(&doc)
    );
}

#[test]
fn form_fields_annotations_and_information_are_read() {
    // A filled-in form field, in UTF-16 with a byte-order mark, and an
    // annotation's text; a file identifier isn't.
    let utf16: String = "\u{FEFF}SSN 123-45-6789"
        .encode_utf16()
        .flat_map(|u| u.to_be_bytes())
        .map(|b| format!("{b:02X}"))
        .collect();
    let mut objects = one_page(b"", HELVETICA, true);
    objects.push(obj(
        6,
        &format!("<< /FT /Tx /T (patient_ssn) /V <{utf16}> >>"),
    ));
    objects.push(obj(
        7,
        "<< /Type /Annot /Subtype /Text /Contents (Card 4111 1111 1111 1111) >>",
    ));
    objects.push(obj(8, "<< /Title (Report) /ID [<4111111111111111>] >>"));
    let doc = pdf(&objects);
    let t = text(&doc);
    assert!(
        t.contains("SSN 123-45-6789") && t.contains("Card 4111") && t.contains("Report"),
        "{t:?}"
    );
    assert!(!t.contains("\u{11}"), "{t:?}");
    assert!(found(&doc, "us_ssn") && found(&doc, "credit_card"));
}

fn docx_with_ssn() -> Vec<u8> {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let o = zip::write::SimpleFileOptions::default();
    w.start_file("[Content_Types].xml", o).unwrap();
    w.write_all(b"<Types/>").unwrap();
    w.start_file("word/document.xml", o).unwrap();
    w.write_all(b"<w:document xmlns:w=\"w\"><w:p><w:t>SSN 123-45-6789</w:t></w:p></w:document>")
        .unwrap();
    w.finish().unwrap().into_inner()
}

fn with_attachment(data: &[u8]) -> Vec<u8> {
    let mut objects = one_page(b"", HELVETICA, true);
    objects.push(stream(6, "/Type /EmbeddedFile", data, true));
    pdf(&objects)
}

#[test]
fn embedded_files_and_metadata_are_read() {
    let doc = with_attachment(&docx_with_ssn());
    assert!(found(&doc, "us_ssn"), "{:?}", text(&doc));
    let mut objects = one_page(b"", HELVETICA, true);
    objects.push(stream(
        6,
        "/Type /Metadata /Subtype /XML",
        b"<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><dc>SSN 123-45-6789</dc></x:xmpmeta>",
        true,
    ));
    assert!(found(&pdf(&objects), "us_ssn"));
}

#[test]
fn embedded_files_are_opened_only_so_deep() {
    // A PDF in a PDF in a PDF...: each level is an archive level.
    let mut doc = with_attachment(b"SSN 123-45-6789");
    for _ in 0..50 {
        doc = with_attachment(&doc);
    }
    let x = extract::text(&doc, Limits::default());
    assert!(x.truncated);
    assert!(Engine::all().scan(&x.text).is_empty());
    // At the limit: read.
    let doc = with_attachment(&with_attachment(b"SSN 123-45-6789"));
    assert!(found(&doc, "us_ssn"));
}

#[test]
fn bytes_outside_objects_are_read_but_not_cross_reference_tables() {
    let mut doc = pdf(&one_page(b"", HELVETICA, true));
    // An offset and generation that read as a card number, in a table:
    // not a card.
    doc.extend_from_slice(b"xref\n0 2\n3782822463 10005 n \ntrailer\n<< >>\n");
    assert!(!found(&doc, "credit_card"), "{:?}", text(&doc));
    // Anything else after the end is read as it is.
    doc.extend_from_slice(b"%%EOF\nSSN 123-45-6789\n");
    assert!(found(&doc, "us_ssn"));
}

#[test]
fn inline_images_are_skipped() {
    let content = b"BT /F1 12 Tf (before) Tj ET BI /W 4 /H 4 /BPC 8 /CS /G ID \x00\xFF(junk) Tj EI \xFF\n EI BT /F1 12 Tf (after) Tj ET";
    let t = text(&pdf(&one_page(content, HELVETICA, true)));
    assert!(
        t.contains("before") && t.contains("after") && !t.contains("junk"),
        "{t:?}"
    );
}

// --- Damaged and hostile files ---

#[test]
fn encrypted_files_are_skipped_and_counted() {
    let mut doc = pdf(&one_page(
        b"BT /F1 12 Tf (SSN 123-45-6789) Tj ET",
        HELVETICA,
        false,
    ));
    let at = doc.windows(7).rposition(|w| w == b"trailer").unwrap();
    doc.splice(at + 8..at + 8, b"<< /Encrypt 9 0 R >>\n".iter().copied());
    let x = extract::text(&doc, Limits::default());
    assert_eq!((x.kind, x.skipped), (Kind::Pdf, 1));
    // Its strings and streams are ciphertext: nothing is read from them.
    assert!(x.text.is_empty(), "{:?}", String::from_utf8_lossy(&x.text));
}

#[test]
fn damaged_files_give_up_what_they_have() {
    let content = b"BT /F1 12 Tf (SSN 123-45-6789) Tj ET";
    // A wrong length, an indirect one, no endobj.
    for dict in ["/Length 9999", "/Length 3", "/Length 8 0 R"] {
        let objects = [
            obj(1, "<< /Type /Catalog /Pages 2 0 R >>"),
            obj(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
            obj(
                3,
                "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
            ),
            [
                format!("4 0 obj << {dict} >>\nstream\n").as_bytes(),
                content,
                b"\nendstream\n",
            ]
            .concat(),
            obj(5, HELVETICA),
        ];
        assert!(found(&pdf(&objects), "us_ssn"), "{dict}");
    }
    // Cut off in the middle of a compressed stream: what inflated before
    // the cut.
    let mut long = b"BT /F1 12 Tf (SSN 123-45-6789) Tj ".to_vec();
    for i in 0..5000 {
        long.extend_from_slice(format!("({i}) ' ").as_bytes());
    }
    let doc = pdf(&one_page(&long, HELVETICA, true));
    let cut = &doc[..doc.windows(6).position(|w| w == b"stream").unwrap() + 400];
    assert!(found(cut, "us_ssn"), "{:?}", text(cut));
}

#[test]
fn a_stream_bomb_inflates_no_further_than_the_limits() {
    let zeros = vec![b' '; 8 << 20];
    let doc = pdf(&one_page(&zeros, HELVETICA, true));
    assert!(doc.len() < 100_000);
    let limits = Limits {
        max_part: 1000,
        ..Limits::default()
    };
    let x = extract::text(&doc, limits);
    assert!(x.truncated);
    // Across streams: many small bombs share one budget.
    let mut objects = one_page(b"", HELVETICA, true);
    for n in 10..30 {
        objects.push(stream(n, "/Type /EmbeddedFile", &zeros[..1 << 20], true));
    }
    let limits = Limits {
        max_inflated: 3 << 20,
        ..Limits::default()
    };
    let x = ext(&pdf(&objects), limits);
    assert!(
        x.truncated && x.text.len() <= (3 << 20) + 10_000,
        "{}",
        x.text.len()
    );
    // And the text limit holds.
    let limits = Limits {
        max_text: 500,
        ..Limits::default()
    };
    let x = ext(&pdf(&objects), limits);
    assert!(x.truncated && x.text.len() <= 500);
}

#[test]
fn loops_and_deep_nesting_end() {
    let objects = [
        obj(1, "<< /Type /Catalog /Pages 2 0 R >>"),
        // A page tree that contains itself, and a page whose resources
        // are looked up through a parent that is its own parent.
        obj(2, "<< /Type /Pages /Kids [2 0 R 3 0 R 6 0 R] /Count 1 >>"),
        obj(3, "<< /Type /Page /Parent 7 0 R /Contents 4 0 R >>"),
        stream(4, "", b"BT /F1 12 Tf (SSN 123-45-6789) Tj ET", true),
        obj(5, HELVETICA),
        obj(6, "<< /Type /Pages /Kids [2 0 R 6 0 R] >>"),
        obj(7, "<< /Type /Pages /Parent 7 0 R >>"),
    ];
    assert!(found(&pdf(&objects), "us_ssn"));
    // Arrays and dictionaries nested far past the limit, in an object and
    // in content.
    let deep = "[".repeat(200_000) + &"<<".repeat(200_000);
    let mut objects = one_page(
        format!("{deep} BT (SSN 123-45-6789) Tj ET").as_bytes(),
        HELVETICA,
        true,
    );
    objects.push(obj(6, &deep));
    let doc = pdf(&objects);
    let _ = extract::text(&doc, Limits::default());
}

#[test]
fn object_and_value_limits_hold() {
    // More objects than are kept.
    let mut objects = vec![];
    for n in 0..(MAX_OBJECTS as u32 + 10) {
        objects.push(obj(n + 100, "null"));
    }
    let x = ext(&pdf(&objects), Limits::default());
    assert!(x.truncated);
    // More values than are kept, in one object.
    let many = "0 ".repeat(MAX_NODES + 10);
    let x = ext(&pdf(&[obj(1, &format!("[{many}]"))]), Limits::default());
    assert!(x.truncated);
    // And in one content-stream operand: bounded, the rest still read.
    let content = format!(
        "[{}] TJ BT (SSN 123-45-6789) Tj ET",
        "(a) ".repeat(OPERAND_NODES * 2)
    );
    assert!(found(
        &pdf(&one_page(content.as_bytes(), HELVETICA, true)),
        "us_ssn"
    ));
}

#[test]
fn tounicode_maps_are_bounded() {
    let cmap = b"1 begincodespacerange <00000000> <FFFFFFFF> endcodespacerange\n\
        1 beginbfrange <00000000> <FFFFFFFF> <0041> endbfrange\n\
        1 beginbfrange <00000000> <0000FFFF> <0041> endbfrange\n\
        1 beginbfchar <00000001> <0053> endbfchar";
    let mut font = Font::default();
    parse_cmap(cmap, &mut font, &mut { usize::MAX });
    // The range of four billion codes is left out; the one of 65,536 fills
    // the map, so the last code doesn't fit.
    assert_eq!(font.map.len(), MAX_CMAP);
    assert_eq!(font.map[&0], "A");
    assert_eq!(font.map[&1], "B");
    let mut font = Font::default();
    parse_cmap(
        b"1 beginbfrange <0000> <00FF> <0041> endbfrange",
        &mut font,
        &mut { usize::MAX },
    );
    assert_eq!(font.map.len(), 256);
    assert_eq!(font.map[&1], "B");
}

#[test]
fn not_quite_pdfs() {
    // A header and nothing else: read as it is.
    let x = extract::text(b"%PDF-1.7\nSSN 123-45-6789", Limits::default());
    assert_eq!(x.kind, Kind::Raw);
    // A header past the first kilobyte: not a PDF.
    let mut late = vec![b' '; 2000];
    late.extend_from_slice(&pdf(&one_page(b"BT (x) Tj ET", HELVETICA, true)));
    assert_eq!(extract::text(&late, Limits::default()).kind, Kind::Raw);
    // Ending inside a dictionary's closing ">>".
    let _ = extract::text(b"%PDF-1.7\n1 0 obj << /A 1 >", Limits::default());
    // A PDF that is also a zip: its entries are read too.
    let mut both = pdf(&one_page(b"", HELVETICA, true));
    both.extend_from_slice(&docx_with_ssn());
    assert!(found(&both, "us_ssn"), "{:?}", text(&both));
}

#[test]
fn strings_and_names_are_decoded() {
    let mut lx = Lexer::new(
        b"(a\\(b\\)c (nested) \\053\\0538 \\\nend\\q) <48 65 6c6C 6> /A#20B",
        0,
        100,
    );
    assert_eq!(
        lx.obj(0),
        Some(Obj::Str(b"a(b)c (nested) ++8 endq".to_vec()))
    );
    assert_eq!(lx.obj(0), Some(Obj::Str(b"Hell`".to_vec())));
    assert_eq!(lx.obj(0), Some(Obj::Name(b"A B".to_vec())));
    assert_eq!(lx.obj(0), None);
    let mut lx = Lexer::new(b"12 0 R 12 0 obj -3.5 +4 .5 1.2.3", 0, 100);
    assert_eq!(lx.obj(0), Some(Obj::Ref(12)));
    assert_eq!(lx.obj(0), Some(Obj::Int(12)));
    assert_eq!(lx.obj(0), Some(Obj::Int(0)));
    assert_eq!(lx.obj(0), Some(Obj::Op(b"obj".to_vec())));
    assert_eq!(lx.obj(0), Some(Obj::Real(-3.5)));
    assert_eq!(lx.obj(0), Some(Obj::Int(4)));
    assert_eq!(lx.obj(0), Some(Obj::Real(0.5)));
    assert_eq!(lx.obj(0), Some(Obj::Op(b"1.2.3".to_vec())));
}

#[test]
fn mangled_files_never_panic() {
    let font = "<< /Type /Font /Subtype /Type0 /Encoding /Identity-H /ToUnicode 6 0 R /DescendantFonts [7 0 R] >>";
    let mut objects = one_page(
        b"BT /F1 12 Tf 1 0 0 1 72 700 Tm <00360036> Tj [(a) -300 (b)] TJ 5 0 Td (c) ' ET /X1 Do",
        font,
        false,
    );
    objects.push(stream(6, "", TOUNICODE, false));
    objects.push(obj(7, "<< /W [3 [250] 16 25 556] /DW 500 >>"));
    let seeds = [pdf(&objects), with_attachment(&docx_with_ssn())];
    // A fixed xorshift, so a failure can be reproduced.
    let mut r: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = || {
        r ^= r << 13;
        r ^= r >> 7;
        r ^= r << 17;
        r
    };
    let tokens: [&[u8]; 12] = [
        b"(",
        b")",
        b"<",
        b">>",
        b"[",
        b"]",
        b"/",
        b"\\",
        b" obj ",
        b"stream\n",
        b"endstream",
        b" 0 R ",
    ];
    for seed in &seeds {
        for _ in 0..1500 {
            let mut d = seed.clone();
            for _ in 0..(next() % 8 + 1) {
                let at = (next() as usize) % d.len();
                match next() % 4 {
                    0 => d[at] = next() as u8,
                    1 => {
                        let t = tokens[(next() as usize) % tokens.len()];
                        d.splice(at..at, t.iter().copied());
                    }
                    2 => d.truncate(at.max(1)),
                    _ => {
                        let end = (at + (next() as usize) % 64).min(d.len());
                        d.drain(at..end);
                    }
                }
                if d.is_empty() {
                    break;
                }
            }
            let _ = extract::text(&d, Limits::default());
        }
    }
}

#[test]
fn hostile_layouts_take_linear_time() {
    // Each of these made the work grow with the square of the size: an
    // unclosed string in every object, inline images with no data, cross-
    // reference tables with no end, trailers with unclosed strings.
    let n = 200_000;
    let mut heads = (0..n).map(|i| format!("{} 0 ", i + 10)).collect::<String>();
    let first = heads.len();
    heads.push_str("(never closed");
    heads.push_str(&"x".repeat(1 << 20));
    let cases: [Vec<u8>; 5] = [
        [b"%PDF-1.7\n".to_vec(), b"1 0 obj (\n".repeat(n)].concat(),
        pdf(&one_page(&b"BI ".repeat(n), HELVETICA, true)),
        [
            b"%PDF-1.7\n1 0 obj null endobj\n".to_vec(),
            b"xref\n".repeat(n),
        ]
        .concat(),
        [
            b"%PDF-1.7\n1 0 obj null endobj\n".to_vec(),
            b"trailer (\n".repeat(n),
        ]
        .concat(),
        // An object stream whose every object starts at one unclosed string.
        pdf(&[stream(
            9,
            &format!("/Type /ObjStm /N {n} /First {first}"),
            heads.as_bytes(),
            true,
        )]),
    ];
    for (i, doc) in cases.iter().enumerate() {
        let t = std::time::Instant::now();
        let _ = extract::text(doc, Limits::default());
        assert!(
            t.elapsed() < std::time::Duration::from_secs(20),
            "case {i}: {:?}",
            t.elapsed()
        );
    }
}

#[test]
fn an_unclosed_string_hides_no_later_object() {
    let mut objects = one_page(b"BT /F1 12 Tf (SSN 123-45-6789) Tj ET", HELVETICA, true);
    objects.insert(0, obj(9, "<< /Title (never closed >>"));
    assert!(found(&pdf(&objects), "us_ssn"));
}

#[test]
fn objects_inside_stream_data_are_not_objects() {
    // Stream data that looks like an object redefining the page's font as
    // one with no map: it isn't one.
    let mut objects = one_page(b"BT /F1 12 Tf (SSN 123-45-6789) Tj ET", HELVETICA, true);
    objects.push(stream(
        8,
        "",
        b"5 0 obj << /Type /Font /Subtype /Type0 >> endobj",
        false,
    ));
    assert!(found(&pdf(&objects), "us_ssn"));
}

/// A dictionary body with `n` entries of `val`, keys `/K0`, `/K1`, ...
fn entries(n: usize, val: &str) -> String {
    (0..n).map(|i| format!("/K{i} {val} ")).collect()
}

#[test]
fn shared_and_repeated_objects_take_bounded_time() {
    // Each of these does the same work again for every use of one object,
    // or every repeat of one entry: without a limit or a cache, the work
    // grows with the product of two sizes.
    let pages = |n: usize, dict: &str| -> Vec<Vec<u8>> {
        (0..n)
            .map(|i| {
                obj(
                    100 + i as u32,
                    &format!("<< /Type /Page /Parent 2 0 R {dict} >>"),
                )
            })
            .collect()
    };
    let mb = b"q Q\n".repeat(1 << 18);
    // Objects whose /Length points into a comment at the end, each with an
    // `endstream` of its own just after: every one scanned the comment.
    let k = 50_000;
    let head = b"%PDF-1.7\n".len();
    let one = |i: usize, len: usize| {
        format!(
            "{:06} 0 obj<</Length {len:010}>>stream\nendstream endobj\n",
            i + 1
        )
    };
    let size = one(0, 0).len();
    let comment = head + k * size;
    let mut lengths = b"%PDF-1.7\n".to_vec();
    for i in 0..k {
        let s = head + i * size + one(i, 0).find("stream\n").unwrap() + 7;
        lengths.extend_from_slice(one(i, comment - s).as_bytes());
    }
    lengths.push(b'%');
    lengths.extend_from_slice(&b"x".repeat(2 << 20));
    let fonts = 10_000;
    let cmap: Vec<u8> = [
        b"1 begincodespacerange <0000> <FFFF> endcodespacerange\n".to_vec(),
        [
            b"100 beginbfrange ".to_vec(),
            b"<0000> <7FFF> <0041> ".repeat(100),
            b"endbfrange\n".to_vec(),
        ]
        .concat()
        .repeat(100),
    ]
    .concat();
    let unlimited = Limits {
        max_inflated: 1 << 40,
        max_part: 1 << 20,
        ..Limits::default()
    };
    let cases: Vec<(&str, Vec<u8>, Limits)> = vec![
        (
            "one page listing a large stream many times",
            pdf(&[
                obj(
                    3,
                    &format!("<< /Type /Page /Contents [{}] >>", "4 0 R ".repeat(100_000)),
                ),
                stream(4, "", &mb, false),
            ]),
            unlimited,
        ),
        (
            "many pages drawing one large uncompressed stream",
            pdf(&[
                pages(20_000, "/Contents 4 0 R").concat(),
                stream(4, "", &mb, false),
            ]),
            Limits {
                max_inflated: 8 << 20,
                ..Limits::default()
            },
        ),
        (
            "objects followed by a comment holding the rest",
            [b"%PDF-1.7\n".to_vec(), b"1 0 obj<<>>%".repeat(200_000)].concat(),
            Limits::default(),
        ),
        (
            "objects in a comment that ends where a stream starts",
            [
                b"%PDF-1.7\n".to_vec(),
                b"1 0 obj<<>>%".repeat(200_000),
                b"\nstream\nendstream\n".to_vec(),
            ]
            .concat(),
            Limits::default(),
        ),
        (
            "streams followed by a comment holding the rest",
            [
                b"%PDF-1.7\n".to_vec(),
                b"1 0 obj<</Length 0>>stream endstream%".repeat(100_000),
            ]
            .concat(),
            Limits::default(),
        ),
        (
            "stream lengths pointing into a long comment",
            lengths,
            Limits::default(),
        ),
        (
            "many pages under one large page tree node",
            pdf(&[
                pages(40_000, "").concat(),
                obj(2, &format!("<< /Type /Pages {} >>", entries(200_000, "1"))),
            ]),
            Limits::default(),
        ),
        (
            "many pages sharing large resources",
            pdf(&[
                pages(40_000, "/Resources 7 0 R").concat(),
                obj(
                    7,
                    &format!("<< /Font << {} >> >>", entries(200_000, "5 0 R")),
                ),
            ]),
            Limits::default(),
        ),
        (
            "many pages naming one large font dictionary",
            pdf(&[
                pages(40_000, "/Resources << /Font 7 0 R >>").concat(),
                obj(7, &format!("<< {} >>", entries(200_000, "5 0 R"))),
            ]),
            Limits::default(),
        ),
        (
            "many pages listing one stream with a large dictionary",
            pdf(&[
                pages(40_000, "/Contents 4 0 R").concat(),
                stream(4, &entries(200_000, "1"), b"", false),
            ]),
            Limits::default(),
        ),
        (
            "many pages listing one long array of missing streams",
            pdf(&[
                pages(30_000, "/Contents 6 0 R").concat(),
                obj(6, &format!("[{}]", "9 0 R ".repeat(200_000))),
            ]),
            Limits::default(),
        ),
        (
            "an image with a large dictionary drawn many times",
            pdf(&[
                obj(
                    3,
                    "<< /Type /Page /Resources << /XObject << /X0 8 0 R >> >> /Contents 4 0 R >>",
                ),
                stream(4, "", &b"/X0 Do\n".repeat(1 << 18), true),
                obj(
                    8,
                    &format!("<< /Subtype /Image {} >>", entries(200_000, "1")),
                ),
            ]),
            Limits::default(),
        ),
        (
            "a large font dictionary and many font changes",
            pdf(&[
                obj(
                    3,
                    &format!(
                        "<< /Type /Page /Resources << /Font << /F0 5 0 R {} >> >> /Contents 4 0 R >>",
                        entries(200_000, "5 0 R")
                    ),
                ),
                stream(4, "", &b"/F0 1 Tf\n".repeat(1 << 18), true),
                obj(5, HELVETICA),
            ]),
            Limits::default(),
        ),
        (
            "a font's widths, one run repeated",
            pdf(&one_page(
                b"BT /F1 1 Tf (x) Tj ET",
                &format!(
                    "<< /Type /Font /Subtype /Type0 /DescendantFonts [<< /W [{}] >>] >>",
                    "0 30000 500 ".repeat(100_000)
                ),
                true,
            )),
            Limits::default(),
        ),
        (
            "many fonts sharing a long widths array",
            pdf(&[
                obj(
                    3,
                    &format!(
                        "<< /Type /Page /Resources << /Font << {} >> >> /Contents 4 0 R >>",
                        (0..fonts)
                            .map(|i| format!("/F{i} {} 0 R ", 1000 + i))
                            .collect::<String>()
                    ),
                ),
                stream(
                    4,
                    "",
                    (0..fonts)
                        .map(|i| format!("/F{i} 1 Tf\n"))
                        .collect::<String>()
                        .as_bytes(),
                    true,
                ),
                (0..fonts)
                    .map(|i| {
                        obj(
                            1000 + i as u32,
                            "<< /Type /Font /Subtype /Type0 /DescendantFonts [9 0 R] >>",
                        )
                    })
                    .collect::<Vec<_>>()
                    .concat(),
                obj(9, &format!("<< /W [0 [{}]] >>", "1 ".repeat(65_536))),
            ]),
            Limits::default(),
        ),
        (
            "a ToUnicode map, one range repeated",
            pdf(&[
                one_page(
                    b"BT /F1 1 Tf <0041> Tj ET",
                    "<< /Type /Font /Subtype /Type0 /ToUnicode 6 0 R >>",
                    true,
                )
                .concat(),
                stream(6, "", &cmap, true),
            ]),
            Limits::default(),
        ),
    ];
    for (what, doc, limits) in cases {
        let t = std::time::Instant::now();
        let _ = extract::text(&doc, limits);
        assert!(
            t.elapsed() < std::time::Duration::from_secs(20),
            "{what}: {:?}",
            t.elapsed()
        );
        eprintln!("{what}: {:?}", t.elapsed());
    }
}

#[test]
fn repeated_cmap_ranges_stop_when_the_work_is_spent() {
    let cmap = b"2 beginbfrange <0000> <00FF> <0041> <0000> <00FF> <0041> endbfrange\n\
        1 beginbfchar <0001> <0053> endbfchar";
    let mut font = Font::default();
    let mut work = 300;
    parse_cmap(cmap, &mut font, &mut work);
    assert_eq!(work, 0);
    // The first range, then 44 codes of the second; the char is left out.
    assert_eq!(font.map.len(), 256);
    assert_eq!(font.map[&1], "B");
    // Single codes are charged too.
    let mut font = Font::default();
    let mut work = 1;
    parse_cmap(
        b"2 beginbfchar <0001> <0053> <0002> <0054> endbfchar",
        &mut font,
        &mut work,
    );
    assert_eq!(font.map.len(), 1);
}

// --- Encrypted files ---

/// A PDF with `trailer` added to its trailer.
fn pdf_trailer(objects: &[Vec<u8>], trailer: &str) -> Vec<u8> {
    let mut out = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
    for o in objects {
        out.extend_from_slice(o);
    }
    out.extend_from_slice(
        format!(
            "xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Root 1 0 R {trailer} >>\nstartxref\n0\n%%EOF\n"
        )
        .as_bytes(),
    );
    out
}

/// An encrypted stream object, generation `gen_`: `data` as it is
/// written before encryption (already compressed if `dict` says so).
fn enc_stream(e: &Enc, n: u32, gen_: u16, dict: &str, data: &[u8], encrypt: bool) -> Vec<u8> {
    let data = if encrypt {
        e.encrypt(n, gen_, data)
    } else {
        data.to_vec()
    };
    let mut out = format!(
        "{n} {gen_} obj\n<< {dict} /Length {} >>\nstream\n",
        data.len()
    )
    .into_bytes();
    out.extend_from_slice(&data);
    out.extend_from_slice(b"\nendstream\nendobj\n");
    out
}

const XMP: &[u8] = b"<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><dc>Metadata marker</dc></x:xmpmeta>";

/// One page drawing an SSN, with an annotation (generation 3) and XMP
/// metadata, encrypted by `e`.
fn encrypted_doc(e: &Enc) -> Vec<u8> {
    let content = flate(b"BT /F1 12 Tf 72 700 Td (SSN 123-45-6789) Tj ET");
    let v4 = !matches!(e.scheme, Scheme::R2 | Scheme::R3(_));
    let objects = [
        obj(1, "<< /Type /Catalog /Pages 2 0 R /Metadata 7 0 R >>"),
        obj(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
        obj(
            3,
            "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R /Annots [6 3 R] >>",
        ),
        enc_stream(e, 4, 0, "/Filter /FlateDecode", &content, true),
        obj(5, HELVETICA),
        format!(
            "6 3 obj\n<< /Type /Annot /Subtype /Text /Contents {} >>\nendobj\n",
            e.string(6, 3, "Annotation marker")
        )
        .into_bytes(),
        enc_stream(
            e,
            7,
            0,
            "/Type /Metadata /Subtype /XML",
            XMP,
            !(v4 && e.opts.plain_metadata),
        ),
        format!("{ENC} 0 obj\n{}\nendobj\n", e.dict).into_bytes(),
    ];
    pdf_trailer(&objects, &e.trailer())
}

fn read_ok(doc: &[u8], what: &str) {
    let x = extract::text(doc, Limits::default());
    let t = String::from_utf8_lossy(&x.text);
    assert_eq!((x.kind, x.skipped), (Kind::Pdf, 0), "{what}: {t:?}");
    for want in ["SSN 123-45-6789", "Annotation marker", "Metadata marker"] {
        assert!(t.contains(want), "{what}: {want} in {t:?}");
    }
    assert!(found(doc, "us_ssn"), "{what}");
}

fn needs_password(doc: &[u8], what: &str) {
    let x = extract::text(doc, Limits::default());
    // Its strings and streams are ciphertext: nothing is read from them.
    assert_eq!((x.kind, x.skipped), (Kind::Pdf, 1), "{what}");
    assert!(
        x.text.is_empty(),
        "{what}: {:?}",
        String::from_utf8_lossy(&x.text)
    );
}

#[test]
fn files_that_open_without_a_password_are_decrypted() {
    for scheme in encrypt::ALL {
        let e = Enc::new(scheme, Opts::default());
        read_ok(&encrypted_doc(&e), &format!("{scheme:?}"));
    }
}

#[test]
fn files_that_need_a_password_are_skipped_and_counted() {
    for scheme in encrypt::ALL {
        let e = Enc::new(
            scheme,
            Opts {
                user: b"secret",
                ..Opts::default()
            },
        );
        needs_password(&encrypted_doc(&e), &format!("{scheme:?}"));
    }
    // The empty password, but parameters that don't give the key the file
    // was made with: the check against /U catches it.
    let e = Enc::new(Scheme::R3(128), Opts::default());
    let doc = encrypted_doc(&e);
    let at = doc
        .windows(16)
        .position(|w| w == b"/R 3 /Length 128")
        .unwrap();
    let mut wrong = doc.clone();
    wrong.splice(at..at + 16, b"/R 3 /Length 64 ".iter().copied());
    needs_password(&wrong, "R3 key length");
    let e = Enc::new(Scheme::R2, Opts::default());
    let doc = encrypted_doc(&e);
    let at = doc.windows(5).position(|w| w == b"/P -3").unwrap();
    let mut wrong = doc.clone();
    wrong[at + 4] = b'4';
    needs_password(&wrong, "R2 permissions");
    // A user key that doesn't match its hash (revision 6).
    let e = Enc::new(Scheme::R6, Opts::default());
    let doc = encrypted_doc(&e);
    let at = doc.windows(4).position(|w| w == b"/U <").unwrap() + 4;
    let mut wrong = doc.clone();
    wrong[at] = if wrong[at] == b'0' { b'1' } else { b'0' };
    needs_password(&wrong, "R6 /U");
    // Handlers and versions this doesn't read, and no dictionary at all.
    for (from, to) in [
        ("/Filter /Standard", "/Filter /Other   "),
        ("/V 5 /R 6", "/V 5 /R 7"),
        ("/V 5 /R 6", "/V 9 /R 6"),
        ("/CFM /AESV3", "/CFM /None "),
    ] {
        let at = doc
            .windows(from.len())
            .position(|w| w == from.as_bytes())
            .unwrap();
        let mut d = doc.clone();
        d.splice(at..at + from.len(), to.bytes());
        needs_password(&d, to);
    }
    let missing = String::from_utf8_lossy(&doc).replace(&format!("{ENC} 0 obj"), "98 0 obj");
    needs_password(missing.as_bytes(), "missing dictionary");
}

#[test]
fn absurd_key_lengths_are_skipped() {
    // In bits or bytes, any integer at all: none gives the key, and none
    // may overflow working it out.
    for len in [
        "-4000000000000000000",
        "-9223372036854775808",
        "9223372036854775807",
        "-1",
        "0",
    ] {
        for cfm in ["AESV2", "V2"] {
            let mut objects = one_page(b"BT (x) Tj ET", HELVETICA, false);
            objects.push(obj(
                ENC,
                &format!(
                    "<< /Filter /Standard /V 4 /R 4 /O <00> /U <00> /P -4 /StmF /StdCF \
                     /StrF /StdCF /CF << /StdCF << /CFM /{cfm} /Length {len} >> >> >>"
                ),
            ));
            let doc = pdf_trailer(&objects, &format!("/Encrypt {ENC} 0 R /ID [<00> <00>]"));
            needs_password(&doc, &format!("{cfm} {len}"));
        }
    }
}

#[test]
fn identity_crypt_filters_and_plain_metadata_are_honoured() {
    for scheme in [Scheme::R4Rc4, Scheme::R4Aes, Scheme::R5, Scheme::R6] {
        let e = Enc::new(
            scheme,
            Opts {
                identity_strings: true,
                plain_metadata: true,
                ..Opts::default()
            },
        );
        read_ok(&encrypted_doc(&e), &format!("{scheme:?}"));
    }
}

#[test]
fn a_stream_can_name_its_own_crypt_filter() {
    for scheme in [Scheme::R4Aes, Scheme::R6] {
        let e = Enc::new(scheme, Opts::default());
        let base = encrypted_doc(&e);
        let attachment = |name: &str, encrypt: bool| {
            let body = flate(b"Attachment 078-05-1120 here");
            enc_stream(
                &e,
                8,
                0,
                &format!(
                    "/Type /EmbeddedFile /Filter [/Crypt /FlateDecode] /DecodeParms [<< /Name /{name} >> null]"
                ),
                &body,
                encrypt,
            )
        };
        for (name, encrypt) in [("Identity", false), ("StdCF", true)] {
            let mut doc = base.clone();
            let at = doc.windows(6).position(|w| w == b"xref\n0").unwrap();
            doc.splice(at..at, attachment(name, encrypt));
            let t = text(&doc);
            assert!(
                t.contains("Attachment 078-05-1120"),
                "{scheme:?} {name}: {t:?}"
            );
        }
        // A filter the file doesn't define: not read, and counted.
        let mut doc = base.clone();
        let at = doc.windows(6).position(|w| w == b"xref\n0").unwrap();
        doc.splice(at..at, attachment("Nope", true));
        let x = extract::text(&doc, Limits::default());
        assert_eq!(x.skipped, 1, "{scheme:?}");
    }
}

#[test]
fn the_encryption_dictionary_and_object_streams_are_not_decrypted() {
    let e = Enc::new(Scheme::R4Aes, Opts::default());
    let doc = encrypted_doc(&e);
    let mut d = Doc::parse(&doc);
    let before = d.objects[&ENC].obj.clone();
    let (c, enc) = d.crypt().unwrap().unwrap();
    assert_eq!(enc, Some(ENC));
    d.decrypt_strings(&c, enc);
    assert_eq!(d.objects[&ENC].obj, before);
    // Objects packed in an (encrypted) object stream aren't encrypted of
    // their own.
    let packed = "<< /Type /Annot /Contents (Packed marker) >>";
    let head = "10 0 ";
    let data = format!("{head}{packed}");
    let mut objects = vec![
        obj(1, "<< /Type /Catalog /Pages 2 0 R >>"),
        obj(2, "<< /Type /Pages /Kids [] /Count 0 >>"),
        enc_stream(
            &e,
            9,
            0,
            &format!("/Type /ObjStm /N 1 /First {}", head.len()),
            data.as_bytes(),
            true,
        ),
    ];
    objects.push(format!("{ENC} 0 obj\n{}\nendobj\n", e.dict).into_bytes());
    let t = text(&pdf_trailer(&objects, &e.trailer()));
    assert!(t.contains("Packed marker"), "{t:?}");
}

#[test]
fn files_encrypted_by_another_library_are_read() {
    // Made by fixtures/make_encrypted.py (pypdf), from a page of made-up
    // text: known answers from an implementation other than ours.
    let ok: [(&str, &[u8]); 5] = [
        ("rc4-40", include_bytes!("fixtures/rc4-40.pdf")),
        ("rc4-128", include_bytes!("fixtures/rc4-128.pdf")),
        ("aes-128", include_bytes!("fixtures/aes-128.pdf")),
        ("aes-256-r5", include_bytes!("fixtures/aes-256-r5.pdf")),
        ("aes-256", include_bytes!("fixtures/aes-256.pdf")),
    ];
    for (what, doc) in ok {
        let x = extract::text(doc, Limits::default());
        let t = String::from_utf8_lossy(&x.text);
        assert_eq!(x.skipped, 0, "{what}");
        assert!(t.contains("SSN 123-45-6789"), "{what}: {t:?}");
        assert!(t.contains("Annotation marker"), "{what}: {t:?}");
    }
    needs_password(
        include_bytes!("fixtures/aes-256-password.pdf"),
        "aes-256-password",
    );
    needs_password(
        include_bytes!("fixtures/rc4-128-password.pdf"),
        "rc4-128-password",
    );
}

#[test]
fn mangled_encrypted_files_never_panic() {
    let mut r: u64 = 0x2545_F491_4F6C_DD1D;
    let mut next = || {
        r ^= r << 13;
        r ^= r >> 7;
        r ^= r << 17;
        r
    };
    for scheme in encrypt::ALL {
        let doc = encrypted_doc(&Enc::new(scheme, Opts::default()));
        for _ in 0..100 {
            let mut d = doc.clone();
            let at = (next() as usize) % d.len();
            match next() % 3 {
                0 => d[at] = next() as u8,
                1 => d.truncate(at.max(1)),
                _ => {
                    let end = (at + (next() as usize) % 64).min(d.len());
                    d.drain(at..end);
                }
            }
            let _ = extract::text(&d, Limits::default());
        }
    }
}

#[test]
fn decrypting_is_bounded_by_the_limits() {
    // A large encrypted stream, uncompressed: decrypted only as far as the
    // limits allow, and charged.
    for scheme in [Scheme::R3(128), Scheme::R4Aes, Scheme::R6] {
        let e = Enc::new(scheme, Opts::default());
        let mut objects = vec![
            obj(1, "<< /Type /Catalog /Pages 2 0 R >>"),
            obj(2, "<< /Type /Pages /Kids [] /Count 0 >>"),
            format!("{ENC} 0 obj\n{}\nendobj\n", e.dict).into_bytes(),
        ];
        for n in 10..20 {
            objects.push(enc_stream(
                &e,
                n,
                0,
                "/Type /EmbeddedFile",
                &vec![b'x'; 100_000],
                true,
            ));
        }
        let doc = pdf_trailer(&objects, &e.trailer());
        let limits = Limits {
            max_inflated: 250_000,
            ..Limits::default()
        };
        let x = ext(&doc, limits);
        assert!(x.truncated, "{scheme:?}");
        let xs = x.text.iter().filter(|&&c| c == b'x').count();
        // (And the x of "xref".)
        assert!((200_000..=250_010).contains(&xs), "{scheme:?}: {xs}");
    }
    // Many objects, each with strings: each is decrypted once.
    let e = Enc::new(Scheme::R4Aes, Opts::default());
    let mut objects = vec![format!("{ENC} 0 obj\n{}\nendobj\n", e.dict).into_bytes()];
    for n in 100..100_100u32 {
        objects.push(obj(n, &format!("[{}]", e.string(n, 0, "abc"))));
    }
    let doc = pdf_trailer(&objects, &e.trailer());
    let t = std::time::Instant::now();
    let x = ext(&doc, Limits::default());
    assert!(t.elapsed() < std::time::Duration::from_secs(20));
    assert!(String::from_utf8_lossy(&x.text).matches("abc").count() == 100_000);
}

// --- Filters ---

/// LZW codes, as a PDF writer makes them: a clear code first, the code
/// width growing one code early if `early`, a clear code before the table
/// fills, and the end code.
fn lzw(data: &[u8], early: bool) -> Vec<u8> {
    struct W {
        out: Vec<u8>,
        acc: u64,
        bits: u32,
        width: u32,
        emitted: u32,
        early: u32,
    }
    impl W {
        fn put(&mut self, code: u32, width: u32) {
            self.acc = self.acc << width | u64::from(code);
            self.bits += width;
            while self.bits >= 8 {
                self.out.push((self.acc >> (self.bits - 8)) as u8);
                self.bits -= 8;
            }
            self.acc &= (1 << self.bits) - 1;
        }
        fn code(&mut self, code: u32) {
            self.put(code, self.width);
            self.emitted += 1;
            // The reader adds an entry for every code but the first.
            if 257 + self.emitted + self.early >= 1 << self.width && self.width < 12 {
                self.width += 1;
            }
        }
        fn clear(&mut self) {
            self.put(256, self.width);
            self.width = 9;
            self.emitted = 0;
        }
    }
    let mut w = W {
        out: vec![],
        acc: 0,
        bits: 0,
        width: 9,
        emitted: 0,
        early: u32::from(early),
    };
    let mut table: HashMap<(u32, u8), u32> = HashMap::new();
    w.clear();
    let mut cur: Option<u32> = None;
    for &c in data {
        let Some(p) = cur else {
            cur = Some(u32::from(c));
            continue;
        };
        if let Some(&code) = table.get(&(p, c)) {
            cur = Some(code);
            continue;
        }
        w.code(p);
        table.insert((p, c), 257 + w.emitted);
        cur = Some(u32::from(c));
        if 257 + w.emitted >= 4000 {
            w.code(u32::from(c));
            w.clear();
            table.clear();
            cur = None;
        }
    }
    if let Some(p) = cur {
        w.code(p);
    }
    w.put(257, w.width);
    w.put(0, 7);
    w.out
}

fn ascii85(data: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    for chunk in data.chunks(4) {
        let mut b = [0u8; 4];
        b[..chunk.len()].copy_from_slice(chunk);
        let mut v = u32::from_be_bytes(b);
        if v == 0 && chunk.len() == 4 {
            out.push(b'z');
            continue;
        }
        let mut digits = [0u8; 5];
        for d in digits.iter_mut().rev() {
            *d = (v % 85) as u8 + b'!';
            v /= 85;
        }
        out.extend_from_slice(&digits[..chunk.len() + 1]);
        if out.len() % 60 < 5 {
            out.push(b'\n');
        }
    }
    out.extend_from_slice(b"~>");
    out
}

fn ascii_hex(data: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = data
        .iter()
        .flat_map(|c| format!("{c:02X} ").into_bytes())
        .collect();
    out.push(b'>');
    out
}

/// PNG prediction, row types 0 to 4 in turn.
fn png(data: &[u8], row: usize, bpp: usize) -> Vec<u8> {
    let mut out = vec![];
    for (r, line) in data.chunks(row).enumerate() {
        let t = (r % 5) as u8;
        out.push(t);
        for (i, &x) in line.iter().enumerate() {
            let a = if i >= bpp { line[i - bpp] } else { 0 };
            let b = if r > 0 { data[(r - 1) * row + i] } else { 0 };
            let c = if r > 0 && i >= bpp {
                data[(r - 1) * row + i - bpp]
            } else {
                0
            };
            let p = match t {
                0 => 0,
                1 => a,
                2 => b,
                3 => ((u16::from(a) + u16::from(b)) / 2) as u8,
                _ => paeth(a, b, c),
            };
            out.push(x.wrapping_sub(p));
        }
    }
    out
}

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let p = i16::from(a) + i16::from(b) - i16::from(c);
    let (pa, pb, pc) = (
        (p - i16::from(a)).abs(),
        (p - i16::from(b)).abs(),
        (p - i16::from(c)).abs(),
    );
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

/// TIFF prediction of 8-bit samples.
fn tiff8(data: &[u8], row: usize, colors: usize) -> Vec<u8> {
    let mut out = data.to_vec();
    for (line, orig) in out.chunks_mut(row).zip(data.chunks(row)) {
        for i in colors..line.len() {
            line[i] = orig[i].wrapping_sub(orig[i - colors]);
        }
    }
    out
}

/// TIFF prediction of 4-bit samples, one color.
fn tiff4(data: &[u8], row: usize) -> Vec<u8> {
    let mut out = vec![];
    for line in data.chunks(row) {
        let s: Vec<u8> = line.iter().flat_map(|b| [b >> 4, b & 15]).collect();
        let d: Vec<u8> = (0..s.len())
            .map(|i| {
                if i == 0 {
                    s[0]
                } else {
                    s[i].wrapping_sub(s[i - 1]) & 15
                }
            })
            .collect();
        out.extend(d.chunks(2).map(|p| p[0] << 4 | p[1]));
    }
    out
}

fn page_with(dict: &str, data: &[u8]) -> Vec<u8> {
    let mut objects = one_page(b"", HELVETICA, false);
    objects[3] = stream(4, dict, data, false);
    pdf(&objects)
}

const PAGE: &[u8] = b"BT /F1 12 Tf 72 700 Td (SSN 123-45-6789) Tj ET \
    BT /F1 12 Tf 72 680 Td (A longer line, so that the codes repeat: the the the the) Tj ET";

#[test]
fn each_filter_is_read() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("/Filter /LZWDecode", lzw(PAGE, true)),
        ("/Filter /LZW", lzw(PAGE, true)),
        (
            "/Filter /LZWDecode /DecodeParms << /EarlyChange 0 >>",
            lzw(PAGE, false),
        ),
        ("/Filter /ASCII85Decode", ascii85(PAGE)),
        ("/Filter /A85", [b"<~".as_slice(), &ascii85(PAGE)].concat()),
        ("/Filter /ASCIIHexDecode", ascii_hex(PAGE)),
        ("/Filter /AHx", ascii_hex(PAGE)),
        ("/Filter [/FlateDecode]", flate(PAGE)),
        // Chains.
        (
            "/Filter [/ASCII85Decode /FlateDecode]",
            ascii85(&flate(PAGE)),
        ),
        ("/Filter [/AHx /LZW]", ascii_hex(&lzw(PAGE, true))),
        (
            "/Filter [/A85 /AHx /Fl] /DecodeParms [null null null]",
            ascii85(&ascii_hex(&flate(PAGE))),
        ),
    ];
    for (dict, data) in cases {
        let doc = page_with(dict, &data);
        let t = text(&doc);
        assert!(
            t.contains("SSN 123-45-6789") && t.contains("the the the"),
            "{dict}: {t:?}"
        );
        assert_eq!(extract::text(&doc, Limits::default()).skipped, 0, "{dict}");
    }
    // A long LZW stream: the code width grows to 12 bits and the table is
    // cleared.
    let mut long = PAGE.to_vec();
    for i in 0..3000 {
        long.extend_from_slice(format!("BT ({i} {}) Tj ET\n", i * 7919 % 10007).as_bytes());
    }
    for early in [true, false] {
        let parms = if early {
            ""
        } else {
            "/DecodeParms << /EarlyChange 0 >>"
        };
        let t = text(&page_with(
            &format!("/Filter /LZWDecode {parms}"),
            &lzw(&long, early),
        ));
        assert!(
            t.contains("2999 2470"),
            "{early}: {:?}",
            &t[t.len().saturating_sub(200)..]
        );
    }
    // Damaged: what decoded before the damage.
    let a85 = ascii85(PAGE);
    let t = text(&page_with(
        "/Filter /A85",
        &[&a85[..60], b"\x01\x02junk".as_slice()].concat(),
    ));
    assert!(t.contains("SSN 123-45-6789"), "{t:?}");
}

#[test]
fn predictors_are_undone() {
    // An image-like layout of the page's bytes: rows of `columns` pixels
    // of `colors` components.
    for (colors, columns) in [(1, 7), (3, 5), (4, 16)] {
        let row = colors * columns;
        let bpp = colors;
        let parms = |p: u32| {
            format!(
                "/DecodeParms << /Predictor {p} /Colors {colors} /BitsPerComponent 8 /Columns {columns} >>"
            )
        };
        for (p, data) in [
            (12, png(PAGE, row, bpp)),
            (15, png(PAGE, row, bpp)),
            (2, tiff8(PAGE, row, colors)),
        ] {
            for (filter, enc) in [
                ("/FlateDecode", flate(&data)),
                ("/LZWDecode", lzw(&data, true)),
            ] {
                let dict = format!("/Filter {filter} {}", parms(p));
                let t = text(&page_with(&dict, &enc));
                assert!(t.contains("SSN 123-45-6789"), "{dict}: {t:?}");
            }
        }
    }
    // 16-bit and 4-bit samples.
    let tiff16: Vec<u8> = {
        let s: Vec<u16> = PAGE
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))
            .collect();
        let mut out = vec![];
        for line in s.chunks(6) {
            for i in 0..line.len() {
                let v = if i < 2 {
                    line[i]
                } else {
                    line[i].wrapping_sub(line[i - 2])
                };
                out.extend_from_slice(&v.to_be_bytes());
            }
        }
        out
    };
    let dict = "/Filter /FlateDecode /DecodeParms << /Predictor 2 /Colors 2 /BitsPerComponent 16 /Columns 3 >>";
    assert!(text(&page_with(dict, &flate(&tiff16))).contains("SSN 123-45-6789"));
    let dict =
        "/Filter /FlateDecode /DecodeParms << /Predictor 2 /BitsPerComponent 4 /Columns 22 >>";
    assert!(text(&page_with(dict, &flate(&tiff4(PAGE, 11)))).contains("SSN 123-45-6789"));
    let dict =
        "/Filter /FlateDecode /DecodeParms << /Predictor 11 /BitsPerComponent 2 /Columns 40 >>";
    assert!(text(&page_with(dict, &flate(&png(PAGE, 10, 1)))).contains("SSN 123-45-6789"));
}

#[test]
fn filters_and_parameters_this_does_not_read_are_skipped_and_counted() {
    let data = flate(PAGE);
    for dict in [
        "/Filter /DCTDecode",
        "/Filter [/FlateDecode /RunLengthDecode]",
        "/Filter /FlateDecode /DecodeParms << /Predictor 3 >>",
        "/Filter /FlateDecode /DecodeParms << /Predictor 12 /Colors 0 >>",
        "/Filter /FlateDecode /DecodeParms << /Predictor 12 /BitsPerComponent 3 >>",
        "/Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns -1 >>",
        "/Filter [/Fl /Fl /Fl /Fl /Fl /Fl /Fl /Fl /Fl]",
        "/Filter 7",
    ] {
        let doc = page_with(dict, &data);
        let x = extract::text(&doc, Limits::default());
        assert_eq!(x.skipped, 1, "{dict}");
    }
}

#[test]
fn filter_bombs_decode_no_further_than_the_limits() {
    let spaces = vec![b' '; 4 << 20];
    let small = Limits {
        max_part: 1000,
        ..Limits::default()
    };
    let lzw_bomb = lzw(&spaces, true);
    assert!(lzw_bomb.len() < 20_000, "{}", lzw_bomb.len());
    let zs = [b"z".repeat(1 << 20), b"~>".to_vec()].concat();
    // Flate inside Flate: each stage multiplies.
    let mut nested = vec![b' '; 8 << 20];
    for _ in 0..3 {
        nested = flate(&nested);
    }
    assert!(nested.len() < 10_000);
    let cases: [(&str, &[u8]); 4] = [
        ("/Filter /LZWDecode", &lzw_bomb),
        ("/Filter /ASCII85Decode", &zs),
        ("/Filter [/Fl /Fl /Fl]", &nested),
        (
            "/Filter /LZWDecode /DecodeParms << /Predictor 2 /Columns 1099511627776 >>",
            &lzw_bomb,
        ),
    ];
    for (dict, data) in cases {
        let doc = page_with(dict, data);
        let x = ext(&doc, small);
        assert!(
            x.truncated && x.text.len() < 10_000,
            "{dict}: {}",
            x.text.len()
        );
        // Many of them share one budget, every stage charged.
        let mut objects = one_page(b"", HELVETICA, false);
        for n in 10..30 {
            objects.push(stream(
                n,
                &format!("/Type /EmbeddedFile {dict}"),
                data,
                false,
            ));
        }
        let limits = Limits {
            max_inflated: 3 << 20,
            ..Limits::default()
        };
        let x = ext(&pdf(&objects), limits);
        assert!(
            x.truncated && x.text.len() <= (3 << 20) + 10_000,
            "{dict}: {}",
            x.text.len()
        );
    }
}

#[test]
fn hostile_filter_input_takes_linear_time() {
    // Nothing but clear codes; codes that aren't in the table; a predictor
    // with huge rows; whitespace; a long chain of cheap stages.
    let mut clears = vec![];
    for _ in 0..(1 << 19) {
        // 256 in 9 bits, eight at a time: 9 bytes.
        clears.extend_from_slice(&[0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x01, 0x00]);
    }
    let bad = vec![0xFF; 4 << 20];
    let flat = flate(&bad);
    let ws = vec![b' '; 4 << 20];
    let cases: [(&str, &[u8]); 6] = [
        ("/Filter /LZWDecode", &clears),
        ("/Filter /LZWDecode", &bad),
        (
            "/Filter /FlateDecode /DecodeParms << /Predictor 12 /Colors 32 /BitsPerComponent 16 /Columns 2147483647 >>",
            &flat,
        ),
        ("/Filter /ASCII85Decode", &ws),
        ("/Filter /ASCIIHexDecode", &ws),
        ("/Filter [/AHx /AHx /AHx /AHx /AHx /AHx /AHx /AHx]", &ws),
    ];
    for (dict, data) in cases {
        let doc = page_with(dict, data);
        let t = std::time::Instant::now();
        let _ = extract::text(&doc, Limits::default());
        assert!(
            t.elapsed() < std::time::Duration::from_secs(20),
            "{dict}: {:?}",
            t.elapsed()
        );
    }
}

#[test]
fn a_stream_decoding_to_nothing_is_not_read_for_free() {
    // 1 MiB that decodes to nothing, listed 1,000 times: each read is
    // charged what it reads, so this stops at max_inflated (128 MiB)
    // instead of scanning 1 GiB.
    let mut clears = vec![];
    for _ in 0..(1 << 20) / 9 {
        clears.extend_from_slice(&[0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x01, 0x00]);
    }
    let ws = vec![b' '; 1 << 20];
    let refs = "4 0 R ".repeat(1000);
    for (dict, data) in [
        ("/Filter /AHx", &ws),
        ("/Filter /A85", &ws),
        ("/Filter /LZW", &clears),
    ] {
        let mut objects = one_page(b"", HELVETICA, false);
        objects[2] = obj(
            3,
            &format!("<< /Type /Page /Parent 2 0 R /Contents [{refs}] >>"),
        );
        objects[3] = stream(4, dict, data, false);
        let doc = pdf(&objects);
        let t = std::time::Instant::now();
        let x = ext(&doc, Limits::default());
        assert!(x.truncated, "{dict}");
        assert!(
            t.elapsed() < std::time::Duration::from_secs(20),
            "{dict}: {:?}",
            t.elapsed()
        );
    }
}

#[test]
fn an_lzw_code_bomb_stops_at_the_cap() {
    // Codes that build one ever longer entry (each the last plus a space),
    // then name it over and over: every 12-bit code is 3,839 spaces, about
    // 2 GiB from under 1 MiB if nothing stopped it.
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
    put(u32::from(b' '), width);
    for next in 258..4096u32 {
        put(next, width);
        if next + 2 >= 1 << width && width < 12 {
            width += 1;
        }
    }
    for _ in 0..600_000 {
        put(4095, 12);
    }
    let doc = page_with("/Type /EmbeddedFile /Filter /LZWDecode", &out);
    assert!(doc.len() < 1 << 20);
    let t = std::time::Instant::now();
    let x = ext(&doc, Limits::default());
    assert!(t.elapsed() < std::time::Duration::from_secs(20));
    assert!(x.truncated && x.text.len() <= Limits::default().max_part + 10_000);
}
