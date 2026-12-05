// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
use std::io::{Cursor, Write};

use super::*;
use crate::Engine;
use crate::extract::{self, Kind, Limits};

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
