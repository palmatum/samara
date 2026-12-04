// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Engine tests. Secret-looking values are put together at run time so no
//! token-shaped string sits in the source (where scanners would flag it).

use std::io::{Cursor, Write};

use super::*;
use crate::extract::{Kind, Limits, MAX_DEPTH};

fn find<'a>(f: &'a [Finding], id: &str) -> Option<&'a Finding> {
    f.iter().find(|x| x.detector == id)
}

fn scan(text: &str) -> Vec<Finding> {
    Engine::all().scan(text.as_bytes())
}

fn rep(s: &str, n: usize) -> String {
    s.repeat(n)
}

/// For each built-in: text it finds (holding `value`) and a near miss.
fn cases() -> Vec<(&'static str, String, String, String)> {
    let c = |id, text: String, value: &str, miss: String| (id, text, value.to_string(), miss);
    let aws_secret = format!("{}{}", "wJalrXUtnFEMI/K7MDENG/bPxRfiCY", "EXAMPLEKEY");
    let jwt3 = format!(
        "{}.{}.{}",
        "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0In0", "c2lnbmF0dXJlLXZhbHVl"
    );
    let jwt2 = format!("{}.{}", "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0In0");
    let webhook = |n| {
        format!(
            "https://hooks.slack.com/services/T{}/B{}/{}",
            "ABCDEFGH",
            "ABCDEFGH",
            rep("x", n)
        )
    };
    vec![
        c(
            "us_ssn",
            "Patient SSN 123-45-6789".into(),
            "123-45-6789",
            "000-12-3456 666-12-3456 900-12-3456 123-00-4567 123-45-0000".into(),
        ),
        c(
            "us_ssn_bare",
            "SSN: 123456789".into(),
            "123456789",
            "order 123456789".into(),
        ),
        c(
            "us_itin",
            "ITIN 912-70-1234".into(),
            "912-70-1234",
            "ITIN 912-93-1234".into(),
        ),
        c(
            "medicare_mbi",
            "MBI 1EG4-TE5-MK73".into(),
            "1EG4-TE5-MK73",
            "MBI 1SG4-TE5-MK73".into(),
        ),
        c(
            "npi",
            "NPI 1234567893".into(),
            "1234567893",
            "NPI 1234567890".into(),
        ),
        c(
            "medical_record_number",
            "MRN: 00123456".into(),
            "00123456",
            "MRN: ABCDEFG".into(),
        ),
        c(
            "date_of_birth",
            "DOB: 01/02/1980".into(),
            "01/02/1980",
            "seen 01/02/1980".into(),
        ),
        c(
            "icd10_code",
            "Diagnosis: E11.9".into(),
            "E11.9",
            "code E11.9".into(),
        ),
        c(
            "us_passport",
            "Passport No. 123456789".into(),
            "123456789",
            "ref 123456789".into(),
        ),
        c(
            "email_address",
            "mail jane.doe@example.com".into(),
            "jane.doe@example.com",
            "jane.doe@localhost".into(),
        ),
        c(
            "credit_card",
            "card 4111 1111 1111 1111".into(),
            "4111 1111 1111 1111",
            "4111 1111 1111 1112 4111-1111 1111 1111 0000 0000 0000 0000".into(),
        ),
        c(
            "iban",
            "IBAN GB82 WEST 1234 5698 7654 32".into(),
            "GB82 WEST 1234 5698 7654 32",
            "IBAN GB82 WEST 1234 5698 7654 33".into(),
        ),
        c(
            "aba_routing",
            "routing number 021000021".into(),
            "021000021",
            "routing number 021000022".into(),
        ),
        c(
            "bank_account",
            "account number 12345678".into(),
            "12345678",
            "invoice 12345678".into(),
        ),
        c(
            "aws_access_key",
            format!("key {}{}", "AKIA", "IOSFODNN7EXAMPLE"),
            &format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE"),
            format!("key {}{}", "AKIA", "IOSFODNN7EXAMPL"),
        ),
        c(
            "aws_secret_key",
            format!("aws_secret_access_key = {aws_secret}"),
            &aws_secret,
            format!("aws_secret_access_key = {}", &aws_secret[1..]),
        ),
        c(
            "private_key",
            format!("-----BEGIN {}-----", "RSA PRIVATE KEY"),
            &format!("-----BEGIN {}-----", "RSA PRIVATE KEY"),
            "-----BEGIN PUBLIC KEY-----".into(),
        ),
        c(
            "github_token",
            format!("{}_{}", "ghp", rep("A1b2", 9)),
            &format!("{}_{}", "ghp", rep("A1b2", 9)),
            format!("{}_{}", "ghp", &rep("A1b2", 9)[1..]),
        ),
        c(
            "gitlab_token",
            format!("{}-{}", "glpat", rep("a1B2", 5)),
            &format!("{}-{}", "glpat", rep("a1B2", 5)),
            format!("{}-{}", "glpat", &rep("a1B2", 5)[1..]),
        ),
        c(
            "slack_token",
            format!("{}-{}", "xoxb", "1234567890-abcdefghij"),
            &format!("{}-{}", "xoxb", "1234567890-abcdefghij"),
            format!("{}-{}", "xoxz", "1234567890-abcdefghij"),
        ),
        c("slack_webhook", webhook(24), &webhook(24), webhook(23)),
        c(
            "google_api_key",
            format!("{}{}", "AIza", rep("x", 35)),
            &format!("{}{}", "AIza", rep("x", 35)),
            format!("{}{}", "AIza", rep("x", 34)),
        ),
        c(
            "stripe_key",
            format!("{}_{}_{}", "sk", "live", rep("a1", 12)),
            &format!("{}_{}_{}", "sk", "live", rep("a1", 12)),
            format!("{}_{}_{}", "sk", "test", rep("a1", 12)),
        ),
        c("jwt", jwt3.clone(), &jwt3, jwt2),
        c(
            "azure_storage_key",
            format!("AccountKey={}==", rep("a", 86)),
            &format!("{}==", rep("a", 86)),
            format!("AccountKey={}==", rep("a", 85)),
        ),
        c(
            "password_assignment",
            "password = Tr0ub4dor&3x".into(),
            "Tr0ub4dor&3x",
            "password = short".into(),
        ),
        c(
            "credential_url",
            format!("postgres://app:{}@db.internal/x", "s3cretpw"),
            "s3cretpw",
            "https://user:pw@host/x".into(),
        ),
    ]
}

#[test]
fn every_builtin_finds_its_data_and_not_a_near_miss() {
    let cases = cases();
    for d in DETECTORS {
        assert!(
            cases.iter().any(|c| c.0 == d.id),
            "{} has no test case",
            d.id
        );
    }
    for (id, text, value, miss) in &cases {
        let f = scan(text);
        let hit = find(&f, id).unwrap_or_else(|| panic!("{id} missed {text:?}: {f:?}"));
        assert_eq!(hit.count, 1, "{id}");
        let sample = &hit.samples[0];
        assert!(
            !sample.contains(value.as_str()),
            "{id} sample shows the value: {sample}"
        );
        if hit.category == Category::Secrets {
            assert!(sample.contains("[secret, "), "{id}: {sample}");
        }
        assert!(
            find(&scan(miss), id).is_none(),
            "{id} matched near miss {miss:?}"
        );
    }
}

#[test]
fn samples_mask_the_value_and_keep_its_words() {
    let f = scan("Patient SSN 123-45-6789 on file");
    assert_eq!(
        find(&f, "us_ssn").unwrap().samples,
        ["Patient SSN ***-**-6789 on file"]
    );
    // Up to 8 letters and digits: nothing kept.
    assert_eq!(redact(b"01/02/1980", Category::PhiPii), "**/**/****");
    // Secrets: only the length.
    assert_eq!(
        redact(b"hunter22hunter22", Category::Secrets),
        "[secret, 16 chars]"
    );
}

#[test]
fn a_sample_masks_every_value_in_view() {
    let f = scan("card 4111 1111 1111 1111 for SSN 123-45-6789");
    let card = &find(&f, "credit_card").unwrap().samples[0];
    assert_eq!(card, "card **** **** **** 1111 for SSN ***-**-6789");
}

#[test]
fn a_value_that_is_also_a_secret_is_masked_as_one() {
    let f = scan("password = alice.smith@example.org");
    let email = find(&f, "email_address").unwrap();
    assert_eq!(email.samples, ["password = [secret, 23 chars]"]);
}

#[test]
fn a_value_cut_by_the_context_edge_is_masked_whole() {
    // The SSN starts before the card's context window and ends inside it.
    let text = format!("x 123-45-6789{}4111111111111111", rep("-", 35));
    let f = scan(&text);
    let card = &find(&f, "credit_card").unwrap().samples[0];
    assert!(
        card.contains("***-**-6789") && !card.contains("123-45"),
        "{card}"
    );
    // And one cut at the far edge.
    let text = format!("4111111111111111{}123-45-6789 tail", rep("-", 35));
    let f = scan(&text);
    let card = &find(&f, "credit_card").unwrap().samples[0];
    assert!(
        card.contains("***-**-6789") && !card.contains("123-45"),
        "{card}"
    );
}

#[test]
fn samples_stay_on_the_line_and_are_bounded() {
    let f = scan("note SSN 123-45-6789\nprivate words on the next line");
    let s = &find(&f, "us_ssn").unwrap().samples[0];
    assert!(!s.contains("private"), "{s}");
    let f = scan("SSN\x1b[31m 123-45-6789\x07");
    assert!(
        !find(&f, "us_ssn").unwrap().samples[0]
            .chars()
            .any(char::is_control)
    );
    let many = rep("SSN 123-45-6789 ", 5);
    let ssn = find(&scan(&many), "us_ssn").unwrap().clone();
    assert_eq!((ssn.count, ssn.samples.len()), (5, MAX_SAMPLES));
    let x = CustomDetector::new("long", "Long", "X+").unwrap();
    let (e, _) = Engine::new([], vec![x]);
    let f = e.scan(rep("X", 10_000).as_bytes());
    assert!(f[0].samples[0].chars().count() <= MAX_SAMPLE_CHARS);
}

#[test]
fn custom_classifiers_are_bounded() {
    let ok = CustomDetector::new("employee_id", "Employee ID", r"EMP-(?P<v>\d{6})").unwrap();
    assert_eq!(ok.name(), "Employee ID");
    let (e, unknown) = Engine::new(["us_ssn", "us_ssn", "nope"], vec![ok]);
    assert_eq!(unknown, ["nope"]);
    let f = e.scan(b"badge EMP-123456 SSN 123-45-6789");
    assert_eq!(f.len(), 2);
    assert_eq!((f[0].detector.as_str(), f[0].count), ("us_ssn", 1));
    assert_eq!(f[1].category, Category::Custom);
    assert_eq!(f[1].samples, ["badge EMP-****** SSN ***-**-6789"]);

    let err = |id: &str, p: &str| CustomDetector::new(id, "x", p).unwrap_err();
    assert!(err("a", &rep("a", MAX_CUSTOM_PATTERN + 1)).contains("bytes"));
    assert!(err("a", "").contains("bytes"));
    assert!(err("a", "(").contains("not a valid"));
    assert!(err("a", "a*").contains("empty"));
    // Bounded below the regex crate's own default (which would allow it).
    assert!(err("a", r"\w{64}").contains("too complex"));
    assert!(regex::bytes::Regex::new(r"\w{64}").is_ok());
    assert!(CustomDetector::new("a", "x", r"\w{20}").is_ok());
    assert!(err("us_ssn", "x").contains("built-in"));
    assert!(err("Bad-Id", "x").contains("id must"));
    assert!(err(&rep("a", 65), "x").contains("id must"));
    let nested = format!("{}a{}", rep("(", 40), rep(")", 40));
    assert!(CustomDetector::new("a", "x", &nested).is_err());

    let custom: Vec<_> = (0..MAX_CUSTOM + 10)
        .map(|i| CustomDetector::new(&format!("c{i}"), "x", &format!("q{i}z")).unwrap())
        .collect();
    let text: String = (0..MAX_CUSTOM + 10).map(|i| format!("q{i}z ")).collect();
    let (e, _) = Engine::new([], custom);
    assert_eq!(e.scan(text.as_bytes()).len(), MAX_CUSTOM);
}

// --- Extraction ---

fn zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for &(name, data, deflate) in entries {
        let method = if deflate {
            zip::CompressionMethod::Deflated
        } else {
            zip::CompressionMethod::Stored
        };
        w.start_file(
            name,
            zip::write::SimpleFileOptions::default().compression_method(method),
        )
        .unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn docx(document: &str) -> Vec<u8> {
    zip(&[
        ("[Content_Types].xml", b"<Types/>", true),
        ("word/document.xml", document.as_bytes(), true),
    ])
}

fn para(text: &str) -> String {
    format!(r#"<?xml version="1.0"?><w:document xmlns:w="w"><w:body>{text}</w:body></w:document>"#)
}

fn ssn_in(bytes: &[u8], limits: Limits) -> bool {
    let x = extract::text(bytes, limits);
    find(&Engine::all().scan(&x.text), "us_ssn").is_some()
}

#[test]
fn office_text_is_extracted_with_cells_and_paragraphs_apart() {
    let doc = docx(&para(
        "<w:p><w:r><w:t>SSN</w:t></w:r><w:r><w:tab/><w:t>123-45-</w:t><w:t>6789</w:t></w:r></w:p><w:p><w:r><w:t>next</w:t></w:r></w:p>",
    ));
    let x = extract::text(&doc, Limits::default());
    assert_eq!(x.kind, Kind::Office);
    assert!(
        x.text.starts_with(b"SSN\t123-45-6789\nnext\n"),
        "{:?}",
        String::from_utf8_lossy(&x.text)
    );
    let f = Engine::all().scan(&x.text);
    assert_eq!(find(&f, "us_ssn").unwrap().samples, ["SSN ***-**-6789"]);
    // The compressed file itself shows nothing.
    assert!(find(&Engine::all().scan(&doc), "us_ssn").is_none());

    let xlsx = zip(&[
        ("[Content_Types].xml", b"<Types/>", true),
        (
            "xl/sharedStrings.xml",
            b"<sst><si><t>4111 1111 1111 1111</t></si></sst>",
            true,
        ),
    ]);
    let x = extract::text(&xlsx, Limits::default());
    assert!(find(&Engine::all().scan(&x.text), "credit_card").is_some());
}

#[test]
fn xml_entities_beyond_the_predefined_are_not_expanded() {
    let dtd = r#"<?xml version="1.0"?><!DOCTYPE d [<!ENTITY e "123-45-6789">]><w:document xmlns:w="w"><w:body><w:p><w:r><w:t>SSN &e;</w:t></w:r></w:p></w:body></w:document>"#;
    let d = docx(dtd);
    let x = extract::text(&d, Limits::default());
    assert!(
        x.text.starts_with(b"SSN \n"),
        "{:?}",
        String::from_utf8_lossy(&x.text)
    );
    let refs = para("<w:p><w:r><w:t>SSN &#49;23-45-6789 &lt;ok&gt; &amp;</w:t></w:r></w:p>");
    let d = docx(&refs);
    let x = extract::text(&d, Limits::default());
    assert!(
        x.text.starts_with(b"SSN 123-45-6789 <ok> &"),
        "{:?}",
        String::from_utf8_lossy(&x.text)
    );
}

#[test]
fn a_zip_bomb_inflates_no_further_than_the_part_limit() {
    let zeros = vec![b'0'; 8 << 20];
    let bomb = zip(&[("big.txt", &zeros, true)]);
    assert!(bomb.len() < 100_000);
    let limits = Limits {
        max_part: 1000,
        ..Limits::default()
    };
    let x = extract::text(&bomb, limits);
    assert!(x.truncated && x.text.len() <= 1001, "{}", x.text.len());
    let limits = Limits {
        max_text: 500,
        ..Limits::default()
    };
    let x = extract::text(&bomb, limits);
    assert!(x.truncated && x.text.len() <= 500, "{}", x.text.len());
}

#[test]
fn entries_past_the_limit_are_not_read() {
    let names: Vec<String> = (0..10).map(|i| format!("{i}.txt")).collect();
    let mut entries: Vec<(&str, &[u8], bool)> = names
        .iter()
        .map(|n| (n.as_str(), &b"filler"[..], true))
        .collect();
    entries.push(("last.txt", b"SSN 123-45-6789", true));
    let z = zip(&entries);
    assert!(ssn_in(&z, Limits::default()));
    let limits = Limits {
        max_entries: 10,
        ..Limits::default()
    };
    assert!(!ssn_in(&z, limits));
    assert!(extract::text(&z, limits).truncated);
}

#[test]
fn archives_are_opened_only_so_deep() {
    let inner = zip(&[("c.txt", b"SSN 123-45-6789 SSN 123-45-6789", true)]);
    let mid = zip(&[("inner.zip", &inner, false)]);
    let outer = zip(&[("mid.zip", &mid, false)]);
    assert!(ssn_in(&inner, Limits::default()));
    assert!(ssn_in(&mid, Limits::default()));
    assert!(
        !ssn_in(&outer, Limits::default()),
        "opened {} levels",
        MAX_DEPTH + 1
    );
}

#[test]
fn unreadable_entries_are_skipped_and_counted() {
    let z = zip(&[
        ("a.txt", b"SSN 123-45-6789", false),
        ("b.txt", b"ok", false),
    ]);
    let local = z.windows(4).position(|w| w == b"PK\x03\x04").unwrap();
    let central = z.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    // An unsupported compression method (bzip2) on the first entry.
    let mut m = z.clone();
    m[local + 8] = 12;
    m[central + 10] = 12;
    let x = extract::text(&m, Limits::default());
    assert_eq!((x.kind, x.skipped), (Kind::Zip, 1));
    assert!(x.text.starts_with(b"ok"));
    // Marked encrypted.
    let mut e = z.clone();
    e[local + 6] |= 1;
    e[central + 8] |= 1;
    let x = extract::text(&e, Limits::default());
    assert_eq!(x.skipped, 1);
    assert!(!x.text.windows(4).any(|w| w == b"6789"));
}

#[test]
fn plain_text_utf16_and_fakes() {
    let x = extract::text(b"SSN 123-45-6789", Limits::default());
    assert!(matches!(x.text, std::borrow::Cow::Borrowed(_)) && x.kind == Kind::Raw);
    let mut u: Vec<u8> = vec![0xFF, 0xFE];
    u.extend("SSN 123-45-6789".encode_utf16().flat_map(u16::to_le_bytes));
    let x = extract::text(&u, Limits::default());
    assert_eq!(x.kind, Kind::Utf16);
    assert!(ssn_in(&u, Limits::default()));
    let mut b: Vec<u8> = vec![0xFE, 0xFF];
    b.extend("SSN 123-45-6789".encode_utf16().flat_map(u16::to_be_bytes));
    assert!(ssn_in(&b, Limits::default()));
    // Starts like a zip but isn't one: scanned as it is.
    let fake = b"PK\x03\x04 SSN 123-45-6789";
    assert_eq!(extract::text(fake, Limits::default()).kind, Kind::Raw);
    assert!(ssn_in(fake, Limits::default()));
    // Too long: cut, and said so.
    let x = extract::text(
        &[b'a'; 100],
        Limits {
            max_text: 10,
            ..Limits::default()
        },
    );
    assert!(x.truncated && x.text.len() == 10);
    let x = extract::text(
        &u,
        Limits {
            max_text: 5,
            ..Limits::default()
        },
    );
    assert!(x.truncated && x.text.len() <= 5);
}
