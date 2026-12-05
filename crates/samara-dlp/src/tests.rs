// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Engine tests. Secret-looking values are put together at run time so no
//! token-shaped string sits in the source (where scanners would flag it).

use std::io::{Cursor, Write};

use super::*;
use crate::extract::{Kind, Limits, MAX_DEPTH};

pub(crate) fn find<'a>(f: &'a [Finding], id: &str) -> Option<&'a Finding> {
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
            "password: x".into(),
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
    let x = CustomDetector::new("long", "Long", "X+", false).unwrap();
    let (e, _) = Engine::new([], vec![x]);
    let f = e.scan(rep("X", 10_000).as_bytes());
    assert!(f[0].samples[0].chars().count() <= MAX_SAMPLE_CHARS);
}

#[test]
fn custom_classifiers_are_bounded() {
    let ok = CustomDetector::new("employee_id", "Employee ID", r"EMP-(?P<v>\d{6})", false).unwrap();
    assert_eq!(ok.name(), "Employee ID");
    let (e, unknown) = Engine::new(["us_ssn", "us_ssn", "nope"], vec![ok]);
    assert_eq!(unknown, ["nope"]);
    let f = e.scan(b"badge EMP-123456 SSN 123-45-6789");
    assert_eq!(f.len(), 2);
    assert_eq!((f[0].detector.as_str(), f[0].count), ("us_ssn", 1));
    assert_eq!(f[1].category, Category::Custom);
    assert_eq!(f[1].samples, ["badge EMP-****** SSN ***-**-6789"]);

    let err = |id: &str, p: &str| CustomDetector::new(id, "x", p, false).unwrap_err();
    assert!(err("a", &rep("a", MAX_CUSTOM_PATTERN + 1)).contains("bytes"));
    assert!(err("a", "").contains("bytes"));
    assert!(err("a", "(").contains("not a valid"));
    assert!(err("a", "a*").contains("empty"));
    // Bounded below the regex crate's own default (which would allow it).
    assert!(err("a", r"\w{64}").contains("too complex"));
    assert!(regex::bytes::Regex::new(r"\w{64}").is_ok());
    assert!(CustomDetector::new("a", "x", r"\w{20}", false).is_ok());
    assert!(err("us_ssn", "x").contains("built-in"));
    assert!(err("Bad-Id", "x").contains("id must"));
    assert!(err(&rep("a", 65), "x").contains("id must"));
    let nested = format!("{}a{}", rep("(", 40), rep(")", 40));
    assert!(CustomDetector::new("a", "x", &nested, false).is_err());

    let custom: Vec<_> = (0..MAX_CUSTOM + 10)
        .map(|i| CustomDetector::new(&format!("c{i}"), "x", &format!("q{i}z"), false).unwrap())
        .collect();
    let text: String = (0..MAX_CUSTOM + 10).map(|i| format!("q{i}z ")).collect();
    let (e, _) = Engine::new([], custom);
    assert_eq!(e.scan(text.as_bytes()).len(), MAX_CUSTOM);
}

// --- Extraction ---

pub(crate) fn zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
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

pub(crate) fn docx(document: &str) -> Vec<u8> {
    zip(&[
        ("[Content_Types].xml", b"<Types/>", true),
        ("word/document.xml", document.as_bytes(), true),
    ])
}

pub(crate) fn para(text: &str) -> String {
    format!(r#"<?xml version="1.0"?><w:document xmlns:w="w"><w:body>{text}</w:body></w:document>"#)
}

pub(crate) fn ssn_in(bytes: &[u8], limits: Limits) -> bool {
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
        has(&x.text, b"\nSSN\t123-45-6789\nnext\n"),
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
        has(&x.text, b"\nSSN \n"),
        "{:?}",
        String::from_utf8_lossy(&x.text)
    );
    let refs = para("<w:p><w:r><w:t>SSN &#49;23-45-6789 &lt;ok&gt; &amp;</w:t></w:r></w:p>");
    let d = docx(&refs);
    let x = extract::text(&d, Limits::default());
    assert!(
        has(&x.text, b"SSN 123-45-6789 <ok> &"),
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
fn xps_pages_are_read_as_xml() {
    // An XPS job as the spooler keeps it: the text is in the glyphs'
    // attributes, entity-encoded, in a part that isn't named .xml.
    let page = br#"<FixedPage xmlns="x"><Glyphs UnicodeString="SSN&#x20;123-45-6789" /><Glyphs UnicodeString="SSN 234-56-7890"/></FixedPage>"#;
    let xps = zip(&[
        ("[Content_Types].xml", b"<Types/>", true),
        ("Documents/1/Pages/1.fpage", page, true),
    ]);
    let x = extract::text(&xps, Limits::default());
    assert!(
        has(&x.text, b"SSN 123-45-6789\nSSN 234-56-7890"),
        "{:?}",
        String::from_utf8_lossy(&x.text)
    );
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

fn has(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

// --- From the security review ---

fn samples(f: &[Finding]) -> String {
    f.iter()
        .flat_map(|x| x.samples.clone())
        .collect::<Vec<_>>()
        .join(" | ")
}

#[test]
fn long_and_spaced_values_are_masked_whole() {
    let cases = [
        format!("password = {}TAIL99", rep("A", 64)),
        "password: 'Tr0ub4dor&3 extra TAIL99 words'".to_string(),
        "password: correct horse TAIL99 staple".to_string(),
        r#"{"password": "Tr0ub4dor TAIL99", "user": "x"}"#.to_string(),
        "user alice@example.com password=TAIL99".to_string(),
        format!("token {}-{}-{}TAIL99", "xoxp", "1234567890", rep("1", 60)),
        "MRN: 1234-5678-9012-3456-TAIL99".to_string(),
        format!("mail {}TAIL99@example.com", rep("a", 70)),
        format!("postgres://app:{}TAIL99@db/x", rep("p", 130)),
        format!("{}_{}_{}TAIL99", "sk", "live", rep("a1", 60)),
    ];
    for text in &cases {
        let f = scan(text);
        assert!(!f.is_empty(), "nothing found in {text}");
        let s = samples(&f);
        assert!(!s.contains("TAIL99"), "{text} -> {s}");
    }
}

#[test]
fn a_private_key_is_masked_to_its_end() {
    let body = format!(
        "{}{}",
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC", "BKcwggSjAgEAAoIBAQC7"
    );
    let header = format!("-----BEGIN {}-----", "PRIVATE KEY");
    let footer = format!("-----END {}-----", "PRIVATE KEY");
    // One line of JSON, with escaped newlines.
    let json = format!(r#"{{"private_key": "{header}\n{body}\n{footer}\n", "x": 1}}"#);
    // And with no END at all.
    let cut = format!(r#"{{"private_key": "{header}\n{body}"#);
    // A PEM file, and another value next to it.
    let pem = format!("{header}\n{body}\n{body}\n{footer}\nSSN 123-45-6789");
    for text in [&json, &cut, &pem] {
        let f = scan(text);
        assert!(find(&f, "private_key").is_some(), "{text}");
        let s = samples(&f);
        assert!(!s.contains("MIIEvQ") && !s.contains("BKcwgg"), "{s}");
    }
}

#[test]
fn custom_classifiers_can_be_secret_and_mask_any_script() {
    let key =
        CustomDetector::new("internal_key", "Internal key", r"IK-[A-Za-z0-9]{24}", true).unwrap();
    assert!(key.secret());
    let (e, _) = Engine::new([], vec![key]);
    let f = e.scan(format!("key IK-{}WXYZ", rep("a", 20)).as_bytes());
    assert_eq!(f[0].samples, ["key [secret, 27 chars]"]);
    // Identifiers keep only ASCII punctuation and spaces, and a tail.
    assert_eq!(redact("नाम्क".as_bytes(), Category::Custom), "*****");
    assert_eq!(redact("डॉक्टर".as_bytes(), Category::Custom), "******");
}

#[test]
fn classifiers_a_policy_leaves_out_still_mask_their_values() {
    let key = format!("{}{}", "AKIA", "ABCDEFGHIJKLMNOP");
    let (e, _) = Engine::new(["email_address"], vec![]);
    let f = e.scan(format!("alice@example.com {key}").as_bytes());
    assert_eq!(f.len(), 1, "only what the policy asked for is reported");
    assert!(!f[0].samples[0].contains("ABCDEFGH"), "{}", f[0].samples[0]);
}

#[test]
fn matches_and_values_are_capped() {
    let a = CustomDetector::new("a", "a", "a", false).unwrap();
    let b = CustomDetector::new("b", "b", "b", false).unwrap();
    let text = rep("a b ", MAX_MATCHES as usize + 10);
    let (e, _) = Engine::new([], vec![a.clone()]);
    let f = e.scan(text.as_bytes());
    assert_eq!((f[0].count, f[0].capped), (MAX_MATCHES, true));
    assert_eq!(f[0].samples.len(), MAX_SAMPLES);
    // Too many values to mask them all: no samples at all.
    let (e, _) = Engine::new([], vec![a, b]);
    let f = e.scan(text.as_bytes());
    assert!(f.iter().all(|x| x.samples.is_empty()));
}

/// A zip whose central directory lists the same entry twice.
fn zip_with_shared_data(data: &[u8]) -> Vec<u8> {
    let z = zip(&[("a.txt", data, true)]);
    let cd = z.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    let eocd = z.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
    let rec = &z[cd..eocd];
    let mut twin = rec.to_vec();
    twin[46] = b'b';
    let mut out = z[..eocd].to_vec();
    out.extend(&twin);
    let mut end = z[eocd..].to_vec();
    end[8..10].copy_from_slice(&2u16.to_le_bytes());
    end[10..12].copy_from_slice(&2u16.to_le_bytes());
    end[12..16].copy_from_slice(&((rec.len() * 2) as u32).to_le_bytes());
    out.extend(end);
    out
}

#[test]
fn entries_sharing_data_are_read_once() {
    let z = zip_with_shared_data(b"SSN 123-45-6789");
    let x = extract::text(&z, Limits::default());
    assert_eq!((x.kind, x.skipped), (Kind::Zip, 1));
    assert_eq!(
        find(&Engine::all().scan(&x.text), "us_ssn").unwrap().count,
        1
    );
}

#[test]
fn inflating_is_bounded_across_entries_and_depth() {
    let zeros = vec![b'0'; 1 << 20];
    let names: Vec<String> = (0..8).map(|i| format!("{i}.bin")).collect();
    let entries: Vec<(&str, &[u8], bool)> = names
        .iter()
        .map(|n| (n.as_str(), &zeros[..], true))
        .collect();
    let inner = zip(&entries);
    let outer = zip(&[("1.zip", &inner, false), ("2.zip", &inner, false)]);
    let limits = Limits {
        max_inflated: 3 << 20,
        ..Limits::default()
    };
    let x = extract::text(&outer, limits);
    assert!(x.truncated && x.text.len() <= 3 << 20, "{}", x.text.len());
}

#[test]
fn nothing_in_an_archive_goes_unread_unflagged() {
    // Not an Office part name, in a zip that looks like Office.
    let z = zip(&[
        ("[Content_Types].xml", b"<Types/>", true),
        ("a.txt", b"SSN 123-45-6789", true),
    ]);
    assert!(ssn_in(&z, Limits::default()));
    let custom = zip(&[
        ("[Content_Types].xml", b"<Types/>", true),
        (
            "word/main.xml",
            para("<w:p><w:r><w:t>SSN 123-45-6789</w:t></w:r></w:p>").as_bytes(),
            true,
        ),
    ]);
    assert!(ssn_in(&custom, Limits::default()));
    // Attributes, comments and deleted text.
    for xml in [
        para(r#"<w:p w:descr="SSN 123-45-6789"/>"#),
        para("<!-- SSN 123-45-6789 --><w:p/>"),
        para("<w:p><w:del><w:r><w:delText>SSN 123-45-6789</w:delText></w:r></w:del></w:p>"),
        // Malformed before the value: the rest is read as it is.
        para("<w:p><w:t>ok</w:t></w:p><!-- unclosed SSN 123-45-6789"),
    ] {
        assert!(ssn_in(&docx(&xml), Limits::default()), "{xml}");
    }
    // A zip with data in front of it (a self-extractor) is still opened.
    let mut sfx = b"MZ stub".to_vec();
    sfx.extend(zip(&[("a.txt", b"SSN 123-45-6789 SSN 123-45-6789", true)]));
    assert!(ssn_in(&sfx, Limits::default()));
    // Too deep or too many entries to open: flagged.
    let inner = zip(&[("c.txt", b"SSN 123-45-6789", true)]);
    let deep = zip(&[("m.zip", &zip(&[("i.zip", &inner, false)]), false)]);
    assert!(extract::text(&deep, Limits::default()).truncated);
    let many = zip(&[("a", b"x", false), ("b", b"y", false)]);
    assert!(
        extract::text(
            &many,
            Limits {
                max_entries: 1,
                ..Limits::default()
            }
        )
        .truncated
    );
}
