// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
use std::time::{Duration, Instant};

use super::super::{Kind, Limits, text};
use super::*;
use crate::tests::{docx, para, ssn_in, zip};

const SSN: &str = "123-45-6789";

/// Base64, wrapped at 76 as mail is.
fn b64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for chunk in data.chunks(3) {
        let mut g = [0u8; 3];
        g[..chunk.len()].copy_from_slice(chunk);
        let n = u32::from_be_bytes([0, g[0], g[1], g[2]]);
        for i in 0..4 {
            if i <= chunk.len() {
                s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s.as_bytes()
        .chunks(76)
        .map(|l| std::str::from_utf8(l).unwrap())
        .collect::<Vec<_>>()
        .join("\r\n")
}

fn all(b: &[u8]) -> String {
    String::from_utf8_lossy(&text(b, Limits::default()).text).into_owned()
}

fn has_ssn(b: &[u8]) -> bool {
    ssn_in(b, Limits::default())
}

#[test]
fn a_base64_message_is_decoded() {
    let body = format!("Payroll: SSN {SSN}\r\n");
    let msg = format!(
        "From: a@example.com\r\nSubject: hi\r\nMIME-Version: 1.0\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{}\r\n",
        b64(body.as_bytes())
    );
    assert!(!msg.contains(SSN));
    let x = text(msg.as_bytes(), Limits::default());
    assert_eq!(x.kind, Kind::Mime);
    assert!(!x.truncated);
    let t = String::from_utf8_lossy(&x.text);
    // As it is first, then decoded.
    assert!(t.starts_with("From: a@example.com"));
    assert!(t.contains(&body), "{t:?}");
    assert!(has_ssn(msg.as_bytes()));
    // The encoding folded onto the next line, in any case.
    let folded = format!(
        "Content-Transfer-Encoding:\r\n\tBase64\r\n\r\n{}\r\n",
        b64(body.as_bytes())
    );
    assert!(all(folded.as_bytes()).contains(&body));
}

#[test]
fn attachments_and_quoted_printable_parts_are_read_as_files() {
    let doc = docx(&para(&format!(
        "<w:p><w:r><w:t>SSN {SSN}</w:t></w:r></w:p>"
    )));
    let other = "234-56-7890";
    // A folded, quoted boundary; a soft line break through an SSN;
    // nested multiparts; CRLF; an epilogue.
    let msg = format!(
        "Subject: q3\r\nContent-Type: multipart/mixed;\r\n\tboundary=\"outer b\"\r\n\r\n\
         preamble\r\n--outer b\r\n\
         Content-Type: multipart/alternative; boundary=inner\r\n\r\n\
         --inner\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n\
         SSN 234-45-=\r\n6789 caf=C3=A9 a=3Db\r\n--inner--\r\n\
         --outer b\r\n\
         Content-Type: application/vnd.openxmlformats-officedocument.wordprocessingml.document;\r\n name=\"q3.docx\"\r\n\
         Content-Disposition: attachment; filename=\"q3.docx\"\r\n\
         Content-Transfer-Encoding: BASE64\r\n\r\n{}\r\n--outer b--\r\nepilogue {other}\r\n",
        b64(&doc)
    );
    let t = all(msg.as_bytes());
    assert!(t.contains("SSN 234-45-6789 café a=b\r\n"), "{t:?}");
    assert!(t.contains(&format!("SSN {SSN}")), "{t:?}");
    // The raw message is still there.
    assert!(t.contains(&format!("epilogue {other}")));
    assert!(t.contains("SSN 234-45-=\r\n6789"));
}

#[test]
fn mailboxes_and_apple_mail_files_are_read() {
    let one = |ssn: &str| {
        format!(
            "Subject: x\nContent-Transfer-Encoding: base64\n\n{}\n",
            b64(format!("SSN {ssn}").as_bytes())
        )
    };
    // mbox: each message after its `From ` line.
    let mbox = format!(
        "From a@example.com Sat Dec  5 10:00:00 2026\n{}\nFrom b@example.com Sat Dec  5 11:00:00 2026\n{}",
        one(SSN),
        one("234-56-7890")
    );
    let t = all(mbox.as_bytes());
    assert!(t.contains(&format!("SSN {SSN}")), "{t:?}");
    assert!(t.contains("SSN 234-56-7890"), "{t:?}");
    // .emlx: the message's length, the message, then a property list.
    let m = one(SSN);
    let emlx = format!(
        "{}\n{m}<?xml version=\"1.0\"?>\n<plist version=\"1.0\"><dict/></plist>\n",
        m.len()
    );
    assert!(all(emlx.as_bytes()).contains(&format!("SSN {SSN}")));
}

#[test]
fn a_from_line_ends_a_part_only_in_a_mailbox() {
    let msg = "Subject: x\nContent-Transfer-Encoding: quoted-printable\n\n\
               SSN 123-45-=\nFrom me\n6789\n";
    let t = all(msg.as_bytes());
    // In a message, `From ` is text: the soft break joins "From me".
    assert!(t.contains("SSN 123-45-From me\n6789"), "{t:?}");
    let mbox = format!("From x\n{msg}");
    let t = all(mbox.as_bytes());
    assert!(!t.contains("SSN 123-45-From"), "{t:?}");
}

#[test]
fn encoded_words_in_headers_are_decoded_and_joined() {
    // An SSN split across two words (the space between them is not text),
    // and a Q word with underscores.
    let msg = "Subject: =?utf-8?B?U1NOIDEyMy00?=\r\n =?UTF-8?b?NS02Nzg5?=\r\n\
               X-Note: =?iso-8859-1?Q?caf=E9_au_lait?= and =?utf-8?q?two?=\r\n\r\nbody\r\n";
    let t = all(msg.as_bytes());
    assert!(t.contains("SSN 123-45-6789\n"), "{t:?}");
    assert!(t.contains("caf\u{FFFD} au lait\ntwo\n"), "{t:?}");
    assert_eq!(text(msg.as_bytes(), Limits::default()).kind, Kind::Mime);
    // Encoded words in a body are not decoded (they aren't in a header).
    let body = "Subject: x\r\n\r\n=?utf-8?B?U1NOIDEyMy00NS02Nzg5?=\r\n";
    assert!(!all(body.as_bytes()).contains(SSN));
}

#[test]
fn base64_is_lenient_as_mail_clients_are() {
    let enc = b64(format!("SSN {SSN}").as_bytes());
    // Stray characters, spaces and tabs anywhere, and lines with no wrap.
    let messy: String = enc
        .chars()
        .enumerate()
        .flat_map(|(i, c)| {
            if i % 3 == 0 {
                vec!['!', ' ', c]
            } else if i % 5 == 0 {
                vec!['\t', c, '*']
            } else {
                vec![c]
            }
        })
        .collect();
    assert_eq!(
        base64(messy.as_bytes(), 1 << 20).0,
        format!("SSN {SSN}").as_bytes()
    );
    // Chunks joined, each with its padding.
    let joined = format!("{}{}", b64(b"SSN "), b64(SSN.as_bytes()));
    assert_eq!(
        base64(joined.as_bytes(), 100).0,
        format!("SSN {SSN}").as_bytes()
    );
    // One, two or three bytes left over.
    for s in ["a", "ab", "abc", "abcd"] {
        assert_eq!(base64(b64(s.as_bytes()).as_bytes(), 100).0, s.as_bytes());
        let bare = b64(s.as_bytes()).replace('=', "");
        assert_eq!(base64(bare.as_bytes(), 100).0, s.as_bytes());
    }
    // A lone character is no byte.
    assert_eq!(base64(b"Q", 100).0, b"");
    // The cap, and whether anything was cut.
    let enc = b64(b"abcdef");
    assert_eq!(base64(enc.as_bytes(), 6), (b"abcdef".to_vec(), false));
    assert_eq!(base64(enc.as_bytes(), 4), (b"abcd".to_vec(), true));
    assert_eq!(base64(enc.as_bytes(), 3), (b"abc".to_vec(), true));
    let tail = format!("{enc} !!");
    assert_eq!(base64(tail.as_bytes(), 6), (b"abcdef".to_vec(), false));
}

#[test]
fn quoted_printable_decodes_and_keeps_what_isnt_encoded() {
    let qp =
        |s: &str| String::from_utf8_lossy(&quoted_printable(s.as_bytes(), 1 << 20).0).into_owned();
    assert_eq!(qp("a=3Db=3db"), "a=b=b");
    assert_eq!(qp("123-45-= \t\r\n6789"), "123-45-6789");
    assert_eq!(qp("123-45-=\n6789"), "123-45-6789");
    // Not encodings: kept as they are.
    assert_eq!(qp("=G1 =4 x="), "=G1 =4 x");
    assert_eq!(qp("a= b"), "a= b");
    assert_eq!(qp("line\r\nnext"), "line\r\nnext");
    assert_eq!(quoted_printable(b"abcdef", 3), (b"abc".to_vec(), true));
    assert_eq!(quoted_printable(b"abc", 3), (b"abc".to_vec(), false));
}

#[test]
fn nothing_hides_by_looking_like_a_message() {
    // A part with no encoding, and text before any header ends: as it is.
    let plain = format!("Subject: x\nContent-Transfer-Encoding: 7bit\n\nSSN {SSN}\n");
    assert!(has_ssn(plain.as_bytes()));
    // A message in front of a zip: the zip's entries, and the message's
    // parts.
    let mut both = format!(
        "Subject: x\nContent-Transfer-Encoding: base64\n\n{}\n",
        b64(b"SSN 234-56-7890")
    )
    .into_bytes();
    both.extend(zip(&[("a.txt", format!("SSN {SSN}").as_bytes(), true)]));
    let t = all(&both);
    assert!(t.contains(&format!("SSN {SSN}")), "{t:?}");
    assert!(t.contains("SSN 234-56-7890"), "{t:?}");
    // A delimiter of a boundary never declared doesn't end a part.
    let msg = "Content-Transfer-Encoding: quoted-printable\n\nSSN 123-=\n--nope\n45-6789\n";
    assert!(all(msg.as_bytes()).contains("SSN 123---nope\n45-6789"));
    // A boundary declared in a part's own headers counts from there.
    let late = "Content-Type: multipart/mixed; boundary=b\n\n--b\n\
                Content-Transfer-Encoding: base64\n\nU1NOIDEyMy00NS02Nzg5\n--b--\n";
    assert!(all(late.as_bytes()).contains("SSN 123-45-6789"));
}

#[test]
fn decoding_is_bounded() {
    let big = vec![b'A'; 4000];
    let msg = format!("Content-Transfer-Encoding: base64\n\n{}\n", b64(&big));
    // One part: at most max_part.
    let limits = Limits {
        max_part: 1000,
        ..Limits::default()
    };
    let x = text(msg.as_bytes(), limits);
    assert!(x.truncated);
    assert!(x.text.len() < msg.len() + 1000 + 8, "{}", x.text.len());
    // All parts: at most max_inflated, then the rest aren't decoded.
    let parts: String = (0..10)
        .map(|_| format!("--b\nContent-Transfer-Encoding: base64\n\n{}\n", b64(&big)))
        .collect();
    let many = format!("Content-Type: multipart/mixed; boundary=b\n\n{parts}--b--\n");
    let limits = Limits {
        max_inflated: 10_000,
        ..Limits::default()
    };
    let x = text(many.as_bytes(), limits);
    assert!(x.truncated);
    assert!(x.text.len() <= many.len() + 10_000 + 64, "{}", x.text.len());
    let x = text(many.as_bytes(), Limits::default());
    assert!(!x.truncated);
    assert!(x.text.len() >= many.len() + 40_000);
    // The text limit holds.
    let limits = Limits {
        max_text: 100,
        ..Limits::default()
    };
    let x = text(many.as_bytes(), limits);
    assert!(x.truncated && x.text.len() <= 100);
    // Messages in messages: decoded only so deep, and said so.
    let mut m = format!("SSN {SSN}");
    for _ in 0..MAX_DEPTH + 1 {
        m = format!(
            "Content-Transfer-Encoding: base64\n\n{}\n",
            b64(m.as_bytes())
        );
    }
    let x = text(m.as_bytes(), Limits::default());
    assert!(x.truncated);
    assert!(!String::from_utf8_lossy(&x.text).contains(SSN));
    // Too many boundaries: said so.
    let header: String = (0..MAX_BOUNDARIES + 1)
        .map(|i| format!(" boundary=b{i};"))
        .collect();
    let lots = format!(
        "Content-Type: multipart/mixed;{header}\nContent-Transfer-Encoding: base64\n\nAAAA\n"
    );
    assert!(text(lots.as_bytes(), Limits::default()).truncated);
    assert!(
        boundaries_in(format!(" boundary=\"{}\"", "x".repeat(MAX_BOUNDARY + 1)).as_bytes())
            .is_empty()
    );
    assert_eq!(
        boundaries_in(format!(" boundary=\"{}\"", "x".repeat(MAX_BOUNDARY)).as_bytes()).len(),
        1
    );
}

#[test]
fn hostile_messages_stay_linear() {
    let budget = Duration::from_secs(if cfg!(debug_assertions) { 4 } else { 1 });
    let n = 1 << 18;
    let cte = "Content-Transfer-Encoding: base64\n";
    // Encoded headers everywhere, with no body.
    let headers = cte.repeat(n);
    // Many boundaries, then many lines that look like delimiters.
    let mut delims: String = (0..MAX_BOUNDARIES)
        .map(|i| format!(" boundary=b{i};"))
        .collect();
    delims = format!("Content-Type: multipart/mixed;{delims}\n\n");
    delims.push_str(&"--b1x\n".repeat(n));
    // Parts everywhere, each tiny.
    let parts = format!(
        "Content-Type: multipart/mixed; boundary=b\n\n{}",
        format!("--b\n{cte}\nQUJD\n").repeat(n / 4)
    );
    // Encoded words everywhere.
    let words = format!("Subject: {}\n\nx", "=?a?B?QUJD?= ".repeat(n / 4));
    // A message in a message, as deep as allowed, many times over.
    let inner = format!("{cte}\n{}\n", b64(cte.repeat(1000).as_bytes()));
    let nested = format!(
        "Content-Type: multipart/mixed; boundary=b\n\n{}",
        format!("--b\n{cte}\n{}\n", b64(inner.as_bytes())).repeat(200)
    );
    for b in [headers, delims, parts, words, nested] {
        let t = Instant::now();
        let x = text(b.as_bytes(), Limits::default());
        assert!(t.elapsed() < budget, "{:?}", t.elapsed());
        assert!(
            x.text.len() <= 4 * b.len() + 64,
            "{} {}",
            x.text.len(),
            b.len()
        );
    }
}

#[test]
fn cut_or_damaged_messages_never_panic() {
    let doc = docx(&para("<w:p><w:r><w:t>x</w:t></w:r></w:p>"));
    let msg = format!(
        "Subject: =?utf-8?B?U1NO?= =?utf-8?Q?_x=3?=\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
         --b\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\na=3Db=\r\n=4\r\n--b\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--b--\r\n",
        b64(&doc)
    );
    let b = msg.as_bytes();
    for n in 0..b.len() {
        let _ = text(&b[..n], Limits::default());
    }
    // A fixed-seed fuzz of bytes from the message's alphabet.
    let mut seed = 0x2545_F491_4F6C_DD1Du64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let alphabet =
        b"=?-\r\n:; \tbBqQ\"Content-Transfer-Encoding: base64quoted-printableboundary=b--From ";
    for _ in 0..2000 {
        let len = (next() % 300) as usize;
        let f: Vec<u8> = (0..len)
            .map(|_| alphabet[(next() % alphabet.len() as u64) as usize])
            .collect();
        let _ = text(&f, Limits::default());
    }
}

#[test]
fn delimiters_are_known_boundaries_only() {
    let known: HashSet<Vec<u8>> = [b"b".to_vec(), b"x--".to_vec()].into();
    for line in [
        &b"--b"[..],
        b"--b--",
        b"--b \t",
        b"--b-- ",
        b"--x--",
        b"--x----",
    ] {
        assert!(
            is_delimiter(line, &known),
            "{}",
            String::from_utf8_lossy(line)
        );
    }
    for line in [&b"--bb"[..], b"-b", b"b", b"--", b"----", b" --b", b"--c--"] {
        assert!(
            !is_delimiter(line, &known),
            "{}",
            String::from_utf8_lossy(line)
        );
    }
}
