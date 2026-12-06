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
    assert!(t.contains("X-Note: caf\u{FFFD} au lait and two\n"), "{t:?}");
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
    // Multiparts nested too deep: said so.
    let mut deep = String::new();
    for i in 0..MAX_NESTING + 1 {
        deep.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=b{i}\n\n--b{i}\n"
        ));
    }
    deep.push_str("Content-Transfer-Encoding: base64\n\nAAAA\n");
    assert!(text(deep.as_bytes(), Limits::default()).truncated);
    let at = deep
        .find(&format!(
            "Content-Type: multipart/mixed; boundary=b{MAX_NESTING}"
        ))
        .unwrap();
    assert!(!text(&deep.as_bytes()[..at], Limits::default()).truncated);
}

#[test]
fn hostile_messages_stay_linear() {
    // Generous, for debug builds on a loaded machine: at this size a
    // quadratic case takes minutes.
    let budget = Duration::from_secs(if cfg!(debug_assertions) { 15 } else { 2 });
    let n = 1 << 17;
    let cte = "Content-Transfer-Encoding: base64\n";
    // Encoded headers everywhere, with no body.
    let headers = cte.repeat(n);
    // Multiparts nested as deep as they go, with long boundaries, then
    // many lines that nearly delimit them.
    let long = "b".repeat(MAX_BOUNDARY - 3);
    let mut delims = String::new();
    for i in 0..MAX_NESTING {
        delims.push_str(&format!(
            "Content-Type: multipart/mixed; boundary={long}{i:02}\n\n--{long}{i:02}\n"
        ));
    }
    delims.push_str(&format!("--{long}x\n").repeat(n / 8));
    // Encoded parts each ended by a line only starting with the boundary,
    // so each would be read on to the end.
    let prefixes = format!(
        "Content-Type: multipart/mixed; boundary=b\n\n{}",
        format!("--bx\n{cte}\nQUJD\n").repeat(n / 4)
    );
    // Encoding headers in a body, not read as headers.
    let unread = format!("Subject: x\n\n{}", format!("{cte}\nQUJD\n").repeat(n / 4));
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
        format!("--b\n{cte}\n{}\n", b64(inner.as_bytes())).repeat(50)
    );
    // Encoded words never ended, on one line.
    let open_words = format!("Subject: {}\n\nx", "=?a?B?QUJD ".repeat(n / 4));
    // Parameters in many RFC 2231 pieces, in every order.
    let pieces: String = (0..n / 8)
        .map(|i| {
            format!(
                "; boundary*{}=b; filename*{}*=%41",
                (i * 7919) % 10_000,
                i % 10_000
            )
        })
        .collect();
    let pieces = format!("Content-Type: multipart/mixed{pieces}\n\n--b\n{cte}\nQUJD\n");
    // Attached messages that say they are encoded, each inside the last.
    let messages = format!(
        "{}\nQUJD\n",
        format!("Content-Type: message/rfc822\n{cte}\n").repeat(n / 8)
    );
    for b in [
        headers, delims, parts, words, nested, prefixes, unread, open_words, pieces, messages,
    ] {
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
fn delimiters_belong_to_open_multiparts() {
    let stack = [vec![b"A".to_vec()], vec![b"AB".to_vec()]];
    let d = |l: &[u8]| delimiter(l, &stack);
    // The innermost first; exact, with spaces after, or only a prefix.
    assert_eq!(d(b"--AB"), Some((1, false, true)));
    assert_eq!(d(b"--AB \t"), Some((1, false, true)));
    assert_eq!(d(b"--AB--"), Some((1, true, true)));
    assert_eq!(d(b"--AB-- "), Some((1, true, true)));
    assert_eq!(d(b"--ABx"), Some((1, false, false)));
    assert_eq!(d(b"--AB--x"), Some((1, true, false)));
    assert_eq!(d(b"--A"), Some((0, false, true)));
    assert_eq!(d(b"--Ax"), Some((0, false, false)));
    assert_eq!(d(b"--A--"), Some((0, true, true)));
    for l in [&b"-A"[..], b"A", b"--", b"----", b" --A", b"--a", b"--B"] {
        assert_eq!(d(l), None, "{}", String::from_utf8_lossy(l));
    }
    assert_eq!(delimiter(b"--A", &[]), None);
    // An exact delimiter at any level comes before a prefix inside it.
    let nested = [vec![b"AB".to_vec()], vec![b"A".to_vec()]];
    assert_eq!(delimiter(b"--AB", &nested), Some((0, false, true)));
    assert_eq!(delimiter(b"--AB--", &nested), Some((0, true, true)));
    assert_eq!(delimiter(b"--A", &nested), Some((1, false, true)));
    assert_eq!(delimiter(b"--ABx", &nested), Some((1, false, false)));
    // Another reading of a boundary delimits, but not for every client.
    let two = [vec![b"A".to_vec(), b"X".to_vec()]];
    assert_eq!(delimiter(b"--A", &two), Some((0, false, true)));
    assert_eq!(delimiter(b"--X", &two), Some((0, false, false)));
    assert_eq!(delimiter(b"--X--", &two), Some((0, true, false)));
}

#[test]
fn content_types_and_encodings_are_read_as_clients_read_them() {
    let ct = |v: &str| {
        let (k, b) = content_type(v.as_bytes());
        (
            String::from_utf8(k).unwrap(),
            b.first().map(|b| String::from_utf8(b.clone()).unwrap()),
        )
    };
    assert_eq!(
        ct(" Multipart/Mixed; boundary=abc"),
        ("multipart/mixed".into(), Some("abc".into()))
    );
    assert_eq!(
        ct("multipart/mixed; charset=x; BOUNDARY = \"a;b c\" ; x=y"),
        ("multipart/mixed".into(), Some("a;b c".into()))
    );
    assert_eq!(
        ct(r#"multipart/mixed; boundary="a\"b""#).1,
        Some("a\"b".into())
    );
    assert_eq!(
        ct("multipart/mixed; x=\"boundary=no\"; boundary=yes").1,
        Some("yes".into())
    );
    assert_eq!(
        ct("multipart/mixed; boundary=first; boundary=second").1,
        Some("first".into())
    );
    assert_eq!(ct("multipart/mixed; ;; boundary=b").1, Some("b".into()));
    assert_eq!(ct("multipart/mixed; boundary").1, None);
    assert_eq!(ct("multipart/mixed; boundary=\"\"").1, None);
    assert_eq!(ct("text/plain"), ("text/plain".into(), None));
    assert_eq!(
        ct(&format!(
            "multipart/mixed; boundary={}",
            "x".repeat(MAX_BOUNDARY)
        ))
        .1
        .map(|b| b.len()),
        Some(MAX_BOUNDARY)
    );
    assert_eq!(
        ct(&format!(
            "multipart/mixed; boundary={}",
            "x".repeat(MAX_BOUNDARY + 1)
        ))
        .1,
        None
    );
    // RFC 2231: extended, continued, and preferred to the plain form, as
    // Thunderbird reads them; the plain one is kept as another reading.
    let all_of = |v: &str| content_type(v.as_bytes()).1;
    assert_eq!(
        all_of("multipart/mixed; boundary*=us-ascii'en'A%42"),
        [b"AB"]
    );
    assert_eq!(
        all_of("multipart/mixed; boundary*0=A; boundary*1*=%42"),
        [b"AB"]
    );
    assert_eq!(
        all_of("multipart/mixed; boundary=X; boundary*=us-ascii''A"),
        [b"A".to_vec(), b"X".to_vec()]
    );
    assert_eq!(all_of("multipart/mixed; boundary=A; boundary*=''A"), [b"A"]);
    // Continuations run on in order, from 0, the first of each counting.
    assert_eq!(
        all_of("multipart/mixed; boundary*1=B; boundary*0=A; boundary*0=Z; boundary*3=D"),
        [b"AB"]
    );
    assert_eq!(all_of("multipart/mixed; boundary*1=B; boundary=P"), [b"P"]);
    let named = |v: &str| {
        let (_, list) = params(v.as_bytes());
        param(&list, b"filename")
            .0
            .map(|v| String::from_utf8_lossy(&v).into_owned())
    };
    assert_eq!(
        named("attachment; filename*0=\"SSN 123-45\"; filename*1=\"-6789.txt\"").as_deref(),
        Some("SSN 123-45-6789.txt")
    );
    assert_eq!(
        named("attachment; filename*=utf-8''a%20b%zz%4").as_deref(),
        Some("a b%zz%4")
    );
    assert_eq!(named("attachment; filename*=a%41").as_deref(), Some("aA"));
    assert_eq!(named("attachment; name=x").as_deref(), None);
    for v in [
        "base64",
        " BASE64 ",
        "base64;",
        "base64,7bit",
        "base64 (x)",
        "base64(x)",
        "\"base64\"",
    ] {
        assert_eq!(encoding_of(v.as_bytes()), Encoding::Base64, "{v}");
    }
    assert_eq!(
        encoding_of(b"Quoted-Printable; x"),
        Encoding::QuotedPrintable
    );
    for v in ["7bit", "base6", "base64x", "", "x-uuencode"] {
        assert_eq!(encoding_of(v.as_bytes()), Encoding::None, "{v}");
    }
}

/// The bypasses the security review found: each read as a client shows it.
#[test]
fn messages_are_read_as_their_structure_says() {
    let b64ssn = "U1NOIDEyMy00NS02Nzg5"; // "SSN 123-45-6789"
    let qpssn = "SSN =31=32=33-=34=35-=36=37=38=39";
    let found = |m: &str| all(m.as_bytes()).contains("SSN 123-45-6789");
    // An attached message (7bit): its own headers and parts.
    assert!(found(&format!(
        "Content-Type: multipart/mixed; boundary=A\n\n--A\nContent-Type: message/rfc822\n\n\
         Subject: x\nContent-Type: text/plain\nContent-Transfer-Encoding: base64\n\n{b64ssn}\n--A--\n"
    )));
    assert!(found(&format!(
        "Content-Type: message/rfc822\n\nContent-Type: multipart/mixed; boundary=B\n\n\
         --B\nContent-Transfer-Encoding: base64\n\n{b64ssn}\n--B--\n"
    )));
    // A boundary that isn't a multipart's ends nothing.
    assert!(found(&format!(
        "Content-Type: text/plain; boundary=zz\nContent-Transfer-Encoding: quoted-printable\n\n\
         hello\n--zz\n{qpssn}\n"
    )));
    assert!(found(&format!(
        "Subject: re boundary=zz\nContent-Transfer-Encoding: quoted-printable\n\nhello\n--zz\n{qpssn}\n"
    )));
    // Nor does a closed multipart's.
    assert!(found(&format!(
        "Content-Type: multipart/mixed; boundary=A\n\n--A\nContent-Type: multipart/alternative; boundary=I\n\n\
         --I\n\nx\n--I--\n--A\nContent-Transfer-Encoding: quoted-printable\n\nhello\n--I\n{qpssn}\n--A--\n"
    )));
    // An outer boundary ends the inner multipart too.
    let outer = format!(
        "Content-Type: multipart/mixed; boundary=A\n\n--A\nContent-Type: multipart/alternative; boundary=I\n\n\
         --I\n\nx\n--A\nContent-Transfer-Encoding: base64\n\n{b64ssn}\n--A--\n"
    );
    assert!(found(&outer));
    // Anything after the encoding's name, or a second header after it.
    for cte in [
        "base64;",
        "base64 (x)",
        "base64\nContent-Transfer-Encoding: 7bit",
    ] {
        assert!(
            found(&format!("Content-Transfer-Encoding: {cte}\n\n{b64ssn}\n")),
            "{cte}"
        );
    }
    assert!(found(&format!(
        "Content-Transfer-Encoding: 7bit\nContent-Transfer-Encoding: base64\n\n{b64ssn}\n"
    )));
    // A line only starting with the boundary: a new part, as Thunderbird
    // reads it...
    assert!(found(&format!(
        "Content-Type: multipart/mixed; boundary=A\n\n--A\nContent-Type: text/plain\n\nhi\n\
         --Ax\nContent-Transfer-Encoding: base64\n\n{b64ssn}\n--A--\n"
    )));
    // ...and not one, as clients matching exactly read it.
    assert!(found(&format!(
        "Content-Type: multipart/mixed; boundary=A\n\n--A\nContent-Transfer-Encoding: quoted-printable\n\n\
         hello\n--Ax\n{qpssn}\n--A--\n"
    )));
    // The same, where only reading the structure finds it (a signature
    // line, `-- `, before the value ends what the fallback decodes).
    let signed = format!("hello\n-- \n{qpssn}");
    assert!(found(&format!(
        "Content-Type: multipart/mixed; boundary=A\n\n--A\nContent-Type: message/rfc822\n\n\
         Subject: x\nContent-Transfer-Encoding: quoted-printable\n\n{signed}\n--A--\n"
    )));
    assert!(found(&format!(
        "Content-Type: multipart/mixed; boundary=A\n\n--A\nContent-Type: multipart/alternative; boundary=I\n\n\
         --I\n\nx\n--A\nContent-Transfer-Encoding: quoted-printable\n\nhello\n--I\n{signed}\n--A--\n"
    )));
    // A multipart that says it is encoded: its parts are read as parts,
    // as clients read them (only a leaf's encoding counts).
    assert!(found(&format!(
        "Content-Type: multipart/mixed; boundary=A\n\n--A\n\
         Content-Type: multipart/alternative; boundary=I\nContent-Transfer-Encoding: base64\n\n\
         --I\nContent-Transfer-Encoding: quoted-printable\n\n{signed}\n--I--\n--A--\n"
    )));
    // An attached message that says it is encoded: read both ways.
    assert!(found(&format!(
        "Content-Type: multipart/mixed; boundary=A\n\n--A\nContent-Type: message/rfc822\n\
         Content-Transfer-Encoding: base64\n\n{}\n--A--\n",
        b64(
            format!("Subject: x\nContent-Transfer-Encoding: quoted-printable\n\n{signed}\n")
                .as_bytes()
        )
    )));
    // Boundaries in their RFC 2231 form, preferred as Thunderbird prefers
    // them, and the plain one too.
    for ct in [
        "boundary*=us-ascii''A",
        "boundary*0=A",
        "boundary=X; boundary*=us-ascii''A",
    ] {
        assert!(
            found(&format!(
                "Content-Type: multipart/mixed; {ct}\n\n--A\n\
                 Content-Transfer-Encoding: quoted-printable\n\n{signed}\n--A--\n"
            )),
            "{ct}"
        );
    }
    assert!(found(&format!(
        "Content-Type: multipart/mixed; boundary=X; boundary*=us-ascii''A\n\n--A\n\
         Content-Transfer-Encoding: quoted-printable\n\nhello\n--X\n{qpssn}\n--A--\n"
    )));
    assert!(found(&format!(
        "Content-Type: multipart/mixed; boundary=X; boundary*=us-ascii''A\n\n--X\n\
         Content-Transfer-Encoding: quoted-printable\n\n{signed}\n--X--\n"
    )));
    // An inner boundary that starts the outer one: the outer's exact
    // delimiter closes the inner multipart, and `--A` is then text.
    assert!(found(&format!(
        "Content-Type: multipart/mixed; boundary=AB\n\n--AB\n\
         Content-Type: multipart/alternative; boundary=A\n\n--A\nContent-Type: text/plain\n\nx\n\
         --AB\nContent-Transfer-Encoding: quoted-printable\n\nhello\n--A\n{qpssn}\n--AB--\n"
    )));
    // Encoding headers as Thunderbird finds them: space before the colon,
    // a comma after the name, folded more than once.
    for cte in [
        "Content-Transfer-Encoding : base64",
        "Content-Transfer-Encoding\t: base64",
        "Content-Transfer-Encoding: base64,7bit",
        "Content-Transfer-Encoding:\n \n base64",
        "Content-Transfer-Encoding:\n\t\n \n base64",
    ] {
        assert!(
            found(&format!("Subject: x\n{cte}\n\n{b64ssn}\n")),
            "{cte:?}"
        );
        assert!(
            found(&format!(
                "Content-Type: multipart/mixed; boundary=A\n\n--A\n{cte}\n\n{b64ssn}\n--A--\n"
            )),
            "{cte:?}"
        );
        // Where only the fallback finds it.
        assert!(found(&format!("Notes\n\n{cte}\n\n{b64ssn}\n")), "{cte:?}");
    }
    // Encoded words in place, with spaces in them, with long charsets.
    for h in [
        "Subject: SSN =?utf-8?Q?123?=-45-6789".to_string(),
        "Subject: SSN =?utf-8?Q?123?= =?utf-8?Q?-45?=-6789".to_string(),
        format!("Subject: =?utf-8?Q?{qpssn}?="),
        format!("Subject: =?utf-8*{}?B?{b64ssn}?=", "x".repeat(70)),
        format!("Subject: =?utf-8?B?{b64ssn}?=, more"),
    ] {
        assert!(found(&format!("{h}\n\nbody\n")), "{h}");
    }
    // Attachment names in their RFC 2231 form.
    for d in [
        "attachment; filename*0=\"SSN 123-45\"; filename*1=\"-6789.txt\"",
        "attachment; filename*=utf-8''SSN%20%31%32%33-%34%35-%36%37%38%39.txt",
    ] {
        assert!(
            found(&format!(
                "Content-Type: multipart/mixed; boundary=A\n\n--A\nContent-Disposition: {d}\n\nx\n--A--\n"
            )),
            "{d}"
        );
        assert!(found(&format!("Content-Disposition: {d}\n\nx\n")), "{d}");
    }
    assert!(found(
        "Content-Type: application/pdf; name*=utf-8''SSN%20123-45-%36789.pdf\n\nx\n"
    ));
    // An encoded part pasted into a text file.
    assert!(found(&format!(
        "Notes\n\nContent-Transfer-Encoding: base64\n\n{b64ssn}\n"
    )));
    assert!(found(&format!(
        "Notes\n\nContent-Transfer-Encoding: base64\nX: y\n\n{b64ssn}\n--end\n"
    )));
}
