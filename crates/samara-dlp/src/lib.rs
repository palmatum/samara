// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Content inspection engine for Samara DLP.
//!
//! This crate is platform-independent and has no I/O: callers hand it bytes
//! (file contents, clipboard text, upload bodies) and get back matches. That
//! keeps it fast to test and easy to fuzz.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::bytes::Regex;

/// A single detector hit. `redacted` is safe to log or ship to the server;
/// the raw sensitive value is never stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub detector: &'static str,
    pub offset: usize,
    pub redacted: String,
}

/// A built-in detector: a regex pre-filter plus an optional validator to cut
/// false positives (e.g. Luhn for card numbers).
pub struct Detector {
    pub id: &'static str,
    pub description: &'static str,
    regex: &'static LazyLock<Regex>,
    validate: fn(&[u8]) -> bool,
}

fn always(_: &[u8]) -> bool {
    true
}

macro_rules! re {
    ($name:ident, $pat:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($pat).expect("valid regex"));
    };
}

re!(CREDIT_CARD, r"\b(?:\d[ -]?){12,18}\d\b");
re!(US_SSN, r"\b(\d{3})-(\d{2})-(\d{4})\b");
re!(AWS_ACCESS_KEY, r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b");
re!(
    PRIVATE_KEY,
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"
);

/// All built-in detectors, addressable by id from policy rules.
pub static DETECTORS: &[Detector] = &[
    Detector {
        id: "credit_card",
        description: "Payment card number (Luhn-validated)",
        regex: &CREDIT_CARD,
        validate: luhn_valid,
    },
    Detector {
        id: "us_ssn",
        description: "US Social Security Number",
        regex: &US_SSN,
        validate: ssn_valid,
    },
    Detector {
        id: "aws_access_key",
        description: "AWS access key id",
        regex: &AWS_ACCESS_KEY,
        validate: always,
    },
    Detector {
        id: "private_key",
        description: "PEM-encoded private key",
        regex: &PRIVATE_KEY,
        validate: always,
    },
];

pub fn detector(id: &str) -> Option<&'static Detector> {
    DETECTORS.iter().find(|d| d.id == id)
}

/// Scan `data` with the given detectors and return every validated match.
pub fn scan(data: &[u8], detectors: &[&Detector]) -> Vec<Match> {
    let mut out = Vec::new();
    for d in detectors {
        for m in d.regex.find_iter(data) {
            if (d.validate)(m.as_bytes()) {
                out.push(Match {
                    detector: d.id,
                    offset: m.start(),
                    redacted: redact(m.as_bytes()),
                });
            }
        }
    }
    out
}

/// Count matches per detector id.
pub fn summarize(matches: &[Match]) -> BTreeMap<&'static str, usize> {
    let mut counts = BTreeMap::new();
    for m in matches {
        *counts.entry(m.detector).or_insert(0) += 1;
    }
    counts
}

/// Keep at most the last 4 alphanumeric characters; mask the rest.
pub fn redact(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    let total = s.chars().filter(|c| c.is_ascii_alphanumeric()).count();
    let keep = if total > 8 { 4 } else { 0 };
    let mut seen = 0;
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                seen += 1;
                if seen > total - keep { c } else { '*' }
            } else {
                c
            }
        })
        .collect()
}

fn luhn_valid(raw: &[u8]) -> bool {
    let digits: Vec<u32> = raw
        .iter()
        .filter(|b| b.is_ascii_digit())
        .map(|b| u32::from(b - b'0'))
        .collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            if i % 2 == 1 {
                let x = d * 2;
                if x > 9 { x - 9 } else { x }
            } else {
                d
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

fn ssn_valid(raw: &[u8]) -> bool {
    let s = std::str::from_utf8(raw).unwrap_or_default();
    let mut parts = s.split('-');
    let (Some(a), Some(g), Some(n)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    a != "000" && a != "666" && !a.starts_with('9') && g != "00" && n != "0000"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<&'static Detector> {
        DETECTORS.iter().collect()
    }

    #[test]
    fn detects_valid_card_and_rejects_invalid() {
        let hits = scan(b"card 4111 1111 1111 1111 and 4111 1111 1111 1112", &all());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].detector, "credit_card");
        assert_eq!(hits[0].redacted, "**** **** **** 1111");
    }

    #[test]
    fn ssn_rules() {
        assert_eq!(scan(b"ssn 123-45-6789", &all()).len(), 1);
        assert!(scan(b"ssn 000-45-6789 666-12-3456", &all()).is_empty());
    }

    #[test]
    fn aws_and_private_key() {
        let data = b"AKIAIOSFODNN7EXAMPLE\n-----BEGIN RSA PRIVATE KEY-----";
        let counts = summarize(&scan(data, &all()));
        assert_eq!(counts.get("aws_access_key"), Some(&1));
        assert_eq!(counts.get("private_key"), Some(&1));
    }

    #[test]
    fn redaction_never_leaks_short_values() {
        assert_eq!(redact(b"12345678"), "********");
    }
}
