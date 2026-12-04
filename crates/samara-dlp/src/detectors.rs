// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Built-in classifiers.
//!
//! Each is a regex plus, where the format alone would match too much, a
//! checksum or a keyword that must come just before the value (written into
//! the regex; the value itself is the `v` group). Patterns are compiled by
//! the `regex` crate, which matches in time linear in the input.

use std::sync::LazyLock;

use regex::bytes::Regex;

use crate::Category;

/// A built-in classifier.
pub struct Detector {
    pub id: &'static str,
    pub name: &'static str,
    pub category: Category,
    pub(crate) regex: &'static LazyLock<Regex>,
    /// Checks the value (the `v` group, else the whole match).
    pub(crate) validate: fn(&[u8]) -> bool,
}

impl std::fmt::Debug for Detector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.id)
    }
}

fn always(_: &[u8]) -> bool {
    true
}

macro_rules! re {
    ($name:ident, $pat:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($pat).expect("valid regex"));
    };
}

// Up to a few separators between a keyword and its value ("MRN: ", "DOB -").
macro_rules! kw {
    ($k:literal) => {
        concat!(r"(?i:\b(?:", $k, r"))[\s:#=\-.]{0,4}")
    };
}

// --- PHI / PII ---
re!(US_SSN, r"\b(?P<v>\d{3}-\d{2}-\d{4}|\d{3} \d{2} \d{4})\b");
re!(
    US_SSN_BARE,
    concat!(
        kw!(r"ssn|social security(?: number| no\.?| #)?"),
        r"(?P<v>\d{9})\b"
    )
);
re!(
    US_ITIN,
    r"\b(?P<v>9\d{2}-(?:5\d|6[0-5]|7\d|8[0-8]|9[0-2]|9[4-9])-\d{4})\b"
);
re!(
    MEDICARE_MBI,
    r"\b(?P<v>[1-9][AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d-?[AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d-?[AC-HJKMNP-RT-Y]{2}\d{2})\b"
);
re!(
    NPI,
    concat!(kw!(r"npi(?: number| no\.?| #)?"), r"(?P<v>[12]\d{9})\b")
);
re!(
    MRN,
    concat!(
        kw!(r"mrn|medical record(?: number| no\.?| #)?|patient id"),
        r"(?P<v>[A-Za-z0-9][A-Za-z0-9-]{4,})"
    )
);
re!(
    DATE_OF_BIRTH,
    concat!(
        kw!(r"dob|d\.o\.b\.?|date of birth|birth ?date"),
        r"(?P<v>\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}|\d{4}-\d{2}-\d{2}|(?i:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.? \d{1,2},? \d{4})"
    )
);
re!(
    ICD10,
    concat!(
        kw!(r"icd-?10(?:-cm)?|icd|diagnosis(?: code)?|dx(?: code)?"),
        r"(?P<v>[A-TV-Z]\d[0-9A-Z](?:\.[0-9A-Z]{1,4})?)\b"
    )
);
re!(
    US_PASSPORT,
    concat!(
        kw!(r"passport(?: number| no\.?| #)?"),
        r"(?P<v>[A-Z]?\d{8,9})\b"
    )
);
re!(
    EMAIL,
    r"\b(?P<v>[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b"
);

// --- Financial ---
re!(
    CREDIT_CARD,
    r"\b(?P<v>\d{4}(?:[ -]?\d{4}){2}[ -]?\d{1,7}|\d{4}[ -]?\d{6}[ -]?\d{5})\b"
);
re!(
    IBAN,
    r"\b(?P<v>[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?)\b"
);
re!(
    ABA_ROUTING,
    concat!(
        kw!(r"routing(?: number| no\.?| #)?|aba(?: number| no\.?| #)?|rtn"),
        r"(?P<v>\d{9})\b"
    )
);
re!(
    BANK_ACCOUNT,
    concat!(
        kw!(r"(?:bank )?(?:account|acct)(?: number| no\.?| #)?"),
        r"(?P<v>\d{6,17})\b"
    )
);

// --- Secrets ---
re!(AWS_ACCESS_KEY, r"\b(?P<v>(?:AKIA|ASIA)[0-9A-Z]{16})\b");
re!(
    AWS_SECRET_KEY,
    r#"(?i:aws.{0,20}secret.{0,20}?)[\s:="']{1,5}(?P<v>[A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+]|$)"#
);
re!(
    PRIVATE_KEY,
    // The whole block to its END line; without one, the rest of the line
    // (a key in one line of JSON or an .env file).
    r"(?P<v>-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----(?:(?s:.*?)-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|[^\r\n]*))"
);
re!(
    GITHUB_TOKEN,
    r"\b(?P<v>gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b"
);
re!(
    GITLAB_TOKEN,
    r"\b(?P<v>glpat-[A-Za-z0-9_-]{20})(?:[^A-Za-z0-9_-]|$)"
);
re!(SLACK_TOKEN, r"\b(?P<v>xox[abposr]-[A-Za-z0-9-]{10,})");
re!(
    SLACK_WEBHOOK,
    r"(?P<v>https://hooks\.slack\.com/services/T[A-Z0-9]{6,12}/B[A-Z0-9]{6,12}/[A-Za-z0-9]{24})"
);
re!(
    GOOGLE_API_KEY,
    r"\b(?P<v>AIza[0-9A-Za-z_-]{35})(?:[^0-9A-Za-z_-]|$)"
);
re!(STRIPE_KEY, r"\b(?P<v>(?:sk|rk)_live_[0-9A-Za-z]{24,})");
re!(
    JWT,
    r"\b(?P<v>eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
);
re!(AZURE_STORAGE_KEY, r"AccountKey=(?P<v>[A-Za-z0-9+/]{86}==)");
re!(
    PASSWORD_ASSIGNMENT,
    // The value runs to its closing quote, or to the end of the line (a
    // passphrase can have spaces): masking too much is safe, too little
    // shows part of it.
    r#"(?i:\b(?:password|passwd|pwd|passphrase)\b)["']?\s*[:=]\s*(?P<v>"[^"\r\n]*"|'[^'\r\n]*'|["'][^\r\n]*|[^\s"'][^\r\n]*)"#
);
re!(
    CREDENTIAL_URL,
    r"(?i:\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?|ftp|sftp)://)[^\s:/@]+:(?P<v>[^\s@]+)@"
);

/// All built-in classifiers, addressable by id from policy rules.
pub static DETECTORS: &[Detector] = &[
    // PHI / PII
    Detector {
        id: "us_ssn",
        name: "US Social Security number",
        category: Category::PhiPii,
        regex: &US_SSN,
        validate: ssn_valid,
    },
    Detector {
        id: "us_ssn_bare",
        name: "US Social Security number, undashed, after \"SSN\"",
        category: Category::PhiPii,
        regex: &US_SSN_BARE,
        validate: ssn_valid,
    },
    Detector {
        id: "us_itin",
        name: "US Individual Taxpayer Identification number",
        category: Category::PhiPii,
        regex: &US_ITIN,
        validate: always,
    },
    Detector {
        id: "medicare_mbi",
        name: "Medicare Beneficiary Identifier",
        category: Category::PhiPii,
        regex: &MEDICARE_MBI,
        validate: always,
    },
    Detector {
        id: "npi",
        name: "National Provider Identifier, after \"NPI\"",
        category: Category::PhiPii,
        regex: &NPI,
        validate: npi_valid,
    },
    Detector {
        id: "medical_record_number",
        name: "Medical record number, after \"MRN\"",
        category: Category::PhiPii,
        regex: &MRN,
        validate: has_digit,
    },
    Detector {
        id: "date_of_birth",
        name: "Date of birth, after \"DOB\"",
        category: Category::PhiPii,
        regex: &DATE_OF_BIRTH,
        validate: always,
    },
    Detector {
        id: "icd10_code",
        name: "ICD-10 diagnosis code, after \"diagnosis\"",
        category: Category::PhiPii,
        regex: &ICD10,
        validate: always,
    },
    Detector {
        id: "us_passport",
        name: "Passport number, after \"passport\"",
        category: Category::PhiPii,
        regex: &US_PASSPORT,
        validate: always,
    },
    Detector {
        id: "email_address",
        name: "Email address",
        category: Category::PhiPii,
        regex: &EMAIL,
        validate: always,
    },
    // Financial
    Detector {
        id: "credit_card",
        name: "Payment card number (Luhn-checked)",
        category: Category::Financial,
        regex: &CREDIT_CARD,
        validate: luhn_valid,
    },
    Detector {
        id: "iban",
        name: "International bank account number (checksum)",
        category: Category::Financial,
        regex: &IBAN,
        validate: iban_valid,
    },
    Detector {
        id: "aba_routing",
        name: "US bank routing number, after \"routing\" (checksum)",
        category: Category::Financial,
        regex: &ABA_ROUTING,
        validate: aba_valid,
    },
    Detector {
        id: "bank_account",
        name: "Bank account number, after \"account\"",
        category: Category::Financial,
        regex: &BANK_ACCOUNT,
        validate: always,
    },
    // Secrets
    Detector {
        id: "aws_access_key",
        name: "AWS access key ID",
        category: Category::Secrets,
        regex: &AWS_ACCESS_KEY,
        validate: always,
    },
    Detector {
        id: "aws_secret_key",
        name: "AWS secret access key",
        category: Category::Secrets,
        regex: &AWS_SECRET_KEY,
        validate: always,
    },
    Detector {
        id: "private_key",
        name: "Private key (PEM or PGP)",
        category: Category::Secrets,
        regex: &PRIVATE_KEY,
        validate: always,
    },
    Detector {
        id: "github_token",
        name: "GitHub token",
        category: Category::Secrets,
        regex: &GITHUB_TOKEN,
        validate: always,
    },
    Detector {
        id: "gitlab_token",
        name: "GitLab personal access token",
        category: Category::Secrets,
        regex: &GITLAB_TOKEN,
        validate: always,
    },
    Detector {
        id: "slack_token",
        name: "Slack token",
        category: Category::Secrets,
        regex: &SLACK_TOKEN,
        validate: always,
    },
    Detector {
        id: "slack_webhook",
        name: "Slack incoming webhook URL",
        category: Category::Secrets,
        regex: &SLACK_WEBHOOK,
        validate: always,
    },
    Detector {
        id: "google_api_key",
        name: "Google API key",
        category: Category::Secrets,
        regex: &GOOGLE_API_KEY,
        validate: always,
    },
    Detector {
        id: "stripe_key",
        name: "Stripe live secret key",
        category: Category::Secrets,
        regex: &STRIPE_KEY,
        validate: always,
    },
    Detector {
        id: "jwt",
        name: "JSON Web Token",
        category: Category::Secrets,
        regex: &JWT,
        validate: always,
    },
    Detector {
        id: "azure_storage_key",
        name: "Azure storage account key",
        category: Category::Secrets,
        regex: &AZURE_STORAGE_KEY,
        validate: always,
    },
    Detector {
        id: "password_assignment",
        name: "Password in text (\"password = ...\")",
        category: Category::Secrets,
        regex: &PASSWORD_ASSIGNMENT,
        validate: password_long_enough,
    },
    Detector {
        id: "credential_url",
        name: "Password in a database or service URL",
        category: Category::Secrets,
        regex: &CREDENTIAL_URL,
        validate: always,
    },
];

/// A built-in classifier by id.
pub fn detector(id: &str) -> Option<&'static Detector> {
    DETECTORS.iter().find(|d| d.id == id)
}

fn digits(raw: &[u8]) -> Vec<u32> {
    raw.iter()
        .filter(|b| b.is_ascii_digit())
        .map(|b| u32::from(b - b'0'))
        .collect()
}

/// At least 4 characters besides quotes and spaces ("password: x" is
/// usually a form label, not a password).
fn password_long_enough(raw: &[u8]) -> bool {
    raw.iter()
        .filter(|b| !matches!(b, b'"' | b'\'') && !b.is_ascii_whitespace())
        .count()
        >= 4
}

fn has_digit(raw: &[u8]) -> bool {
    raw.iter().any(u8::is_ascii_digit)
}

fn luhn(digits: &[u32]) -> bool {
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

fn luhn_valid(raw: &[u8]) -> bool {
    let d = digits(raw);
    // One kind of separator, used consistently or not at all.
    let seps: Vec<u8> = raw
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_digit())
        .collect();
    let consistent = seps.windows(2).all(|w| w[0] == w[1]);
    (13..=19).contains(&d.len()) && consistent && luhn(&d) && d.iter().any(|&x| x != d[0])
}

fn ssn_valid(raw: &[u8]) -> bool {
    let d = digits(raw);
    if d.len() != 9 {
        return false;
    }
    let area = d[0] * 100 + d[1] * 10 + d[2];
    let group = d[3] * 10 + d[4];
    let serial = d[5] * 1000 + d[6] * 100 + d[7] * 10 + d[8];
    area != 0 && area != 666 && area < 900 && group != 0 && serial != 0
}

/// NPIs are Luhn-checked with the prefix 80840 (ISO 7812 health card).
fn npi_valid(raw: &[u8]) -> bool {
    let d = digits(raw);
    if d.len() != 10 {
        return false;
    }
    let mut full = vec![8, 0, 8, 4, 0];
    full.extend(d);
    luhn(&full)
}

/// ISO 13616 mod-97 check.
fn iban_valid(raw: &[u8]) -> bool {
    let s: Vec<u8> = raw.iter().copied().filter(|b| *b != b' ').collect();
    if !(15..=34).contains(&s.len()) {
        return false;
    }
    let rearranged = s[4..].iter().chain(&s[..4]);
    let mut rem: u32 = 0;
    for &b in rearranged {
        let v = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'A'..=b'Z' => u32::from(b - b'A') + 10,
            _ => return false,
        };
        rem = if v >= 10 {
            (rem * 100 + v) % 97
        } else {
            (rem * 10 + v) % 97
        };
    }
    rem == 1
}

/// ABA checksum: 3·(d1+d4+d7) + 7·(d2+d5+d8) + (d3+d6+d9) ≡ 0 (mod 10).
fn aba_valid(raw: &[u8]) -> bool {
    let d = digits(raw);
    d.len() == 9
        && d.iter().any(|&x| x != 0)
        && (3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8]))
            .is_multiple_of(10)
}
