// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Content inspection engine for Samara DLP.
//!
//! This crate is platform-independent and has no I/O: callers hand it bytes
//! (a file's contents) and get back findings. [`extract::text`] turns
//! documents (Office files, zips, UTF-16 text) into scannable text first.
//! That keeps it fast to test and easy to fuzz.
//!
//! What leaves the device is a [`Finding`] per classifier: how many matches,
//! and a few short, redacted samples. The raw value is never kept: a sample
//! shows the words around a match with the match (and any other match in
//! view) masked. See `docs/dlp.md`.

mod detectors;
pub mod extract;

use regex::bytes::{Regex, RegexBuilder};

pub use detectors::{DETECTORS, Detector, detector};

/// What kind of data a classifier finds, for compliance mapping: PHI/PII
/// (HIPAA), secrets (HIPAA and SOC 2), financial (SOC 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Category {
    PhiPii,
    Financial,
    Secrets,
    Custom,
}

impl Category {
    pub fn id(self) -> &'static str {
        match self {
            Category::PhiPii => "phi_pii",
            Category::Financial => "financial",
            Category::Secrets => "secrets",
            Category::Custom => "custom",
        }
    }
}

/// Samples kept per classifier.
pub const MAX_SAMPLES: usize = 3;
/// Characters of a sample, around the masked match.
pub const MAX_SAMPLE_CHARS: usize = 160;
/// Bytes of context taken on each side of a match (within its line).
const CONTEXT: usize = 40;

/// Limits on an organization's own classifiers, which come from policy.
pub const MAX_CUSTOM_PATTERN: usize = 512;
pub const MAX_CUSTOM: usize = 20;

/// Matches counted per classifier; past this, counting stops
/// ([`Finding::capped`]).
pub const MAX_MATCHES: u32 = 100_000;
/// Values kept for masking samples, across all classifiers. Past this the
/// masking of samples can't be guaranteed, so no samples are given.
pub const MAX_VALUES: usize = 100_000;

/// An organization's own classifier: a regular expression from policy.
#[derive(Debug, Clone)]
pub struct CustomDetector {
    id: String,
    name: String,
    secret: bool,
    regex: Regex,
}

impl CustomDetector {
    /// Compile a custom classifier. Patterns are bounded: at most
    /// [`MAX_CUSTOM_PATTERN`] bytes, a small compiled size, shallow nesting,
    /// and they must not match empty text (which would match everywhere).
    /// A `v` group, if present, marks the value to mask; else the match.
    /// A `secret` classifier's values are masked as secrets (length only).
    pub fn new(id: &str, name: &str, pattern: &str, secret: bool) -> Result<Self, String> {
        if id.is_empty()
            || id.len() > 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err("id must be 1-64 of a-z, 0-9 and _".into());
        }
        if detector(id).is_some() {
            return Err(format!("{id} is a built-in classifier"));
        }
        if pattern.is_empty() || pattern.len() > MAX_CUSTOM_PATTERN {
            return Err(format!("pattern must be 1-{MAX_CUSTOM_PATTERN} bytes"));
        }
        let regex = RegexBuilder::new(pattern)
            .size_limit(1 << 20)
            .dfa_size_limit(1 << 20)
            .nest_limit(32)
            .build()
            .map_err(|e| match e {
                regex::Error::CompiledTooBig(_) => {
                    "pattern is too complex (long repeats of \\w or . are large; try [A-Za-z0-9_]{n})"
                        .to_string()
                }
                _ => "pattern is not a valid regular expression".to_string(),
            })?;
        if regex.is_match(b"") {
            return Err("pattern matches empty text".into());
        }
        Ok(Self {
            id: id.into(),
            name: name.chars().take(100).collect(),
            secret,
            regex,
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn secret(&self) -> bool {
        self.secret
    }
}

/// What one classifier found in some text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub detector: String,
    pub category: Category,
    /// Matches, up to [`MAX_MATCHES`].
    pub count: u32,
    /// Counting stopped at [`MAX_MATCHES`]: there are at least that many.
    pub capped: bool,
    /// Up to [`MAX_SAMPLES`] redacted samples: the match in context, masked.
    /// Empty when the text has more than [`MAX_VALUES`] values in all.
    pub samples: Vec<String>,
}

/// A set of classifiers to scan with.
#[derive(Debug, Clone, Default)]
pub struct Engine {
    builtin: Vec<&'static Detector>,
    custom: Vec<CustomDetector>,
}

struct Classifier<'a> {
    id: &'a str,
    category: Category,
    secret: bool,
    /// Reported; else run only so its values are masked in samples.
    report: bool,
    regex: &'a Regex,
    validate: fn(&[u8]) -> bool,
}

impl Engine {
    /// Every built-in classifier.
    pub fn all() -> Self {
        Self {
            builtin: DETECTORS.iter().collect(),
            custom: vec![],
        }
    }

    /// The named built-ins (unknown ids are returned, not used) and custom
    /// classifiers (at most [`MAX_CUSTOM`]).
    pub fn new<'a>(
        builtin: impl IntoIterator<Item = &'a str>,
        mut custom: Vec<CustomDetector>,
    ) -> (Self, Vec<String>) {
        let mut unknown = vec![];
        let mut chosen: Vec<&'static Detector> = vec![];
        for id in builtin {
            match detector(id) {
                Some(d) if !chosen.iter().any(|c| c.id == d.id) => chosen.push(d),
                Some(_) => {}
                None => unknown.push(id.to_string()),
            }
        }
        custom.truncate(MAX_CUSTOM);
        (
            Self {
                builtin: chosen,
                custom,
            },
            unknown,
        )
    }

    pub fn is_empty(&self) -> bool {
        self.builtin.is_empty() && self.custom.is_empty()
    }

    /// The chosen classifiers, then every other built-in: those aren't
    /// reported, but their values are still masked in samples, so a policy
    /// that looks only for PHI can't show a key next to a match.
    fn classifiers(&self) -> impl Iterator<Item = Classifier<'_>> {
        let builtin = |d: &'static Detector, report| Classifier {
            id: d.id,
            category: d.category,
            secret: d.category == Category::Secrets,
            report,
            regex: d.regex,
            validate: d.validate,
        };
        let chosen = self.builtin.iter().map(move |d| builtin(d, true));
        let custom = self.custom.iter().map(|c| Classifier {
            id: &c.id,
            category: Category::Custom,
            secret: c.secret,
            report: true,
            regex: &c.regex,
            validate: |_| true,
        });
        let others = DETECTORS
            .iter()
            .filter(|d| !self.builtin.iter().any(|c| c.id == d.id))
            .map(move |d| builtin(d, false));
        chosen.chain(custom).chain(others)
    }

    /// Scan `text`: one [`Finding`] per classifier that matched, in
    /// classifier order.
    pub fn scan(&self, text: &[u8]) -> Vec<Finding> {
        struct Hits<'a> {
            id: &'a str,
            category: Category,
            count: u32,
            first: Vec<(usize, usize)>,
        }
        let mut hits: Vec<Hits> = vec![];
        // Every value found, to mask any that show up in another's sample.
        let mut spans: Vec<(usize, usize, bool)> = vec![];
        let mut too_many = false;
        for c in self.classifiers() {
            let mut h = Hits {
                id: c.id,
                category: c.category,
                count: 0,
                first: vec![],
            };
            for caps in c.regex.captures_iter(text) {
                let Some(m) = caps.name("v").or_else(|| caps.get(0)) else {
                    continue;
                };
                if m.is_empty() || !(c.validate)(m.as_bytes()) {
                    continue;
                }
                if spans.len() < MAX_VALUES {
                    spans.push((m.start(), m.end(), c.secret));
                } else {
                    too_many = true;
                }
                h.count += 1;
                if h.first.len() < MAX_SAMPLES {
                    h.first.push((m.start(), m.end()));
                }
                if h.count >= MAX_MATCHES {
                    break;
                }
            }
            if c.report && h.count > 0 {
                hits.push(h);
            }
        }
        let spans = merge(spans);
        hits.into_iter()
            .map(|h| Finding {
                detector: h.id.to_string(),
                category: h.category,
                count: h.count,
                capped: h.count >= MAX_MATCHES,
                samples: if too_many {
                    vec![]
                } else {
                    h.first
                        .iter()
                        .map(|&(s, e)| sample(text, s, e, &spans))
                        .collect()
                },
            })
            .collect()
    }
}

/// Found values as disjoint spans, sorted. Values that overlap (one value
/// matched by two classifiers, or two values sharing text) become one span,
/// masked as a secret if any of them is one, so a sample never shows part
/// of a secret under a weaker classifier's masking.
fn merge(mut spans: Vec<(usize, usize, bool)>) -> Vec<(usize, usize, bool)> {
    spans.sort_unstable();
    let mut out: Vec<(usize, usize, bool)> = Vec::with_capacity(spans.len());
    for (s, e, secret) in spans {
        match out.last_mut() {
            Some(last) if s < last.1 => {
                last.1 = last.1.max(e);
                last.2 |= secret;
            }
            _ => out.push((s, e, secret)),
        }
    }
    out
}

/// The match at `start..end` with up to [`CONTEXT`] bytes either side on
/// its line, every found value in view masked, made printable.
fn sample(text: &[u8], start: usize, end: usize, spans: &[(usize, usize, bool)]) -> String {
    let line_start = text[..start]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |i| i + 1);
    let line_end = text[end..]
        .iter()
        .position(|&b| b == b'\n')
        .map_or(text.len(), |i| end + i);
    let mut from = start.saturating_sub(CONTEXT).max(line_start);
    let mut to = (end + CONTEXT).min(line_end);
    // Widen to whole values, so none is cut and shown in part.
    for &(s, e, _) in spans {
        if s < from && e > from {
            from = s;
        }
        if s < to && e > to {
            to = e;
        }
    }
    let mut out: Vec<u8> = vec![];
    if from > line_start {
        out.extend("…".as_bytes());
    }
    let mut i = from;
    // Spans are disjoint and sorted, and none crosses `from` or `to`.
    for &(s, e, secret) in spans.iter().filter(|(s, e, _)| *e > from && *s < to) {
        out.extend(&text[i..s]);
        out.extend(mask(&text[s..e], secret).as_bytes());
        i = e;
    }
    if i < to {
        out.extend(&text[i..to]);
    }
    if to < line_end {
        out.extend("…".as_bytes());
    }
    let s = String::from_utf8_lossy(&out);
    let printable: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let printable = printable.split_whitespace().collect::<Vec<_>>().join(" ");
    samara_common::display_safe(&printable, MAX_SAMPLE_CHARS)
}

/// Mask a value as its category is masked in samples.
pub fn redact(raw: &[u8], category: Category) -> String {
    mask(raw, category == Category::Secrets)
}

/// Secrets show only their length: any part of a password or random key
/// helps guess it, and the classifier already names the kind. Otherwise
/// only ASCII punctuation and spaces are kept (the format, `***-**-6789`),
/// and the last 4 other characters when there are more than 8.
fn mask(raw: &[u8], secret: bool) -> String {
    let s = String::from_utf8_lossy(raw);
    if secret {
        return format!("[secret, {} chars]", s.chars().count());
    }
    let shown = |c: char| c.is_ascii_punctuation() || c == ' ';
    let total = s.chars().filter(|&c| !shown(c)).count();
    let keep = if total > 8 { 4 } else { 0 };
    let mut seen = 0;
    s.chars()
        .map(|c| {
            if shown(c) {
                c
            } else {
                seen += 1;
                if seen > total - keep { c } else { '*' }
            }
        })
        .collect()
}

#[cfg(test)]
mod tests;
