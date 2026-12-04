// SPDX-License-Identifier: AGPL-3.0-or-later
//! Data loss prevention on the server: checking an organization's DLP
//! policy (rules and its own classifiers) before agents get it, and
//! cleaning the findings agents report before they are stored and shown.
//!
//! Findings keep masked samples and full file paths: organizations host
//! the server themselves, and an investigator needs to know which file
//! held what (docs/dlp.md, boundary B8). Samples are masked by the agent;
//! alerts and notifications never carry them.
//!
//! Findings are self-reported like all telemetry (boundary B6): every
//! field is the agent's word, cleaned and bounded here.

use samara_proto::v1::{Action, DlpRule, DlpViolation, Policy, Severity};
use serde::{Deserialize, Serialize};

/// Channels a rule can name. Agents' reports of anything else are stored
/// as "other".
pub const CHANNELS: &[&str] = &[
    "usb",
    "cloud_sync",
    "browser_upload",
    "browser_paste",
    "email",
    "print",
];
/// Rules in one policy.
pub const MAX_RULES: usize = 64;
/// Longest rule or classifier name, in characters.
pub const MAX_NAME: usize = 100;
/// Longest path kept, in characters.
pub const MAX_RESOURCE: usize = 2048;
/// Longest process path or user kept.
pub const MAX_PROCESS: usize = 512;
/// Classifiers kept per finding.
pub const MAX_MATCHES: usize = 16;
/// Longest sample kept. Agents send at most 160 characters.
pub const MAX_SAMPLE: usize = 200;

pub(crate) fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A DLP rule as admins and baselines write it, with the action and
/// severity by name.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDoc {
    pub id: String,
    pub name: String,
    pub detectors: Vec<String>,
    #[serde(default = "one")]
    pub min_matches: u32,
    /// audit | alert | block
    pub action: String,
    /// info | low | medium | high | critical
    pub severity: String,
    #[serde(default)]
    pub channels: Vec<String>,
}

fn one() -> u32 {
    1
}

impl RuleDoc {
    pub fn from_rule(r: DlpRule) -> Self {
        Self {
            action: lower_suffix(r.action().as_str_name()),
            severity: lower_suffix(r.severity().as_str_name()),
            id: r.id,
            name: r.name,
            detectors: r.detectors,
            min_matches: r.min_matches,
            channels: r.channels,
        }
    }

    /// The rule, if its action and severity are known names. The rest is
    /// checked by [`validate`].
    pub fn into_rule(self) -> Result<DlpRule, String> {
        let bad = |what: &str| {
            format!(
                "rule {}: invalid {what}",
                samara_common::display_safe(&self.id, 64)
            )
        };
        let action = parse_action(&self.action).ok_or_else(|| bad("action"))?;
        let severity = parse_severity(&self.severity).ok_or_else(|| bad("severity"))?;
        Ok(DlpRule {
            id: self.id,
            name: self.name,
            detectors: self.detectors,
            min_matches: self.min_matches,
            action: action as i32,
            severity: severity as i32,
            channels: self.channels,
        })
    }
}

fn parse_action(s: &str) -> Option<Action> {
    Action::from_str_name(&format!("ACTION_{}", s.to_ascii_uppercase()))
        .filter(|a| *a != Action::Unspecified)
}

fn parse_severity(s: &str) -> Option<Severity> {
    Severity::from_str_name(&format!("SEVERITY_{}", s.to_ascii_uppercase()))
        .filter(|v| *v != Severity::Unspecified)
}

fn lower_suffix(name: &str) -> String {
    name.split_once('_')
        .map(|(_, rest)| rest)
        .unwrap_or(name)
        .to_ascii_lowercase()
}

/// Why a DLP policy can't be used, or `Ok`.
pub fn validate(p: &Policy) -> Result<(), String> {
    if p.dlp_classifiers.len() > samara_dlp::MAX_CUSTOM {
        return Err(format!(
            "at most {} classifiers of your own",
            samara_dlp::MAX_CUSTOM
        ));
    }
    let mut custom = std::collections::HashSet::new();
    for c in &p.dlp_classifiers {
        samara_dlp::CustomDetector::new(&c.id, &c.name, &c.pattern, c.secret)
            .map_err(|e| format!("classifier {}: {e}", samara_common::display_safe(&c.id, 64)))?;
        check_name(&c.name).map_err(|e| format!("classifier {}: {e}", c.id))?;
        if !custom.insert(c.id.as_str()) {
            return Err(format!("classifier {}: duplicate id", c.id));
        }
    }
    if p.dlp_rules.len() > MAX_RULES {
        return Err(format!("at most {MAX_RULES} rules"));
    }
    let mut ids = std::collections::HashSet::new();
    for r in &p.dlp_rules {
        if !valid_id(&r.id) {
            return Err(format!(
                "rule {}: id must be 1-64 of a-z, 0-9 and _",
                samara_common::display_safe(&r.id, 64)
            ));
        }
        let bad = |what: String| Err(format!("rule {}: {what}", r.id));
        if !ids.insert(r.id.as_str()) {
            return bad("duplicate id".into());
        }
        if let Err(e) = check_name(&r.name) {
            return bad(e);
        }
        // Each classifier once, and only known ones: that bounds the list.
        if r.detectors.is_empty() {
            return bad("needs at least one classifier".into());
        }
        let mut seen = std::collections::HashSet::new();
        for d in &r.detectors {
            if samara_dlp::detector(d).is_none() && !custom.contains(d.as_str()) {
                return bad(format!(
                    "unknown classifier {}",
                    samara_common::display_safe(d, 64)
                ));
            }
            if !seen.insert(d.as_str()) {
                return bad(format!(
                    "{} listed twice",
                    samara_common::display_safe(d, 64)
                ));
            }
        }
        if r.min_matches == 0 || r.min_matches > samara_dlp::MAX_MATCHES {
            return bad(format!("min_matches must be 1-{}", samara_dlp::MAX_MATCHES));
        }
        let mut chans = std::collections::HashSet::new();
        for c in &r.channels {
            if !chans.insert(c.as_str()) {
                return bad(format!(
                    "{} listed twice",
                    samara_common::display_safe(c, 64)
                ));
            }
            if !CHANNELS.contains(&c.as_str()) {
                return bad(format!(
                    "unknown channel {} (one of {})",
                    samara_common::display_safe(c, 64),
                    CHANNELS.join(", ")
                ));
            }
        }
        match r.action() {
            Action::Audit | Action::Alert => {}
            // Agents can't block or warn yet (docs/roadmap.md): a rule that
            // says so would promise a control that isn't there.
            Action::Block => return bad("block is not available yet; use audit or alert".into()),
            Action::Unspecified => return bad("invalid action".into()),
        }
    }
    Ok(())
}

pub(crate) fn check_name(name: &str) -> Result<(), String> {
    let n = name.chars().count();
    if n == 0 || n > MAX_NAME || name.trim() != name {
        return Err(format!(
            "name must be 1-{MAX_NAME} characters, no outer spaces"
        ));
    }
    if samara_common::display_safe(name, MAX_NAME) != name {
        return Err("name has control or invisible characters".into());
    }
    Ok(())
}

/// A built-in classifier, for the console's picker.
#[derive(Debug, Serialize)]
pub struct BuiltinView {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
}

pub fn builtins() -> Vec<BuiltinView> {
    samara_dlp::DETECTORS
        .iter()
        .map(|d| BuiltinView {
            id: d.id,
            name: d.name,
            category: d.category.id(),
        })
        .collect()
}

/// One classifier's part of a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Match {
    pub detector: String,
    /// From the server's own list, not the agent's word: a built-in's
    /// category, else "custom".
    pub category: String,
    pub count: u32,
    pub capped: bool,
    /// Masked by the agent.
    pub samples: Vec<String>,
}

/// A DLP finding, as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub timestamp_ms: i64,
    pub received_ms: i64,
    /// The rule's id, or "unknown".
    pub rule_id: String,
    pub channel: String,
    /// The file or destination, in full.
    pub resource: String,
    pub process: String,
    pub user: String,
    /// What the agent did: "audit" (the only thing it can do today).
    pub action: String,
    pub truncated: bool,
    pub skipped: u32,
    pub size: u64,
    pub matches: Vec<Match>,
}

impl Finding {
    /// A reported finding, cleaned and bounded.
    pub fn from_report(d: &DlpViolation, timestamp_ms: i64, received_ms: i64) -> Self {
        let clean = |s: &str, max| samara_common::display_safe(s, max);
        let channel = d.channel.trim().to_ascii_lowercase();
        let channel = if CHANNELS.contains(&channel.as_str()) {
            channel
        } else {
            "other".to_string()
        };
        let rule_id = d
            .matches
            .first()
            .map(|m| m.rule_id.as_str())
            .filter(|id| valid_id(id))
            .unwrap_or("unknown")
            .to_string();
        let matches = d
            .matches
            .iter()
            .filter(|m| valid_id(&m.detector))
            .take(MAX_MATCHES)
            .map(|m| Match {
                category: samara_dlp::detector(&m.detector)
                    .map_or("custom", |b| b.category.id())
                    .to_string(),
                detector: m.detector.clone(),
                count: m.count,
                capped: m.capped,
                samples: m
                    .samples
                    .iter()
                    .take(samara_dlp::MAX_SAMPLES)
                    .map(|s| clean(s, MAX_SAMPLE))
                    .collect(),
            })
            .collect();
        let process = d.process.as_ref();
        Finding {
            timestamp_ms: timestamp_ms.clamp(0, received_ms),
            received_ms,
            rule_id,
            channel,
            resource: clean(&d.resource, MAX_RESOURCE),
            process: clean(process.map_or("", |p| p.executable.as_str()), MAX_PROCESS),
            user: clean(process.map_or("", |p| p.user.as_str()), MAX_PROCESS),
            action: match d.action_taken() {
                Action::Block => "block",
                Action::Alert => "alert",
                _ => "audit",
            }
            .to_string(),
            truncated: d.truncated,
            skipped: d.skipped,
            size: d.size,
            matches,
        }
    }

    /// One line for the event log: no samples.
    pub fn summary(&self) -> String {
        let found: Vec<String> = self
            .matches
            .iter()
            .map(|m| format!("{} x{}", m.detector, m.count))
            .collect();
        format!(
            "dlp: {} via {}: {} ({})",
            self.rule_id,
            self.channel,
            self.resource,
            found.join(", ")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use samara_proto::v1::{DlpClassifier, DlpMatch, DlpRule, ProcessInfo};

    type Edit<T> = Box<dyn Fn(&mut T)>;

    fn rule() -> DlpRule {
        DlpRule {
            id: "cards".into(),
            name: "Card numbers".into(),
            detectors: vec!["credit_card".into()],
            min_matches: 1,
            action: Action::Alert as i32,
            severity: 4,
            channels: vec!["usb".into()],
        }
    }

    fn policy(rules: Vec<DlpRule>, classifiers: Vec<DlpClassifier>) -> Policy {
        Policy {
            dlp_rules: rules,
            dlp_classifiers: classifiers,
            ..Default::default()
        }
    }

    fn emp() -> DlpClassifier {
        DlpClassifier {
            id: "employee_id".into(),
            name: "Employee ID".into(),
            pattern: r"EMP-(?P<v>\d{6})".into(),
            secret: false,
        }
    }

    #[test]
    fn policies_are_validated() {
        assert!(validate(&policy(vec![rule()], vec![])).is_ok());
        // A rule may use the org's own classifier, and only a defined one.
        let mut r = rule();
        r.detectors = vec!["employee_id".into(), "us_ssn".into()];
        assert!(validate(&policy(vec![r.clone()], vec![emp()])).is_ok());
        assert!(validate(&policy(vec![r], vec![])).is_err());
        let bad_rules: Vec<(&str, Edit<DlpRule>)> = vec![
            ("id", Box::new(|r| r.id = "Cards!".into())),
            ("empty id", Box::new(|r| r.id = String::new())),
            ("name", Box::new(|r| r.name = String::new())),
            ("long name", Box::new(|r| r.name = "n".repeat(MAX_NAME + 1))),
            ("control", Box::new(|r| r.name = "a\u{202e}b".into())),
            ("no classifiers", Box::new(|r| r.detectors.clear())),
            ("unknown", Box::new(|r| r.detectors = vec!["nope".into()])),
            (
                "twice",
                Box::new(|r| r.detectors = vec!["iban".into(), "iban".into()]),
            ),
            ("min 0", Box::new(|r| r.min_matches = 0)),
            ("min big", Box::new(|r| r.min_matches = u32::MAX)),
            (
                "channel",
                Box::new(|r| r.channels = vec!["carrier_pigeon".into()]),
            ),
            (
                "channel twice",
                Box::new(|r| r.channels = vec!["usb".into(), "usb".into()]),
            ),
            ("block", Box::new(|r| r.action = Action::Block as i32)),
            ("no action", Box::new(|r| r.action = 0)),
        ];
        for (what, f) in bad_rules {
            let mut r = rule();
            f(&mut r);
            assert!(validate(&policy(vec![r], vec![])).is_err(), "{what}");
        }
        assert!(
            validate(&policy(vec![rule(), rule()], vec![])).is_err(),
            "dup rule"
        );
        let rules = |n: usize| -> Vec<DlpRule> {
            (0..n)
                .map(|i| DlpRule {
                    id: format!("r{i}"),
                    ..rule()
                })
                .collect()
        };
        assert!(validate(&policy(rules(MAX_RULES), vec![])).is_ok());
        assert!(
            validate(&policy(rules(MAX_RULES + 1), vec![])).is_err(),
            "too many rules"
        );
        assert!(
            validate(&policy(vec![], vec![emp(), emp()])).is_err(),
            "dup classifier"
        );
        let many: Vec<_> = (0..=samara_dlp::MAX_CUSTOM)
            .map(|i| DlpClassifier {
                id: format!("c{i}"),
                ..emp()
            })
            .collect();
        assert!(validate(&policy(vec![], many)).is_err());
        let bad_classifiers: Vec<(&str, Edit<DlpClassifier>)> = vec![
            ("builtin id", Box::new(|c| c.id = "us_ssn".into())),
            ("empty match", Box::new(|c| c.pattern = "x*".into())),
            ("invalid", Box::new(|c| c.pattern = "(".into())),
            ("huge", Box::new(|c| c.pattern = r"\w{1000}".into())),
            ("name", Box::new(|c| c.name = " x".into())),
        ];
        for (what, f) in bad_classifiers {
            let mut c = emp();
            f(&mut c);
            assert!(validate(&policy(vec![], vec![c])).is_err(), "{what}");
        }
    }

    #[test]
    fn reports_are_cleaned_and_bounded() {
        let m = |detector: &str| DlpMatch {
            rule_id: "cards".into(),
            detector: detector.into(),
            count: 3,
            redacted_sample: "raw 4111111111111111".into(),
            samples: vec![
                format!("{}\u{1b}[2J\n", "s".repeat(10_000)),
                "b".into(),
                "c".into(),
                "d".into(),
            ],
            capped: true,
        };
        let mut matches = vec![m("credit_card"), m("Bad Id"), m("employee_id")];
        matches.extend((0..100).map(|_| m("iban")));
        let d = DlpViolation {
            channel: "USB".into(),
            resource: format!("/Volumes/X/{}\u{202e}", "p".repeat(10_000)),
            matches,
            action_taken: Action::Block as i32,
            process: Some(ProcessInfo {
                executable: "/bin/cp\n".into(),
                user: "alice".into(),
                ..Default::default()
            }),
            truncated: true,
            skipped: 2,
            size: 99,
            unscanned: 0,
        };
        let f = Finding::from_report(&d, i64::MAX, 10);
        assert_eq!(f.timestamp_ms, 10);
        assert_eq!((f.channel.as_str(), f.rule_id.as_str()), ("usb", "cards"));
        assert!(f.resource.chars().count() <= MAX_RESOURCE && !f.resource.contains('\u{202e}'));
        assert!(f.process.starts_with("/bin/cp") && !f.process.contains('\n'));
        assert_eq!(f.matches.len(), MAX_MATCHES);
        assert!(f.matches.iter().all(|m| m.detector != "Bad Id"));
        // Categories are the server's, not the agent's.
        assert_eq!(f.matches[0].category, "financial");
        assert_eq!(f.matches[1].category, "custom");
        let s = &f.matches[0].samples;
        assert_eq!(s.len(), samara_dlp::MAX_SAMPLES);
        assert!(s[0].chars().count() <= MAX_SAMPLE && !s[0].contains(['\u{1b}', '\n']));
        // The old single-sample field is never kept.
        assert!(!format!("{f:?}").contains("4111"));
        assert!(!f.summary().contains("sss"));
        // Unknown channels and rules.
        let d = DlpViolation {
            channel: "<script>".into(),
            matches: vec![DlpMatch {
                rule_id: "x y".into(),
                ..m("iban")
            }],
            ..Default::default()
        };
        let f = Finding::from_report(&d, 5, 10);
        assert_eq!(
            (f.channel.as_str(), f.rule_id.as_str()),
            ("other", "unknown")
        );
        assert_eq!(f.action, "audit");
    }
}
