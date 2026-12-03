// SPDX-License-Identifier: AGPL-3.0-or-later
//! Device posture reports from agents.
//!
//! Posture is **self-reported** by the endpoint. It is useful evidence
//! about a healthy, uncompromised machine, but a local administrator or
//! malware with admin rights can make any check read PASS. Never use it as
//! the sole input to an access decision (boundary B6).
//!
//! Reports are untrusted input (B8): [`validate`] bounds their size, checks
//! identifiers, maps unknown enum values to "unknown", and sanitises all
//! free text before it is stored or shown to administrators.

use samara_proto::v1::{CheckState, PostureReport, Severity};
use serde::Serialize;

pub const MAX_CHECKS: usize = 64;
const MAX_ID: usize = 64;
const MAX_TITLE: usize = 100;
const MAX_DETAIL: usize = 300;
const MAX_VALUE: usize = 64;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Posture {
    /// Agent clock; informational only.
    pub reported_ms: i64,
    /// Server clock; use this for freshness decisions.
    pub received_ms: i64,
    pub checks: Vec<Check>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Check {
    pub id: String,
    pub title: String,
    pub state: &'static str,
    pub severity: &'static str,
    pub detail: String,
    /// Machine-readable measurement (see `PostureCheck.value`).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub value: String,
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct Summary {
    pub received_ms: i64,
    pub pass: usize,
    pub fail: usize,
    pub warn: usize,
    pub unknown: usize,
}

impl Posture {
    pub fn summary(&self) -> Summary {
        let mut s = Summary {
            received_ms: self.received_ms,
            ..Default::default()
        };
        for c in &self.checks {
            match c.state {
                "pass" => s.pass += 1,
                "fail" => s.fail += 1,
                "warn" => s.warn += 1,
                "unknown" => s.unknown += 1,
                _ => {}
            }
        }
        s
    }
}

pub fn valid_check_id(id: &str) -> bool {
    (1..=MAX_ID).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Validate and normalise an agent's report. Rejects (rather than trims)
/// structurally invalid reports so a misbehaving agent is visible.
pub fn validate(
    report: PostureReport,
    reported_ms: i64,
    received_ms: i64,
) -> Result<Posture, &'static str> {
    if report.checks.is_empty() {
        return Err("posture report has no checks");
    }
    if report.checks.len() > MAX_CHECKS {
        return Err("posture report has too many checks");
    }
    let mut checks: Vec<Check> = Vec::with_capacity(report.checks.len());
    for c in report.checks {
        if !valid_check_id(&c.id) {
            return Err("posture check has an invalid id");
        }
        if checks.iter().any(|seen| seen.id == c.id) {
            return Err("posture report repeats a check id");
        }
        checks.push(Check {
            state: state_label(CheckState::try_from(c.state).unwrap_or(CheckState::Unknown)),
            severity: severity_label(
                Severity::try_from(c.severity).unwrap_or(Severity::Unspecified),
            ),
            title: clean(&c.title, MAX_TITLE),
            detail: clean(&c.detail, MAX_DETAIL),
            value: clean(&c.value, MAX_VALUE),
            id: c.id,
        });
    }
    Ok(Posture {
        reported_ms,
        received_ms,
        checks,
    })
}

fn clean(s: &str, max: usize) -> String {
    samara_common::display_safe(s.trim(), max)
}

pub fn state_label(s: CheckState) -> &'static str {
    match s {
        CheckState::Pass => "pass",
        CheckState::Fail => "fail",
        CheckState::Warn => "warn",
        CheckState::NotApplicable => "not_applicable",
        CheckState::Unknown | CheckState::Unspecified => "unknown",
    }
}

fn severity_label(s: Severity) -> &'static str {
    match s {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
        Severity::Unspecified => "unspecified",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use samara_proto::v1::PostureCheck;

    fn pc(id: &str, state: i32) -> PostureCheck {
        PostureCheck {
            id: id.into(),
            title: "T".into(),
            state,
            detail: "d".into(),
            severity: Severity::High as i32,
            ..Default::default()
        }
    }

    fn report(checks: Vec<PostureCheck>) -> PostureReport {
        PostureReport { checks }
    }

    #[test]
    fn accepts_and_normalises() {
        let mut odd = pc("fw", 99); // unknown enum value from a newer/hostile agent
        odd.title = format!("\x1b]0;pwned\x07{}", "t".repeat(500));
        odd.severity = 1234;
        let p = validate(report(vec![pc("disk_encryption", 1), odd]), 1, 2).unwrap();
        assert_eq!(p.checks[0].state, "pass");
        assert_eq!(p.checks[1].state, "unknown");
        assert_eq!(p.checks[1].severity, "unspecified");
        assert!(!p.checks[1].title.chars().any(char::is_control));
        assert_eq!(p.checks[1].title.chars().count(), MAX_TITLE);
        assert_eq!(
            p.summary(),
            Summary {
                received_ms: 2,
                pass: 1,
                fail: 0,
                warn: 0,
                unknown: 1
            }
        );
    }

    #[test]
    fn rejects_malformed_reports() {
        assert!(validate(report(vec![]), 0, 0).is_err());
        let many = (0..=MAX_CHECKS).map(|i| pc(&format!("c{i}"), 1)).collect();
        assert!(validate(report(many), 0, 0).is_err());
        for bad in ["", "Firewall", "a-b", "../x", "a b", &"x".repeat(65), "é"] {
            assert!(validate(report(vec![pc(bad, 1)]), 0, 0).is_err(), "{bad:?}");
        }
        assert!(validate(report(vec![pc("a", 1), pc("a", 2)]), 0, 0).is_err());
    }
}
