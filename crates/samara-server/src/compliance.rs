// SPDX-License-Identifier: AGPL-3.0-or-later
//! Org compliance policy: how agents' posture reports are judged.
//!
//! Evaluation happens on the server only; agents just report facts. The
//! verdict is sent back in the heartbeat for display. Because posture is
//! self-reported (boundary B6), "compliant" means "the device says it is
//! configured correctly", not "the device is proven safe".

use std::cmp::Ordering;

use samara_proto::v1::{ComplianceState, Platform};
use serde::{Deserialize, Serialize};

use crate::posture::{Posture, valid_check_id};
use crate::store::{Agent, CheckException, Failing, Store};

pub const MAX_RULES: usize = 256;

/// Check ids current agents report (docs/posture.md). Rules for other ids
/// are accepted, for forward compatibility, but flagged as warnings so a
/// typo is visible.
pub const KNOWN_CHECKS: &[&str] = &[
    "antivirus",
    "browser_extension",
    "disk_encryption",
    "firewall",
    "firewall_stealth",
    "firewall_third_party",
    "gatekeeper",
    "os_updates",
    "os_version",
    "screen_lock",
    "secure_boot",
    "sip",
    "tpm",
    "uac",
];
pub const DEFAULT_STALE_AFTER_SECS: u32 = 24 * 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// A failure makes the device non-compliant and opens an alert.
    Required,
    /// Shown to admins, but never affects compliance or alerts.
    Advisory,
    /// Not evaluated, e.g. a known and accepted third-party firewall.
    Ignore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlatformName {
    Windows,
    Macos,
}

impl PlatformName {
    fn matches(self, platform: i32) -> bool {
        match self {
            PlatformName::Windows => platform == Platform::Windows as i32,
            PlatformName::Macos => platform == Platform::Macos as i32,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub check: String,
    /// Limit the rule to one platform; absent = all platforms. A
    /// platform-specific rule takes precedence over a general one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<PlatformName>,
    pub mode: Mode,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MinVersions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompliancePolicy {
    /// Assigned by the server.
    #[serde(default, skip_deserializing)]
    pub version: u64,
    /// Per-check overrides. Without a rule, checks with severity medium or
    /// above are required and low/info checks are advisory.
    #[serde(default)]
    pub rules: Vec<Rule>,
    /// Minimum OS version per platform, compared numerically per dotted
    /// component, e.g. windows "10.0.22631.4460", macos "14.6".
    #[serde(default)]
    pub min_os_version: MinVersions,
    /// Maximum idle seconds before the screen must lock. Absent = the
    /// agent's built-in judgement (900 s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_screen_lock_secs: Option<u32>,
    /// Treat a required check the agent couldn't determine as a failure.
    #[serde(default)]
    pub unknown_is_noncompliant: bool,
    /// A device whose last report is older than this is STALE. 0 = 24 h.
    #[serde(default)]
    pub stale_after_secs: u32,
}

impl CompliancePolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.rules.len() > MAX_RULES {
            return Err(format!("at most {MAX_RULES} rules"));
        }
        for (i, r) in self.rules.iter().enumerate() {
            if !valid_check_id(&r.check) {
                return Err(format!("rule {i}: invalid check id"));
            }
            if self.rules[..i]
                .iter()
                .any(|o| o.check == r.check && o.platform == r.platform)
            {
                return Err(format!("rule {i}: duplicate rule for {}", r.check));
            }
        }
        for v in [&self.min_os_version.windows, &self.min_os_version.macos]
            .into_iter()
            .flatten()
        {
            if parse_version(v).is_none() {
                return Err("min_os_version: expected dotted numbers, e.g. 14.6".into());
            }
        }
        if let Some(s) = self.max_screen_lock_secs
            && !(1..=86_400).contains(&s)
        {
            return Err("max_screen_lock_secs must be 1..=86400".into());
        }
        if self.stale_after_secs != 0 && !(300..=30 * 86_400).contains(&self.stale_after_secs) {
            return Err("stale_after_secs must be 0 or 300..=2592000".into());
        }
        Ok(())
    }

    /// Non-fatal problems worth showing the admin, e.g. a rule for a check
    /// no agent reports (probably a typo).
    pub fn warnings(&self) -> Vec<String> {
        self.rules
            .iter()
            .filter(|r| !KNOWN_CHECKS.contains(&r.check.as_str()))
            .map(|r| {
                format!(
                    "no agent reports a check named {:?}; is it a typo?",
                    r.check
                )
            })
            .collect()
    }

    fn mode_for(&self, check: &str, platform: i32, severity: &str) -> Mode {
        let specific = self
            .rules
            .iter()
            .find(|r| r.check == check && r.platform.is_some_and(|p| p.matches(platform)));
        let general = self
            .rules
            .iter()
            .find(|r| r.check == check && r.platform.is_none());
        match specific.or(general) {
            Some(r) => r.mode,
            None if matches!(severity, "low" | "info") => Mode::Advisory,
            None => Mode::Required,
        }
    }

    fn min_version(&self, platform: i32) -> Option<&str> {
        if platform == Platform::Windows as i32 {
            self.min_os_version.windows.as_deref()
        } else if platform == Platform::Macos as i32 {
            self.min_os_version.macos.as_deref()
        } else {
            None
        }
    }
}

/// "10.0.26100.2314" -> [10, 0, 26100, 2314]. At most 6 components.
pub fn parse_version(v: &str) -> Option<Vec<u64>> {
    let parts: Vec<u64> = v
        .trim()
        .split('.')
        .map(|p| {
            if p.is_empty() || p.len() > 9 || !p.bytes().all(|b| b.is_ascii_digit()) {
                None
            } else {
                p.parse().ok()
            }
        })
        .collect::<Option<_>>()?;
    (1..=6).contains(&parts.len()).then_some(parts)
}

/// Numeric, component-wise; missing components count as 0 ("14" == "14.0").
pub fn compare_versions(a: &str, b: &str) -> Option<Ordering> {
    let (a, b) = (parse_version(a)?, parse_version(b)?);
    let n = a.len().max(b.len());
    let get = |v: &[u64], i: usize| v.get(i).copied().unwrap_or(0);
    Some(
        (0..n)
            .map(|i| get(&a, i).cmp(&get(&b, i)))
            .find(|o| o.is_ne())
            .unwrap_or(Ordering::Equal),
    )
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EvaluatedCheck {
    pub id: String,
    pub title: String,
    pub severity: &'static str,
    pub mode: Mode,
    /// What the agent reported.
    pub reported: &'static str,
    /// After org thresholds, modes and exceptions: pass, fail, warn,
    /// unknown, not_applicable, ignored or excepted (a required check that
    /// fails or is undetermined, accepted on this device).
    pub outcome: &'static str,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Evaluation {
    pub state: &'static str,
    pub policy_version: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub received_ms: Option<i64>,
    /// Required checks counted as failures (alerts are opened for these).
    pub failing: Vec<String>,
    pub ignored: Vec<String>,
    /// Required checks that would count against the device but are
    /// accepted on it by an exception.
    pub excepted: Vec<String>,
    pub checks: Vec<EvaluatedCheck>,
}

impl Evaluation {
    pub fn proto_state(&self) -> ComplianceState {
        match self.state {
            "compliant" => ComplianceState::Compliant,
            "noncompliant" => ComplianceState::Noncompliant,
            "unknown" => ComplianceState::Unknown,
            "stale" => ComplianceState::Stale,
            _ => ComplianceState::NotEvaluated,
        }
    }

    pub fn failing_checks(&self) -> impl Iterator<Item = &EvaluatedCheck> {
        self.checks.iter().filter(|c| self.failing.contains(&c.id))
    }
}

/// `exceptions` are the device's; only those in force at `now_ms` count.
pub fn evaluate(
    posture: Option<&Posture>,
    platform: i32,
    policy: &CompliancePolicy,
    exceptions: &[CheckException],
    now_ms: i64,
) -> Evaluation {
    let Some(posture) = posture else {
        return Evaluation {
            state: "not_evaluated",
            policy_version: policy.version,
            received_ms: None,
            failing: vec![],
            ignored: vec![],
            excepted: vec![],
            checks: vec![],
        };
    };
    let accepted = |id: &str| {
        exceptions
            .iter()
            .find(|e| e.check_id == id && e.active(now_ms))
    };
    let mut checks = Vec::with_capacity(posture.checks.len());
    let (mut failing, mut ignored, mut excepted, mut any_unknown) = (vec![], vec![], vec![], false);
    for c in &posture.checks {
        let mode = policy.mode_for(&c.id, platform, c.severity);
        let (mut outcome, mut reason) = (c.state, None);
        match c.id.as_str() {
            "os_version" => {
                if let Some(min) = policy.min_version(platform) {
                    (outcome, reason) = match compare_versions(&c.value, min) {
                        Some(Ordering::Less) => ("fail", Some(format!("below minimum {min}"))),
                        Some(_) => ("pass", Some(format!("meets minimum {min}"))),
                        None => ("unknown", Some("no comparable version reported".into())),
                    };
                }
            }
            "screen_lock" => {
                if let (Some(max), Ok(secs)) = (policy.max_screen_lock_secs, c.value.parse::<u64>())
                {
                    (outcome, reason) = if secs == 0 {
                        ("fail", Some("screen never locks".into()))
                    } else if secs > u64::from(max) {
                        (
                            "fail",
                            Some(format!("locks after {secs}s; policy maximum is {max}s")),
                        )
                    } else {
                        ("pass", Some(format!("within policy maximum of {max}s")))
                    };
                }
            }
            _ => {}
        }
        let counts = mode == Mode::Required && matches!(outcome, "fail" | "unknown");
        match mode {
            Mode::Ignore => {
                outcome = "ignored";
                ignored.push(c.id.clone());
            }
            _ if counts && let Some(e) = accepted(&c.id) => {
                outcome = "excepted";
                reason = Some(excepted_reason(e, reason.as_deref()));
                excepted.push(c.id.clone());
            }
            Mode::Required if outcome == "fail" => failing.push(c.id.clone()),
            Mode::Required if outcome == "unknown" => {
                if policy.unknown_is_noncompliant {
                    failing.push(c.id.clone());
                    reason.get_or_insert_with(|| "undetermined; policy requires a result".into());
                } else {
                    any_unknown = true;
                }
            }
            _ => {}
        }
        checks.push(EvaluatedCheck {
            id: c.id.clone(),
            title: c.title.clone(),
            severity: c.severity,
            mode,
            reported: c.state,
            outcome,
            detail: c.detail.clone(),
            reason,
        });
    }
    // A check the policy explicitly requires for this platform, or that an
    // org threshold applies to, must not pass just by being absent (e.g. an
    // old or tampered agent that omits it). It counts as unknown.
    let desktop = platform == Platform::Windows as i32 || platform == Platform::Macos as i32;
    let mut expected: Vec<&str> = policy
        .rules
        .iter()
        .filter(|r| r.platform.is_some_and(|p| p.matches(platform)))
        .map(|r| r.check.as_str())
        .collect();
    if policy.min_version(platform).is_some() {
        expected.push("os_version");
    }
    if desktop && policy.max_screen_lock_secs.is_some() {
        expected.push("screen_lock");
    }
    for id in expected {
        if checks.iter().any(|c| c.id == id)
            || policy.mode_for(id, platform, "medium") != Mode::Required
        {
            continue;
        }
        let (outcome, reason) = if let Some(e) = accepted(id) {
            excepted.push(id.to_string());
            (
                "excepted",
                excepted_reason(e, Some("required but not reported by the device")),
            )
        } else if policy.unknown_is_noncompliant {
            failing.push(id.to_string());
            (
                "unknown",
                "required but not reported by the device; policy requires a result".into(),
            )
        } else {
            any_unknown = true;
            ("unknown", "required but not reported by the device".into())
        };
        checks.push(EvaluatedCheck {
            id: id.to_string(),
            title: id.to_string(),
            severity: "medium",
            mode: Mode::Required,
            reported: "not_reported",
            outcome,
            detail: String::new(),
            reason: Some(reason),
        });
    }
    let stale_ms = i64::from(match policy.stale_after_secs {
        0 => DEFAULT_STALE_AFTER_SECS,
        s => s,
    }) * 1000;
    let state = if now_ms - posture.received_ms > stale_ms {
        "stale"
    } else if !failing.is_empty() {
        "noncompliant"
    } else if any_unknown {
        "unknown"
    } else {
        "compliant"
    };
    Evaluation {
        state,
        policy_version: policy.version,
        received_ms: Some(posture.received_ms),
        failing,
        ignored,
        excepted,
        checks,
    }
}

/// "accepted on this device by alice@example.com: VM without Secure Boot
/// (was: <why it would have failed>)". The text is shown as-is to admins.
fn excepted_reason(e: &CheckException, was: Option<&str>) -> String {
    let mut r = format!("accepted on this device by {}: {}", e.created_by, e.reason);
    if let Some(w) = was {
        r.push_str(&format!(" (was: {w})"));
    }
    r
}

/// Evaluate an agent with everything that applies to it: its latest
/// posture, its org's policy and the exceptions in force on it.
pub fn evaluate_agent(
    store: &Store,
    agent: &Agent,
    now_ms: i64,
) -> crate::store::Result<Evaluation> {
    let policy = store.compliance(&agent.org_id)?;
    let posture = store.posture(&agent.org_id, &agent.id)?;
    let exceptions = store.active_exceptions(&agent.org_id, &agent.id, now_ms)?;
    Ok(evaluate(
        posture.as_ref(),
        agent.platform,
        &policy,
        &exceptions,
        now_ms,
    ))
}

/// Evaluate an agent's latest posture against its org's policy and
/// reconcile its alerts. Revoked agents have all their alerts resolved.
pub fn reevaluate(store: &Store, agent: &Agent, now_ms: i64) -> crate::store::Result<Evaluation> {
    let eval = evaluate_agent(store, agent, now_ms)?;
    let failing: Vec<Failing> = if agent.revoked {
        vec![]
    } else {
        eval.failing_checks()
            .map(|c| Failing {
                check_id: c.id.clone(),
                title: c.title.clone(),
                severity: c.severity,
                detail: c.reason.clone().unwrap_or_else(|| c.detail.clone()),
            })
            .collect()
    };
    let (opened, resolved, suppressed) = store.sync_alerts(agent, &failing, now_ms)?;
    if opened + resolved > 0 {
        tracing::info!(agent_id = ?agent.id, org_id = ?agent.org_id, opened, resolved, "posture alerts updated");
    }
    if suppressed > 0 {
        tracing::warn!(agent_id = ?agent.id, suppressed, "posture alert rate limit reached");
    }
    Ok(eval)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::posture::Check;

    const WIN: i32 = Platform::Windows as i32;
    const MAC: i32 = Platform::Macos as i32;

    fn check(id: &str, state: &'static str, severity: &'static str, value: &str) -> Check {
        Check {
            id: id.into(),
            title: id.into(),
            state,
            severity,
            detail: String::new(),
            value: value.into(),
        }
    }

    fn posture(checks: Vec<Check>) -> Posture {
        Posture {
            reported_ms: 0,
            received_ms: 1_000_000,
            checks,
        }
    }

    fn rule(check: &str, platform: Option<PlatformName>, mode: Mode) -> Rule {
        Rule {
            check: check.into(),
            platform,
            mode,
        }
    }

    fn exception(check: &str) -> CheckException {
        CheckException {
            id: "x1".into(),
            org_id: "o".into(),
            agent_id: "a".into(),
            check_id: check.into(),
            reason: "VM: no Secure Boot".into(),
            created_by: "alice@example.com".into(),
            created_ms: 0,
            expires_ms: None,
            revoked_ms: None,
            revoked_by: None,
        }
    }

    #[test]
    fn exceptions_accept_only_what_would_count_against_the_device() {
        let pol = CompliancePolicy::default();
        let p = posture(vec![
            check("secure_boot", "fail", "high", ""),
            check("firewall", "fail", "high", ""),
            check("gatekeeper", "pass", "high", ""),
            check("os_updates", "fail", "low", ""), // advisory by default
        ]);
        let ex = [
            exception("secure_boot"),
            exception("gatekeeper"),
            exception("os_updates"),
        ];
        let e = evaluate(Some(&p), WIN, &pol, &ex, 1_000_000);
        // The accepted failure no longer counts; the other one still does.
        assert_eq!(e.failing, ["firewall"]);
        assert_eq!(e.excepted, ["secure_boot"]);
        assert_eq!(e.state, "noncompliant");
        let sb = e.checks.iter().find(|c| c.id == "secure_boot").unwrap();
        assert_eq!((sb.reported, sb.outcome), ("fail", "excepted"));
        assert!(
            sb.reason
                .as_deref()
                .unwrap()
                .contains("alice@example.com: VM: no Secure Boot")
        );
        // A passing check shows as passing, so a fixed device is visible;
        // an advisory one never counted, so there is nothing to accept.
        let outcome = |id: &str| e.checks.iter().find(|c| c.id == id).unwrap().outcome;
        assert_eq!(outcome("gatekeeper"), "pass");
        assert_eq!(outcome("os_updates"), "fail");
        // With the other failure accepted too, the device is compliant.
        let ex = [exception("secure_boot"), exception("firewall")];
        assert_eq!(
            evaluate(Some(&p), WIN, &pol, &ex, 1_000_000).state,
            "compliant"
        );
        // Exceptions only apply to the check they name.
        assert_eq!(
            evaluate(Some(&p), WIN, &pol, &[exception("sip")], 1_000_000).failing,
            ["secure_boot", "firewall"]
        );
    }

    #[test]
    fn exceptions_cover_undetermined_and_missing_checks() {
        let mut pol = CompliancePolicy {
            rules: vec![rule("tpm", Some(PlatformName::Windows), Mode::Required)],
            unknown_is_noncompliant: true,
            ..Default::default()
        };
        let p = posture(vec![check("secure_boot", "unknown", "high", "")]);
        let e = evaluate(Some(&p), WIN, &pol, &[], 1_000_000);
        assert_eq!(e.failing, ["secure_boot", "tpm"]);
        let ex = [exception("secure_boot"), exception("tpm")];
        let e = evaluate(Some(&p), WIN, &pol, &ex, 1_000_000);
        assert!(e.failing.is_empty(), "{:?}", e.failing);
        assert_eq!(e.excepted, ["secure_boot", "tpm"]);
        assert_eq!(e.state, "compliant");
        let tpm = e.checks.iter().find(|c| c.id == "tpm").unwrap();
        assert_eq!((tpm.reported, tpm.outcome), ("not_reported", "excepted"));
        // Undetermined without the strict setting: unknown, unless accepted.
        pol.unknown_is_noncompliant = false;
        assert_eq!(
            evaluate(Some(&p), WIN, &pol, &[], 1_000_000).state,
            "unknown"
        );
        assert_eq!(
            evaluate(Some(&p), WIN, &pol, &ex, 1_000_000).state,
            "compliant"
        );
    }

    #[test]
    fn expired_and_revoked_exceptions_do_not_count() {
        let pol = CompliancePolicy::default();
        let p = posture(vec![check("secure_boot", "fail", "high", "")]);
        let mut ex = exception("secure_boot");
        ex.expires_ms = Some(1_000_001);
        assert_eq!(
            evaluate(Some(&p), WIN, &pol, &[ex.clone()], 1_000_000).state,
            "compliant"
        );
        assert_eq!(
            evaluate(Some(&p), WIN, &pol, &[ex.clone()], 1_000_001).state,
            "noncompliant"
        );
        ex.expires_ms = None;
        ex.revoked_ms = Some(5);
        assert_eq!(
            evaluate(Some(&p), WIN, &pol, &[ex], 1_000_000).state,
            "noncompliant"
        );
    }

    #[test]
    fn default_modes_follow_severity() {
        let p = posture(vec![
            check("firewall", "fail", "high", ""),
            check("firewall_stealth", "fail", "low", ""),
        ]);
        let e = evaluate(Some(&p), MAC, &CompliancePolicy::default(), &[], 1_000_000);
        assert_eq!(e.state, "noncompliant");
        assert_eq!(e.failing, vec!["firewall"]);
        assert_eq!(e.checks[1].mode, Mode::Advisory);
    }

    #[test]
    fn ignore_can_be_scoped_to_a_platform() {
        let pol = CompliancePolicy {
            rules: vec![rule("firewall", Some(PlatformName::Windows), Mode::Ignore)],
            ..Default::default()
        };
        let p = posture(vec![check("firewall", "fail", "high", "")]);
        let win = evaluate(Some(&p), WIN, &pol, &[], 1_000_000);
        assert_eq!((win.state, win.checks[0].outcome), ("compliant", "ignored"));
        assert_eq!(win.ignored, vec!["firewall"]);
        let mac = evaluate(Some(&p), MAC, &pol, &[], 1_000_000);
        assert_eq!(mac.state, "noncompliant");
    }

    #[test]
    fn platform_rule_beats_general_rule() {
        let pol = CompliancePolicy {
            rules: vec![
                rule("tpm", None, Mode::Ignore),
                rule("tpm", Some(PlatformName::Windows), Mode::Required),
            ],
            ..Default::default()
        };
        let p = posture(vec![check("tpm", "fail", "medium", "")]);
        assert_eq!(
            evaluate(Some(&p), WIN, &pol, &[], 1_000_000).state,
            "noncompliant"
        );
        assert_eq!(
            evaluate(Some(&p), MAC, &pol, &[], 1_000_000).state,
            "compliant"
        );
    }

    #[test]
    fn os_version_minimums() {
        let pol = CompliancePolicy {
            min_os_version: MinVersions {
                windows: Some("10.0.22631.4460".into()),
                macos: Some("14.6".into()),
            },
            ..Default::default()
        };
        let eval = |v: &str, plat| {
            let p = posture(vec![check("os_version", "pass", "medium", v)]);
            evaluate(Some(&p), plat, &pol, &[], 1_000_000).checks[0].outcome
        };
        assert_eq!(eval("10.0.26100.1", WIN), "pass");
        assert_eq!(eval("10.0.22631.4460", WIN), "pass");
        assert_eq!(eval("10.0.22631.4459", WIN), "fail");
        assert_eq!(eval("14.6", MAC), "pass");
        assert_eq!(eval("14.10", MAC), "pass"); // numeric, not lexical
        assert_eq!(eval("14.5.9", MAC), "fail");
        assert_eq!(eval("", MAC), "unknown");
        assert_eq!(eval("15.0-beta", MAC), "unknown");
    }

    #[test]
    fn required_checks_cannot_pass_by_being_absent() {
        let mut pol = CompliancePolicy {
            rules: vec![
                rule(
                    "firewall_third_party",
                    Some(PlatformName::Windows),
                    Mode::Required,
                ),
                rule("sip", None, Mode::Required), // general: not expected everywhere
            ],
            min_os_version: MinVersions {
                macos: Some("14.6".into()),
                ..Default::default()
            },
            max_screen_lock_secs: Some(300),
            ..Default::default()
        };
        let p = posture(vec![check("disk_encryption", "pass", "high", "")]);
        let e = evaluate(Some(&p), WIN, &pol, &[], 1_000_000);
        assert_eq!(e.state, "unknown");
        let missing: Vec<&str> = e
            .checks
            .iter()
            .filter(|c| c.reported == "not_reported")
            .map(|c| c.id.as_str())
            .collect();
        assert_eq!(missing, ["firewall_third_party", "screen_lock"]);
        let e = evaluate(Some(&p), MAC, &pol, &[], 1_000_000);
        let missing: Vec<&str> = e
            .checks
            .iter()
            .filter(|c| c.reported == "not_reported")
            .map(|c| c.id.as_str())
            .collect();
        assert_eq!(missing, ["os_version", "screen_lock"]);
        // A Linux (or unspecified) platform has no desktop expectations.
        assert_eq!(
            evaluate(Some(&p), Platform::Linux as i32, &pol, &[], 1_000_000).state,
            "compliant"
        );
        // Fail-closed when the org asks for it.
        pol.unknown_is_noncompliant = true;
        let e = evaluate(Some(&p), MAC, &pol, &[], 1_000_000);
        assert_eq!(e.state, "noncompliant");
        assert_eq!(e.failing, ["os_version", "screen_lock"]);
        // Ignoring it removes the expectation.
        pol.rules
            .push(rule("screen_lock", Some(PlatformName::Macos), Mode::Ignore));
        assert_eq!(
            evaluate(Some(&p), MAC, &pol, &[], 1_000_000).failing,
            ["os_version"]
        );
    }

    #[test]
    fn unknown_rule_ids_are_flagged() {
        let pol = CompliancePolicy {
            rules: vec![
                rule("firewall_stelth", None, Mode::Required),
                rule("firewall", None, Mode::Ignore),
            ],
            ..Default::default()
        };
        assert!(pol.validate().is_ok());
        let w = pol.warnings();
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("firewall_stelth"));
    }

    #[test]
    fn screen_lock_threshold() {
        let pol = CompliancePolicy {
            max_screen_lock_secs: Some(300),
            ..Default::default()
        };
        let eval = |state, v: &str| {
            let p = posture(vec![check("screen_lock", state, "medium", v)]);
            evaluate(Some(&p), WIN, &pol, &[], 1_000_000).checks[0].outcome
        };
        assert_eq!(eval("pass", "600"), "fail"); // agent's 900 s default is laxer
        assert_eq!(eval("fail", "120"), "pass");
        assert_eq!(eval("fail", "0"), "fail");
        assert_eq!(eval("unknown", ""), "unknown"); // no value: agent state stands
    }

    #[test]
    fn unknown_and_stale_states() {
        let p = posture(vec![check("firewall", "unknown", "high", "")]);
        let mut pol = CompliancePolicy::default();
        assert_eq!(
            evaluate(Some(&p), WIN, &pol, &[], 1_000_000).state,
            "unknown"
        );
        pol.unknown_is_noncompliant = true;
        let e = evaluate(Some(&p), WIN, &pol, &[], 1_000_000);
        assert_eq!((e.state, e.failing.len()), ("noncompliant", 1));
        let day = 86_400_000;
        assert_eq!(
            evaluate(Some(&p), WIN, &pol, &[], 1_000_000 + day + 1).state,
            "stale"
        );
        assert_eq!(evaluate(None, WIN, &pol, &[], 0).state, "not_evaluated");
    }

    #[test]
    fn policy_validation() {
        let ok = CompliancePolicy {
            rules: vec![rule("firewall", Some(PlatformName::Windows), Mode::Ignore)],
            min_os_version: MinVersions {
                windows: None,
                macos: Some("14.6".into()),
            },
            max_screen_lock_secs: Some(900),
            ..Default::default()
        };
        assert!(ok.validate().is_ok());
        let bad = [
            CompliancePolicy {
                rules: vec![rule("Fire wall", None, Mode::Ignore)],
                ..Default::default()
            },
            CompliancePolicy {
                rules: vec![
                    rule("a", None, Mode::Ignore),
                    rule("a", None, Mode::Required),
                ],
                ..Default::default()
            },
            CompliancePolicy {
                min_os_version: MinVersions {
                    windows: Some("latest".into()),
                    macos: None,
                },
                ..Default::default()
            },
            CompliancePolicy {
                max_screen_lock_secs: Some(0),
                ..Default::default()
            },
            CompliancePolicy {
                stale_after_secs: 5,
                ..Default::default()
            },
            CompliancePolicy {
                rules: (0..=MAX_RULES)
                    .map(|i| rule(&format!("c{i}"), None, Mode::Ignore))
                    .collect(),
                ..Default::default()
            },
        ];
        for b in bad {
            assert!(b.validate().is_err(), "{b:?}");
        }
    }

    #[test]
    fn version_parsing() {
        assert_eq!(compare_versions("14", "14.0.0"), Some(Ordering::Equal));
        assert_eq!(parse_version("1.2.3.4.5.6.7"), None);
        assert_eq!(parse_version("99999999999"), None);
        assert_eq!(parse_version("+1"), None);
    }
}
