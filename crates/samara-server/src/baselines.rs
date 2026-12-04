// SPDX-License-Identifier: AGPL-3.0-or-later
//! Starter rulesets ("baselines") for common frameworks, which an admin can
//! load into the console's policy forms, change and save. A baseline is
//! never applied by itself: saving goes through the same validated,
//! role-checked PUTs as any other policy edit.
//!
//! The rulesets are written for Samara and cite framework control IDs only
//! (SOC 2 trust services criteria, HIPAA Security Rule sections); see
//! docs/baselines.md. They are compiled in and checked by the tests below.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

use crate::compliance::CompliancePolicy;
use crate::detect::DetectionPolicy;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    pub id: String,
    pub title: String,
    /// The framework it maps to, e.g. "HIPAA Security Rule (45 CFR ...)".
    pub framework: String,
    pub description: String,
    /// The framework controls the baseline supports, by ID.
    pub framework_refs: Vec<String>,
    /// The framework requirements the baseline maps to, in order.
    pub requirements: Vec<Requirement>,
    pub compliance: CompliancePolicy,
    pub detections: DetectionPolicy,
    /// For each check, setting or rule id: the control IDs it supports.
    pub notes: BTreeMap<String, Vec<String>>,
}

/// One requirement of a framework, in Samara's own words: its ID (a CFR
/// section, a SOC 2 criterion), a short title, and how Samara supports it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Requirement {
    pub id: String,
    pub title: String,
    pub how: String,
}

const BASELINES_JSON: &str = include_str!("baselines.json");

pub static BASELINES: LazyLock<Vec<Baseline>> = LazyLock::new(|| {
    serde_json::from_str(BASELINES_JSON).expect("baselines.json is valid (see the tests)")
});

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compliance;
    use crate::detect::BUILTIN;

    /// Settings that `notes` may describe besides checks and rules.
    const NOTE_SETTINGS: &[&str] = &[
        "min_os_version",
        "max_screen_lock_secs",
        "unknown_is_noncompliant",
        "stale_after_secs",
    ];

    #[test]
    fn baselines_parse_and_validate() {
        assert!(BASELINES.len() >= 2);
        for b in BASELINES.iter() {
            b.compliance
                .validate()
                .unwrap_or_else(|e| panic!("{}: {e}", b.id));
            assert!(
                b.compliance.warnings().is_empty(),
                "{}: {:?}",
                b.id,
                b.compliance.warnings()
            );
            b.detections
                .validate()
                .unwrap_or_else(|e| panic!("{}: {e}", b.id));
            assert_eq!(b.compliance.version, 0);
            assert_eq!(b.detections.version, 0);
        }
    }

    #[test]
    fn baselines_are_well_formed() {
        let mut ids: Vec<&str> = BASELINES.iter().map(|b| b.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), BASELINES.len(), "duplicate baseline id");
        for b in BASELINES.iter() {
            assert!(
                !b.id.is_empty()
                    && b.id
                        .bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()),
                "{}",
                b.id
            );
            assert!(samara_common::valid_name(&b.title), "{}", b.id);
            assert!(
                (1..=300).contains(&b.description.chars().count()),
                "{}",
                b.id
            );
            assert!(!b.framework_refs.is_empty(), "{}", b.id);
            // Every check is set per platform: a missing report then counts
            // as unknown (and fails with unknown_is_noncompliant).
            for r in &b.compliance.rules {
                assert!(
                    r.platform.is_some(),
                    "{}: {} has no platform",
                    b.id,
                    r.check
                );
            }
            for r in &b.detections.rules {
                assert!(!BUILTIN.iter().any(|x| x.id == r.id), "{}: {}", b.id, r.id);
            }
        }
    }

    #[test]
    fn every_note_names_something_in_its_baseline() {
        for b in BASELINES.iter() {
            for (key, refs) in &b.notes {
                let known = b.compliance.rules.iter().any(|r| &r.check == key)
                    || b.detections.rules.iter().any(|r| &r.id == key)
                    || NOTE_SETTINGS.contains(&key.as_str());
                assert!(known, "{}: note for unknown {key}", b.id);
                assert!(!refs.is_empty(), "{}: empty note for {key}", b.id);
            }
            // And everything the baseline sets is explained.
            for r in &b.detections.rules {
                assert!(
                    b.notes.contains_key(&r.id),
                    "{}: no note for {}",
                    b.id,
                    r.id
                );
            }
            for r in &b.compliance.rules {
                assert!(
                    b.notes.contains_key(&r.check),
                    "{}: no note for {}",
                    b.id,
                    r.check
                );
            }
            // Including every setting it sets: the console judges a
            // requirement only by what its notes list.
            let c = &b.compliance;
            for (setting, set) in [
                (
                    "min_os_version",
                    c.min_os_version.windows.is_some() || c.min_os_version.macos.is_some(),
                ),
                ("max_screen_lock_secs", c.max_screen_lock_secs.is_some()),
                ("unknown_is_noncompliant", c.unknown_is_noncompliant),
                ("stale_after_secs", c.stale_after_secs != 0),
            ] {
                assert!(
                    !set || b.notes.contains_key(setting),
                    "{}: no note for {setting}",
                    b.id
                );
            }
        }
    }

    #[test]
    fn requirements_and_notes_agree() {
        for b in BASELINES.iter() {
            let reqs: Vec<&str> = b.requirements.iter().map(|r| r.id.as_str()).collect();
            let mut sorted = reqs.clone();
            sorted.sort_unstable();
            sorted.dedup();
            assert_eq!(sorted.len(), reqs.len(), "{}: duplicate requirement", b.id);
            for r in &b.requirements {
                assert!(samara_common::valid_name(&r.title), "{}: {}", b.id, r.id);
                assert!(
                    (1..=200).contains(&r.how.chars().count()),
                    "{}: {}",
                    b.id,
                    r.id
                );
                // Each requirement is backed by at least one check, setting or rule.
                assert!(
                    b.notes.values().any(|refs| refs.contains(&r.id)),
                    "{}: nothing supports {}",
                    b.id,
                    r.id
                );
            }
            for (key, refs) in &b.notes {
                for r in refs {
                    assert!(
                        reqs.contains(&r.as_str()),
                        "{}: {key} cites unlisted {r}",
                        b.id
                    );
                }
            }
            for r in &b.framework_refs {
                assert!(
                    reqs.contains(&r.as_str()),
                    "{}: headline ref {r} unlisted",
                    b.id
                );
            }
        }
    }

    #[test]
    fn hipaa_is_at_least_as_strict_as_soc2() {
        let get = |id: &str| BASELINES.iter().find(|b| b.id == id).unwrap();
        let (soc2, hipaa) = (get("soc2"), get("hipaa"));
        assert!(hipaa.compliance.unknown_is_noncompliant);
        assert!(
            hipaa.compliance.max_screen_lock_secs.unwrap()
                <= soc2.compliance.max_screen_lock_secs.unwrap()
        );
        for r in &soc2.compliance.rules {
            if r.mode == compliance::Mode::Required {
                assert!(
                    hipaa.compliance.rules.iter().any(|h| h.check == r.check
                        && h.platform == r.platform
                        && h.mode == compliance::Mode::Required),
                    "{} {:?} required in soc2 but not hipaa",
                    r.check,
                    r.platform
                );
            }
        }
    }
}
