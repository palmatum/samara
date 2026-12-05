// SPDX-License-Identifier: AGPL-3.0-or-later
//! The end-user status readout. Read-only by design: endpoints have no local
//! configuration, everything is managed on the backend.
//!
//! [`readout`] builds a display model from the files the service writes;
//! `samara-agent status` prints it and the `samara-tray` helper shows it in
//! the menu bar / notification area, so both always agree. Every string in
//! it has been through `display_safe`.

use anyhow::Result;

use crate::posture::Snapshot;
use crate::state::{Compliance, Enrollment, Status, Store};

/// Overall indicator (the tray icon colour).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    /// In sync and compliant (or nothing to report).
    Good,
    /// Needs a look: compliance unknown/stale/not evaluated, or local
    /// warnings with no verdict yet.
    Attention,
    /// Not compliant, or not syncing with the backend.
    Bad,
    /// Not enrolled, or waiting for the first sync.
    Inactive,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckRow {
    /// pass, fail, warn, unknown, n/a, ignored, FAIL (counted by the org)
    pub state: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Readout {
    pub health: Health,
    /// One line, e.g. "In sync · Compliant" (tooltip).
    pub headline: String,
    /// (label, value) in display order.
    pub rows: Vec<(&'static str, String)>,
    pub checks: Vec<CheckRow>,
}

pub fn readout(store: &Store, now: i64) -> Result<Readout> {
    let Some(enrollment) = store.enrollment()? else {
        return Ok(build(None, &Status::default(), None, now));
    };
    Ok(build(
        Some(&enrollment),
        &store.status()?,
        store.posture()?.as_ref(),
        now,
    ))
}

/// Pure part of [`readout`], for tests.
fn build(
    enrollment: Option<&Enrollment>,
    status: &Status,
    snap: Option<&Snapshot>,
    now: i64,
) -> Readout {
    let safe = samara_common::display_safe;
    let Some(enrollment) = enrollment else {
        return Readout {
            health: Health::Inactive,
            headline: "Not enrolled".into(),
            rows: vec![("Status", "Not enrolled".into())],
            checks: vec![],
        };
    };
    let mut rows = Vec::new();
    // Server-supplied strings are sanitised before reaching the screen.
    let org = status
        .organization_name
        .as_deref()
        .unwrap_or(&enrollment.organization_name);
    rows.push(("Organization", safe(org, 100)));
    rows.push(("Agent ID", safe(&enrollment.agent_id, 64)));
    rows.push(("Server", safe(&enrollment.server_addr, 255)));
    let sync = sync_state(status, now);
    rows.push(("Status", sync.into()));
    rows.push((
        "Last sync",
        status.last_sync_ms.map_or("never".into(), |t| ago(now - t)),
    ));
    rows.push(("Policy version", status.policy_version.to_string()));
    if let Some(s) = &status.sensor {
        rows.push(("Process sensor", safe(s, 200)));
    }
    if let Some(t) = status.cert_not_after_ms {
        rows.push((
            "Cert expires",
            format!("in {}", ago(t - now).trim_end_matches(" ago")),
        ));
    }
    let in_sync = sync == "In sync";
    let compliance = status.compliance.as_ref();
    if let Some(c) = compliance {
        // The verdict comes from the backend; don't present an old one as
        // current.
        let when = if in_sync { "" } else { " (as of last sync)" };
        rows.push((
            "Compliance",
            format!("{}{when}", compliance_label(&c.state)),
        ));
    }
    let mut checks = Vec::new();
    let mut attention = 0;
    match snap {
        None => rows.push(("Device health", "not checked yet".into())),
        Some(snap) => {
            for c in &snap.checks {
                let state = shown_state(c, compliance);
                if matches!(state, "fail" | "warn" | "FAIL") {
                    attention += 1;
                }
                checks.push(CheckRow {
                    state: safe(state, 7),
                    title: safe(&c.title, 30),
                    detail: safe(&c.detail, 120),
                });
            }
            let summary = if snap.checks.iter().all(|c| c.state == "n/a") {
                "not supported on this platform".to_string()
            } else {
                match attention {
                    0 => "OK".to_string(),
                    1 => "1 item needs attention".to_string(),
                    n => format!("{n} items need attention"),
                }
            };
            rows.push((
                "Device health",
                format!("{summary} (checked {})", ago(now - snap.checked_ms)),
            ));
        }
    }
    if let Some(err) = &status.last_error {
        rows.push(("Last error", safe(err, 300)));
    }

    let health = match (sync, compliance.map(|c| c.state.as_str())) {
        ("Waiting for first sync", _) => Health::Inactive,
        ("Out of sync", _) | (_, Some("noncompliant")) => Health::Bad,
        (_, Some("compliant")) => Health::Good,
        (_, Some(_)) => Health::Attention,
        (_, None) if attention > 0 => Health::Attention,
        (_, None) => Health::Good,
    };
    let verdict = match compliance {
        Some(c) => match c.state.as_str() {
            "compliant" => "Compliant",
            "noncompliant" => "Not compliant",
            "unknown" => "Compliance unknown",
            "stale" => "Compliance stale",
            _ => "Not evaluated yet",
        },
        None if attention > 0 => "Needs attention",
        None => "",
    };
    let headline = match verdict {
        "" => sync.to_string(),
        v => format!("{sync} · {v}"),
    };
    Readout {
        health,
        headline,
        rows,
        checks,
    }
}

pub fn print(store: &Store) -> Result<()> {
    println!("Samara agent {}", samara_common::VERSION);
    println!("  {}", samara_common::ATTRIBUTION);
    let r = readout(store, samara_common::now_ms())?;
    // Checks are listed right after the "Device health" summary row.
    for (label, value) in &r.rows {
        println!("  {:<17}{value}", format!("{label}:"));
        if *label == "Device health" {
            for c in &r.checks {
                println!("    [{:<7}] {:<30} {}", c.state, c.title, c.detail);
            }
        }
    }
    Ok(())
}

/// The org can ignore checks (e.g. a known third-party firewall): show what
/// the backend decided rather than alarming the user. "FAIL" marks checks
/// the backend counts against compliance.
fn shown_state<'a>(
    c: &'a crate::posture::SnapshotCheck,
    compliance: Option<&Compliance>,
) -> &'a str {
    match compliance {
        Some(x) if x.ignored.contains(&c.id) => "ignored",
        Some(x) if x.failing.contains(&c.id) => "FAIL",
        _ => c.state.as_str(),
    }
}

fn compliance_label(state: &str) -> &'static str {
    match state {
        "compliant" => "Compliant",
        "noncompliant" => "Not compliant (see items marked FAIL)",
        "unknown" => "Unknown (some checks could not be determined)",
        "stale" => "Stale (no recent report)",
        _ => "Not evaluated yet",
    }
}

pub(crate) fn sync_state(status: &Status, now: i64) -> &'static str {
    let Some(last) = status.last_sync_ms else {
        return "Waiting for first sync";
    };
    let window_ms = i64::from(status.heartbeat_secs.max(60)) * 3 * 1000;
    // A sync "in the future" (the clock went back) isn't recent: allow a
    // minute of adjustment, no more.
    if status.last_error.is_none() && (-60_000..=window_ms).contains(&(now - last)) {
        "In sync"
    } else {
        "Out of sync"
    }
}

fn ago(ms: i64) -> String {
    let s = (ms / 1000).max(0);
    match s {
        0..60 => format!("{s}s ago"),
        60..3600 => format!("{}m ago", s / 60),
        3600..86400 => format!("{}h {}m ago", s / 3600, (s % 3600) / 60),
        _ => format!("{}d ago", s / 86400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::posture::SnapshotCheck;

    fn enrolled() -> Enrollment {
        Enrollment {
            agent_id: "a1".into(),
            organization_id: "o1".into(),
            organization_name: "Acme\u{202e}gnp.exe".into(),
            server_addr: "agents.example.com:8443".into(),
            server_name: "agents.example.com".into(),
            enrolled_at_ms: 0,
        }
    }

    fn snap(states: &[(&str, &str)]) -> Snapshot {
        Snapshot {
            checked_ms: 1_000_000,
            checks: states
                .iter()
                .map(|(id, st)| SnapshotCheck {
                    id: id.to_string(),
                    title: id.to_string(),
                    state: st.to_string(),
                    detail: "\x1b[31mred".into(),
                })
                .collect(),
        }
    }

    fn synced(compliance: Option<&str>) -> Status {
        Status {
            heartbeat_secs: 60,
            last_sync_ms: Some(1_000_000),
            compliance: compliance.map(|s| Compliance {
                state: s.into(),
                failing: vec!["disk".into()],
                ignored: vec!["firewall".into()],
            }),
            ..Default::default()
        }
    }

    #[test]
    fn readout_health_and_headline() {
        let now = 1_010_000;
        let r = build(None, &Status::default(), None, now);
        assert_eq!(
            (r.health, r.headline.as_str()),
            (Health::Inactive, "Not enrolled")
        );

        let e = enrolled();
        let s = snap(&[("firewall", "fail"), ("disk", "pass"), ("sip", "pass")]);
        let r = build(Some(&e), &synced(Some("noncompliant")), Some(&s), now);
        assert_eq!(r.health, Health::Bad);
        assert_eq!(r.headline, "In sync · Not compliant");
        // Ignored firewall doesn't count; the org's failing disk does.
        let states: Vec<&str> = r.checks.iter().map(|c| c.state.as_str()).collect();
        assert_eq!(states, ["ignored", "FAIL", "pass"]);
        assert!(
            r.rows
                .iter()
                .any(|(l, v)| *l == "Device health" && v.starts_with("1 item"))
        );

        let ok = snap(&[("disk", "pass")]);
        let r = build(Some(&e), &synced(Some("compliant")), Some(&ok), now);
        assert_eq!(
            (r.health, r.headline.as_str()),
            (Health::Good, "In sync · Compliant")
        );
        for st in ["unknown", "stale", "not_evaluated"] {
            assert_eq!(
                build(Some(&e), &synced(Some(st)), Some(&ok), now).health,
                Health::Attention
            );
        }
        // No verdict yet: local warnings decide.
        let warn = snap(&[("x", "warn")]);
        assert_eq!(
            build(Some(&e), &synced(None), Some(&warn), now).health,
            Health::Attention
        );
        assert_eq!(
            build(Some(&e), &synced(None), Some(&ok), now).health,
            Health::Good
        );

        // Out of sync beats a (stale) compliant verdict.
        let late = build(
            Some(&e),
            &synced(Some("compliant")),
            Some(&ok),
            now + 600_000,
        );
        assert_eq!(late.health, Health::Bad);
        assert!(late.headline.starts_with("Out of sync"));
        let mut waiting = synced(None);
        waiting.last_sync_ms = None;
        assert_eq!(
            build(Some(&e), &waiting, None, now).health,
            Health::Inactive
        );
    }

    #[test]
    fn readout_strings_are_display_safe() {
        let r = build(
            Some(&enrolled()),
            &synced(None),
            Some(&snap(&[("x", "pass")])),
            1_010_000,
        );
        let all = r
            .rows
            .iter()
            .map(|(_, v)| v.clone())
            .chain(
                r.checks
                    .iter()
                    .flat_map(|c| [c.state.clone(), c.title.clone(), c.detail.clone()]),
            )
            .collect::<String>();
        assert!(
            !all.contains('\u{202e}') && !all.contains('\x1b'),
            "{all:?}"
        );
    }

    #[test]
    fn sync_state_rules() {
        let mut s = Status {
            heartbeat_secs: 60,
            ..Default::default()
        };
        assert_eq!(sync_state(&s, 1_000_000), "Waiting for first sync");
        s.last_sync_ms = Some(1_000_000);
        assert_eq!(sync_state(&s, 1_060_000), "In sync");
        assert_eq!(sync_state(&s, 1_000_000 + 181_000), "Out of sync");
        // A last sync in the future: a minute's clock adjustment is fine,
        // more isn't "in sync" for ever.
        assert_eq!(sync_state(&s, 1_000_000 - 60_000), "In sync");
        assert_eq!(sync_state(&s, 1_000_000 - 61_000), "Out of sync");
        s.last_error = Some("boom".into());
        assert_eq!(sync_state(&s, 1_000_000), "Out of sync");
    }

    #[test]
    fn ignored_checks_are_not_flagged() {
        use crate::posture::SnapshotCheck;
        use crate::state::Compliance;
        let c = |id: &str, state: &str| SnapshotCheck {
            id: id.into(),
            title: id.into(),
            state: state.into(),
            detail: String::new(),
        };
        let comp = Compliance {
            state: "noncompliant".into(),
            failing: vec!["os_version".into()],
            ignored: vec!["firewall".into()],
        };
        assert_eq!(shown_state(&c("firewall", "fail"), Some(&comp)), "ignored");
        assert_eq!(shown_state(&c("os_version", "pass"), Some(&comp)), "FAIL");
        assert_eq!(shown_state(&c("sip", "warn"), Some(&comp)), "warn");
        assert_eq!(shown_state(&c("firewall", "fail"), None), "fail");
    }

    #[test]
    fn formats_durations() {
        assert_eq!(ago(5_000), "5s ago");
        assert_eq!(ago(125_000), "2m ago");
        assert_eq!(ago(3_660_000), "1h 1m ago");
    }
}
