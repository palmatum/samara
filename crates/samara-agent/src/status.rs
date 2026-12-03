// SPDX-License-Identifier: AGPL-3.0-or-later
//! The end-user status readout. Read-only by design: endpoints have no local
//! configuration, everything is managed on the backend.

use anyhow::Result;

use crate::state::Store;

pub fn print(store: &Store) -> Result<()> {
    println!("Samara agent {}", samara_common::VERSION);
    println!("  {}", samara_common::ATTRIBUTION);
    let Some(enrollment) = store.enrollment()? else {
        println!("  Status:          Not enrolled");
        return Ok(());
    };
    let status = store.status()?;
    let now = samara_common::now_ms();
    // Server-supplied strings are sanitised before reaching the terminal.
    let org = samara_common::display_safe(
        status
            .organization_name
            .as_deref()
            .unwrap_or(&enrollment.organization_name),
        100,
    );

    println!("  Organization:    {org}");
    println!("  Agent ID:        {}", enrollment.agent_id);
    println!("  Server:          {}", enrollment.server_addr);
    println!("  Status:          {}", sync_state(&status, now));
    match status.last_sync_ms {
        Some(t) => println!("  Last sync:       {}", ago(now - t)),
        None => println!("  Last sync:       never"),
    }
    println!("  Policy version:  {}", status.policy_version);
    if let Some(t) = status.cert_not_after_ms {
        println!(
            "  Cert expires:    in {}",
            ago(t - now).trim_end_matches(" ago")
        );
    }
    let in_sync = sync_state(&status, now) == "In sync";
    print_posture(store, status.compliance.as_ref(), in_sync, now)?;
    if let Some(err) = &status.last_error {
        println!(
            "  Last error:      {}",
            samara_common::display_safe(err, 300)
        );
    }
    Ok(())
}

fn print_posture(
    store: &Store,
    compliance: Option<&crate::state::Compliance>,
    in_sync: bool,
    now: i64,
) -> Result<()> {
    if let Some(c) = compliance {
        // The verdict comes from the backend; don't present an old one as
        // current.
        let when = if in_sync { "" } else { " (as of last sync)" };
        println!("  Compliance:      {}{when}", compliance_label(&c.state));
    }
    let Some(snap) = store.posture()? else {
        println!("  Device health:   not checked yet");
        return Ok(());
    };
    let attention = snap
        .checks
        .iter()
        .filter(|c| matches!(shown_state(c, compliance), "fail" | "warn" | "FAIL"))
        .count();
    let summary = if snap.checks.iter().all(|c| c.state == "n/a") {
        "not supported on this platform".to_string()
    } else {
        match attention {
            0 => "OK".to_string(),
            1 => "1 item needs attention".to_string(),
            n => format!("{n} items need attention"),
        }
    };
    println!(
        "  Device health:   {summary} (checked {})",
        ago(now - snap.checked_ms)
    );
    for c in &snap.checks {
        let state = shown_state(c, compliance);
        // posture.toml lives in the protected data dir, but sanitise anyway:
        // it is printed to a terminal.
        println!(
            "    [{:<7}] {:<30} {}",
            samara_common::display_safe(state, 7),
            samara_common::display_safe(&c.title, 30),
            samara_common::display_safe(&c.detail, 120)
        );
    }
    Ok(())
}

/// The org can ignore checks (e.g. a known third-party firewall): show what
/// the backend decided rather than alarming the user. "FAIL" marks checks
/// the backend counts against compliance.
fn shown_state<'a>(
    c: &'a crate::posture::SnapshotCheck,
    compliance: Option<&crate::state::Compliance>,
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

fn sync_state(status: &crate::state::Status, now: i64) -> &'static str {
    let Some(last) = status.last_sync_ms else {
        return "Waiting for first sync";
    };
    let window_ms = i64::from(status.heartbeat_secs.max(60)) * 3 * 1000;
    if status.last_error.is_none() && now - last <= window_ms {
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
    use crate::state::Status;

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
