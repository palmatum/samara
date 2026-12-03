// SPDX-License-Identifier: AGPL-3.0-or-later
//! macOS posture checks.
//!
//! Parsers are platform-independent (unit-tested everywhere, against real
//! output captured from macOS 27); only [`collect`] runs on macOS. Each
//! parser matches **whole lines** of known output. Anything else is
//! UNKNOWN, never PASS, so an unexpected message, MDM notice or error text
//! can't be mistaken for a healthy state.

use std::collections::HashMap;

use samara_proto::v1::{CheckState, PostureCheck, Severity};

use super::exec::Output;
use super::{ToolResult, check, check_with_value, days_from_iso_date, unknown};

/// Pass if the screen locks within this many idle seconds (CIS: 15 min).
pub const MAX_LOCK_SECS: u64 = 900;
/// A pending macOS update offered longer ago than this fails.
pub const MAX_UPDATE_PENDING_DAYS: i64 = 30;
/// No successful update check in this many days is a warning.
pub const MAX_UPDATE_CHECK_AGE_DAYS: i64 = 14;

fn lines(o: &Output) -> impl Iterator<Item = &str> {
    o.stdout.lines().map(str::trim).filter(|l| !l.is_empty())
}

/// UNKNOWN for a run error, or for output that matched nothing; includes
/// stderr / exit status so the admin can see why.
fn unrecognised(id: &str, title: &str, sev: Severity, o: &Output) -> PostureCheck {
    let why = match (o.success, o.stderr.trim(), o.stdout.trim()) {
        (false, "", _) => "tool exited with an error".to_string(),
        (_, err, _) if !err.is_empty() => err.to_string(),
        (_, _, out) => format!("unrecognised output: {out}"),
    };
    unknown(id, title, sev, &why)
}

/// `socketfilterfw --getglobalstate`:
/// "Firewall is enabled. (State = 1)", "Firewall is disabled. (State = 0)",
/// "Firewall is blocking all non-essential incoming connections. (State = 2)"
pub fn firewall(r: &ToolResult) -> PostureCheck {
    let (id, title, sev) = ("firewall", "Firewall", Severity::High);
    let o = match r {
        Ok(o) => o,
        Err(e) => return unknown(id, title, sev, e),
    };
    for l in lines(o) {
        if !l.starts_with("Firewall is ") {
            continue;
        }
        let state = match state_number(l) {
            Some(0) => CheckState::Fail,
            Some(1 | 2) => CheckState::Pass,
            Some(_) => continue,
            None if l == "Firewall is disabled." => CheckState::Fail,
            None if l == "Firewall is enabled." => CheckState::Pass,
            None => continue,
        };
        return check(id, title, sev, state, l);
    }
    unrecognised(id, title, sev, o)
}

/// `socketfilterfw --getstealthmode`
pub fn stealth_mode(r: &ToolResult) -> PostureCheck {
    let (id, title, sev) = ("firewall_stealth", "Firewall stealth mode", Severity::Low);
    let o = match r {
        Ok(o) => o,
        Err(e) => return unknown(id, title, sev, e),
    };
    for l in lines(o) {
        let state = match l {
            "Firewall stealth mode is on" | "Stealth mode enabled" => CheckState::Pass,
            "Firewall stealth mode is off" | "Stealth mode disabled" => CheckState::Warn,
            _ => continue,
        };
        return check(id, title, sev, state, l);
    }
    unrecognised(id, title, sev, o)
}

/// `fdesetup status`
pub fn filevault(r: &ToolResult) -> PostureCheck {
    let (id, title, sev) = (
        "disk_encryption",
        "Disk encryption (FileVault)",
        Severity::High,
    );
    let o = match r {
        Ok(o) => o,
        Err(e) => return unknown(id, title, sev, e),
    };
    let all: Vec<&str> = lines(o).collect();
    let has = |p: &str| all.iter().find(|l| l.starts_with(p)).copied();
    let (state, detail) = if let Some(l) = has("Decryption in progress") {
        (CheckState::Fail, l)
    } else if let Some(l) = has("Encryption in progress") {
        (CheckState::Warn, l)
    } else if let Some(l) = has("FileVault is Off, but will be enabled") {
        (CheckState::Warn, l)
    } else if let Some(l) = all.iter().find(|l| **l == "FileVault is On.") {
        (CheckState::Pass, *l)
    } else if let Some(l) = all.iter().find(|l| **l == "FileVault is Off.") {
        (CheckState::Fail, *l)
    } else {
        return unrecognised(id, title, sev, o);
    };
    check(id, title, sev, state, detail)
}

/// `csrutil status`
pub fn sip(r: &ToolResult) -> PostureCheck {
    let (id, title, sev) = ("sip", "System Integrity Protection", Severity::High);
    let o = match r {
        Ok(o) => o,
        Err(e) => return unknown(id, title, sev, e),
    };
    for l in lines(o) {
        let Some(rest) = l.strip_prefix("System Integrity Protection status: ") else {
            continue;
        };
        let state = if rest.contains("(Custom Configuration)") {
            CheckState::Warn
        } else if rest == "enabled." {
            CheckState::Pass
        } else if rest == "disabled." {
            CheckState::Fail
        } else {
            continue;
        };
        return check(id, title, sev, state, l);
    }
    unrecognised(id, title, sev, o)
}

/// `spctl --status`
pub fn gatekeeper(r: &ToolResult) -> PostureCheck {
    let (id, title, sev) = ("gatekeeper", "Gatekeeper", Severity::Medium);
    let o = match r {
        Ok(o) => o,
        Err(e) => return unknown(id, title, sev, e),
    };
    for l in lines(o) {
        let state = match l {
            "assessments enabled" => CheckState::Pass,
            "assessments disabled" => CheckState::Fail,
            _ => continue,
        };
        return check(id, title, sev, state, l);
    }
    unrecognised(id, title, sev, o)
}

/// `sw_vers -productVersion`, e.g. "27.0.1". Informational: the backend
/// compares it with the org's minimum version.
pub fn os_version(r: &ToolResult) -> PostureCheck {
    let (id, title, sev) = ("os_version", "OS version", Severity::Medium);
    let o = match r {
        Ok(o) => o,
        Err(e) => return unknown(id, title, sev, e),
    };
    match lines(o).next() {
        Some(v) if super::is_dotted_version(v) => {
            check_with_value(id, title, sev, CheckState::Pass, &format!("macOS {v}"), v)
        }
        _ => unrecognised(id, title, sev, o),
    }
}

/// Screen lock = display sleep (`pmset -g`) + password delay
/// (`sysadminctl -screenLock status`, which prints to stderr). `value` is
/// the idle seconds until a password is required; "0" = never.
pub fn screen_lock(lock: &ToolResult, pmset: &ToolResult) -> PostureCheck {
    let (id, title, sev) = ("screen_lock", "Screen lock", Severity::Medium);
    let (lock, pmset) = match (lock, pmset) {
        (Ok(l), Ok(p)) => (l, p),
        (Err(e), _) | (_, Err(e)) => return unknown(id, title, sev, e),
    };
    // e.g. "2026-12-03 09:52:27.001 sysadminctl[27743:2787160] screenLock delay is 28800 seconds"
    let delay = format!("{}\n{}", lock.stderr, lock.stdout)
        .lines()
        .find_map(|l| {
            let msg = &l[l.find("screenLock ")?..];
            match msg.trim() {
                "screenLock delay is immediate" => Some(Some(0)),
                "screenLock is off" => Some(None),
                m => m
                    .strip_prefix("screenLock delay is ")?
                    .strip_suffix(" seconds")?
                    .parse::<u64>()
                    .ok()
                    .map(Some),
            }
        });
    let display_sleep_min = pmset.stdout.lines().find_map(|l| {
        let mut words = l.split_whitespace();
        (words.next()? == "displaysleep").then(|| words.next()?.parse::<u64>().ok())?
    });
    let (Some(delay), Some(sleep_min)) = (delay, display_sleep_min) else {
        return unknown(id, title, sev, "could not read screen lock settings");
    };
    let Some(delay) = delay else {
        return check_with_value(id, title, sev, CheckState::Fail, "Screen lock is off", "0");
    };
    if sleep_min == 0 {
        let msg = "Display never sleeps, so the screen never locks automatically";
        return check_with_value(id, title, sev, CheckState::Fail, msg, "0");
    }
    let total = sleep_min * 60 + delay;
    let state = if total <= MAX_LOCK_SECS {
        CheckState::Pass
    } else {
        CheckState::Fail
    };
    let detail = format!(
        "Locks after {total}s idle (display sleep {sleep_min} min + password delay {delay}s)"
    );
    check_with_value(id, title, sev, state, &detail, &total.to_string())
}

/// Pending updates from the Software Update preferences:
/// `RecommendedUpdates` (JSON via plutil), `FirstOfferDateDictionary`
/// (`defaults read`, product key -> date first offered) and
/// `LastSuccessfulDate`. `value` = days the oldest pending macOS update
/// has been available ("0" if none).
pub fn os_updates(
    recommended: &ToolResult,
    offers: &ToolResult,
    last_check: &ToolResult,
    today: i64,
) -> PostureCheck {
    let (id, title, sev) = ("os_updates", "OS updates", Severity::Medium);
    let rec = match recommended {
        Ok(o) if o.success => match serde_json::from_str::<Vec<serde_json::Value>>(o.stdout.trim())
        {
            Ok(v) => v,
            Err(_) => return unrecognised(id, title, sev, o),
        },
        // The key is absent when nothing has ever been recommended.
        Ok(o) if o.stderr.contains("No value at that key path") => vec![],
        Ok(o) => return unrecognised(id, title, sev, o),
        Err(e) => return unknown(id, title, sev, e),
    };
    let offered = offers
        .as_ref()
        .map(|o| parse_offer_dates(&o.stdout))
        .unwrap_or_default();
    let last_check_days = last_check
        .as_ref()
        .ok()
        .and_then(|o| days_from_iso_date(o.stdout.trim()))
        .map(|d| today - d);

    let name = |u: &serde_json::Value| {
        u.get("Display Name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    let (os, other): (Vec<_>, Vec<_>) = rec.iter().partition(|u| {
        u.get("MobileSoftwareUpdate").and_then(|v| v.as_bool()) == Some(true)
            || name(u).starts_with("macOS ")
    });
    if os.is_empty() {
        let others = match other.len() {
            0 => String::new(),
            n => format!("; {n} other update(s) available"),
        };
        return match last_check_days {
            Some(age) if age > MAX_UPDATE_CHECK_AGE_DAYS => check_with_value(
                id,
                title,
                sev,
                CheckState::Warn,
                &format!("No successful update check in {age} days{others}"),
                "0",
            ),
            Some(age) => check_with_value(
                id,
                title,
                sev,
                CheckState::Pass,
                &format!("macOS is up to date (checked {age}d ago){others}"),
                "0",
            ),
            None => unknown(id, title, sev, "last update check date unavailable"),
        };
    }
    let names: Vec<String> = os.iter().map(|u| name(u)).collect();
    // Without an offer date we can't tell how long the update has been
    // waiting; assuming "0 days" would keep the device at WARN forever.
    let Some(age) = os
        .iter()
        .filter_map(|u| u.get("Product Key").and_then(|v| v.as_str()))
        .filter_map(|k| offered.get(k))
        .map(|d| (today - d).max(0))
        .max()
    else {
        return unknown(
            id,
            title,
            sev,
            &format!("{} available; offer date unknown", names.join(", ")),
        );
    };
    let state = if age > MAX_UPDATE_PENDING_DAYS {
        CheckState::Fail
    } else {
        CheckState::Warn
    };
    let detail = format!("{} available for {age} days", names.join(", "));
    check_with_value(id, title, sev, state, &detail, &age.to_string())
}

/// Lines like `"MSU_UPDATE_26B131_patch_27.2.1_minor" = "2026-11-09 18:26:09 +0000";`
fn parse_offer_dates(text: &str) -> HashMap<String, i64> {
    text.lines()
        .filter_map(|l| {
            let (k, v) = l.trim().split_once(" = ")?;
            let k = k.trim().trim_matches('"');
            let v = v.trim().trim_end_matches(';').trim_matches('"');
            Some((k.to_string(), days_from_iso_date(v)?))
        })
        .collect()
}

/// Extract N from "(State = N)".
fn state_number(text: &str) -> Option<u32> {
    let rest = &text[text.find("(State = ")? + "(State = ".len()..];
    rest[..rest.find(')')?].trim().parse().ok()
}

#[cfg(target_os = "macos")]
pub async fn collect() -> Vec<PostureCheck> {
    use std::path::Path;

    use super::exec;
    const FW: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";
    const SU: &str = "/Library/Preferences/com.apple.SoftwareUpdate.plist";
    const SU_DOMAIN: &str = "/Library/Preferences/com.apple.SoftwareUpdate";
    let t = super::TOOL_TIMEOUT;
    let run = |p: &'static str, args: &'static [&'static str]| async move {
        exec::run(Path::new(p), args, t)
            .await
            .map_err(|e| format!("{e:#}"))
    };
    let (fw, stealth, fv, sip_r, gk, ver, lock, pm, rec, offers, last) = tokio::join!(
        run(FW, &["--getglobalstate"]),
        run(FW, &["--getstealthmode"]),
        run("/usr/bin/fdesetup", &["status"]),
        run("/usr/bin/csrutil", &["status"]),
        run("/usr/sbin/spctl", &["--status"]),
        run("/usr/bin/sw_vers", &["-productVersion"]),
        run("/usr/sbin/sysadminctl", &["-screenLock", "status"]),
        run("/usr/bin/pmset", &["-g"]),
        run(
            "/usr/bin/plutil",
            &["-extract", "RecommendedUpdates", "json", "-o", "-", SU]
        ),
        run(
            "/usr/bin/defaults",
            &["read", SU_DOMAIN, "FirstOfferDateDictionary"]
        ),
        run(
            "/usr/bin/plutil",
            &["-extract", "LastSuccessfulDate", "raw", "-o", "-", SU]
        ),
    );
    let today = samara_common::now_ms().div_euclid(86_400_000);
    vec![
        firewall(&fw),
        stealth_mode(&stealth),
        filevault(&fv),
        sip(&sip_r),
        gatekeeper(&gk),
        os_version(&ver),
        os_updates(&rec, &offers, &last, today),
        screen_lock(&lock, &pm),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(s: &str) -> ToolResult {
        Ok(Output {
            success: true,
            stdout: s.into(),
            stderr: String::new(),
        })
    }

    fn st(c: PostureCheck) -> CheckState {
        c.state()
    }

    #[test]
    fn firewall_outputs() {
        assert_eq!(
            st(firewall(&ok("Firewall is enabled. (State = 1)\n"))),
            CheckState::Pass
        );
        assert_eq!(
            st(firewall(&ok(
                "Firewall is blocking all non-essential incoming connections. (State = 2)"
            ))),
            CheckState::Pass
        );
        // Real macOS 27.0.1 output.
        assert_eq!(
            st(firewall(&ok("Firewall is disabled. (State = 0)\n"))),
            CheckState::Fail
        );
        assert_eq!(st(firewall(&ok("Firewall is disabled."))), CheckState::Fail);
        assert_eq!(st(firewall(&Err("timed out".into()))), CheckState::Unknown);
        assert_eq!(
            firewall(&ok("Firewall is enabled. (State = 1)")).detail,
            "Firewall is enabled. (State = 1)"
        );
    }

    #[test]
    fn unexpected_text_is_never_pass() {
        // Words that loose substring matching used to accept.
        for text in [
            "something new",
            "Firewall is not enabled",
            "Settings can only be changed on this Mac by an administrator",
            "Firewall stealth mode is ongoing",
            "This setting is managed: enabled by profile",
            "FileVault is Onboarding",
            "System Integrity Protection status: enabled (maybe)",
            "assessments enabled for some",
        ] {
            for c in [
                firewall(&ok(text)),
                stealth_mode(&ok(text)),
                filevault(&ok(text)),
                sip(&ok(text)),
                gatekeeper(&ok(text)),
            ] {
                assert_eq!(c.state(), CheckState::Unknown, "{text:?} -> {}", c.id);
            }
        }
        // Error text on stderr is shown, not parsed.
        let err = Ok(Output {
            success: false,
            stdout: String::new(),
            stderr: "Firewall is enabled. (State = 1)".into(),
        });
        let c = firewall(&err);
        assert_eq!(c.state(), CheckState::Unknown);
    }

    #[test]
    fn stealth_outputs() {
        assert_eq!(
            st(stealth_mode(&ok("Firewall stealth mode is on"))),
            CheckState::Pass
        );
        assert_eq!(
            st(stealth_mode(&ok("Stealth mode enabled"))),
            CheckState::Pass
        );
        assert_eq!(
            st(stealth_mode(&ok("Firewall stealth mode is off\n"))),
            CheckState::Warn
        );
        assert_eq!(
            st(stealth_mode(&ok("Stealth mode disabled"))),
            CheckState::Warn
        );
    }

    #[test]
    fn filevault_outputs() {
        assert_eq!(st(filevault(&ok("FileVault is On.\n"))), CheckState::Pass);
        assert_eq!(st(filevault(&ok("FileVault is Off.\n"))), CheckState::Fail);
        assert_eq!(
            st(filevault(&ok(
                "FileVault is Off, but will be enabled after the next restart."
            ))),
            CheckState::Warn
        );
        assert_eq!(
            st(filevault(&ok(
                "FileVault is On.\nEncryption in progress: Percent completed = 34.5"
            ))),
            CheckState::Warn
        );
        assert_eq!(
            st(filevault(&ok(
                "FileVault is On.\nDecryption in progress: Percent completed = 80"
            ))),
            CheckState::Fail
        );
        assert_eq!(st(filevault(&ok(""))), CheckState::Unknown);
    }

    #[test]
    fn sip_outputs() {
        assert_eq!(
            st(sip(&ok("System Integrity Protection status: enabled.\n"))),
            CheckState::Pass
        );
        assert_eq!(
            st(sip(&ok("System Integrity Protection status: disabled."))),
            CheckState::Fail
        );
        let custom = "System Integrity Protection status: unknown (Custom Configuration).\n\nConfiguration:\n\tApple Internal: disabled\n";
        assert_eq!(st(sip(&ok(custom))), CheckState::Warn);
        assert_eq!(
            st(sip(&ok(
                "System Integrity Protection status: enabled (Custom Configuration)."
            ))),
            CheckState::Warn
        );
    }

    #[test]
    fn gatekeeper_outputs() {
        assert_eq!(
            st(gatekeeper(&ok("assessments enabled\n"))),
            CheckState::Pass
        );
        assert_eq!(
            st(gatekeeper(&ok("\nassessments disabled"))),
            CheckState::Fail
        );
        assert_eq!(
            st(gatekeeper(&ok("spctl: unknown option"))),
            CheckState::Unknown
        );
    }

    #[test]
    fn os_version_output() {
        let c = os_version(&ok("27.0.1\n"));
        assert_eq!(
            (c.state(), c.value.as_str(), c.detail.as_str()),
            (CheckState::Pass, "27.0.1", "macOS 27.0.1")
        );
        assert_eq!(st(os_version(&ok("27.0 beta"))), CheckState::Unknown);
    }

    fn lock_out(stderr: &str) -> ToolResult {
        Ok(Output {
            success: true,
            stdout: String::new(),
            stderr: stderr.into(),
        })
    }

    const PMSET: &str = "System-wide power settings:\nCurrently in use:\n Sleep On Power Button 1\n sleep                0 (sleep prevented by caffeinate, caffeinate)\n displaysleep         10\n";

    #[test]
    fn screen_lock_outputs() {
        // Real macOS 27.0.1 output: 10 min display sleep + 8 h password delay.
        let real = lock_out(
            "2026-12-03 09:52:27.001 sysadminctl[27743:2787160] screenLock delay is 28800 seconds\n",
        );
        let c = screen_lock(&real, &ok(PMSET));
        assert_eq!((c.state(), c.value.as_str()), (CheckState::Fail, "29400"));
        let immediate =
            lock_out("2026-12-03 09:52:27.001 sysadminctl[1:2] screenLock delay is immediate");
        let c = screen_lock(&immediate, &ok(PMSET));
        assert_eq!((c.state(), c.value.as_str()), (CheckState::Pass, "600"));
        let off = lock_out("2026-12-03 09:52:27.001 sysadminctl[1:2] screenLock is off");
        assert_eq!(screen_lock(&off, &ok(PMSET)).value, "0");
        assert_eq!(st(screen_lock(&off, &ok(PMSET))), CheckState::Fail);
        let never = ok(" displaysleep         0\n");
        assert_eq!(st(screen_lock(&immediate, &never)), CheckState::Fail);
        assert_eq!(
            st(screen_lock(&lock_out("garbage"), &ok(PMSET))),
            CheckState::Unknown
        );
        assert_eq!(
            st(screen_lock(&immediate, &ok("no power info"))),
            CheckState::Unknown
        );
    }

    // Real output from macOS 27.0.1 (abridged).
    const RECOMMENDED: &str = r#"[{"Identifier":"Command Line Tools for Xcode 27.2","Display Name":"Command Line Tools for Xcode 27.2","Product Key":"142-50405","Display Version":"27.2"},{"Identifier":"MSU_UPDATE_26B131_patch_27.2.1_minor","Display Name":"macOS 27.2.1","MobileSoftwareUpdate":true,"Product Key":"MSU_UPDATE_26B131_patch_27.2.1_minor","Display Version":"27.2.1"}]"#;
    const OFFERS: &str = "{\n    \"MSU_UPDATE_26A434_patch_27.0.1_major\" = \"2026-10-02 18:04:18 +0000\";\n    \"MSU_UPDATE_26B123_patch_27.2_minor\" = \"2026-10-29 14:23:06 +0000\";\n    \"MSU_UPDATE_26B131_patch_27.2.1_minor\" = \"2026-11-09 18:26:09 +0000\";\n}\n";

    #[test]
    fn os_updates_outputs() {
        let today = days_from_iso_date("2026-12-03").unwrap();
        let last = ok("2026-12-03T00:59:00Z\n");
        let c = os_updates(&ok(RECOMMENDED), &ok(OFFERS), &last, today);
        assert_eq!((c.state(), c.value.as_str()), (CheckState::Warn, "24"));
        assert_eq!(c.detail, "macOS 27.2.1 available for 24 days");
        let later = os_updates(&ok(RECOMMENDED), &ok(OFFERS), &last, today + 7);
        assert_eq!(later.state(), CheckState::Fail);

        // Only non-OS updates pending: up to date.
        let tools =
            r#"[{"Display Name":"Command Line Tools for Xcode 27.2","Product Key":"142-50405"}]"#;
        let c = os_updates(&ok(tools), &ok(OFFERS), &last, today);
        assert_eq!(c.state(), CheckState::Pass);
        assert!(c.detail.contains("1 other update"));
        let stale = os_updates(&ok("[]"), &ok(""), &ok("2026-11-01T00:00:00Z"), today);
        assert_eq!(stale.state(), CheckState::Warn);
        let missing_key = Ok(Output {
            success: false,
            stdout: String::new(),
            stderr: "...: Could not extract value, error: No value at that key path or invalid key path: RecommendedUpdates".into(),
        });
        assert_eq!(
            os_updates(&missing_key, &ok(""), &last, today).state(),
            CheckState::Pass
        );
        assert_eq!(
            os_updates(&ok("not json"), &ok(""), &last, today).state(),
            CheckState::Unknown
        );
        assert_eq!(
            os_updates(&ok("[]"), &ok(""), &Err("x".into()), today).state(),
            CheckState::Unknown
        );
        // An OS update pending with no known offer date must not sit at
        // WARN forever: unknown (fail-closed under unknown_is_noncompliant).
        for offers in [ok(""), Err("defaults failed".into())] {
            assert_eq!(
                os_updates(&ok(RECOMMENDED), &offers, &last, today).state(),
                CheckState::Unknown
            );
        }
    }
}
