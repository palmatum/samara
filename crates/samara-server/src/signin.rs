// SPDX-License-Identifier: AGPL-3.0-or-later
//! Sign-in activity: agents report people signing in to, out of, locking
//! and unlocking a device, failed attempts, and switching user (sudo, su).
//! The server keeps a bounded, structured record per device (log-in
//! monitoring, HIPAA 164.308(a)(5)(ii)(C); SOC 2 CC6.1, CC7.2) and matches
//! it against `sign_in` detection rules, such as the built-in alert on
//! repeated failures (see [`crate::detect`]).
//!
//! Self-reported like all telemetry (boundary B6): every field is the
//! agent's word, cleaned and bounded here before it is stored or shown.

use samara_proto::v1::{SessionEvent, session_event};
use serde::{Deserialize, Serialize};

/// Longest user, method, source and session id kept, in characters.
pub const MAX_NAME: usize = 256;
/// Longest detail kept.
pub const MAX_DETAIL: usize = 512;
/// Methods agents report; anything else is stored as "other".
pub const METHODS: &[&str] = &[
    "console",
    "remote_desktop",
    "ssh",
    "screen_sharing",
    "network",
    "sudo",
    "su",
    "other",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Logon,
    Logoff,
    Lock,
    Unlock,
    LogonFailed,
    Elevation,
    ElevationFailed,
}

impl Kind {
    pub const ALL: [Kind; 7] = [
        Kind::Logon,
        Kind::Logoff,
        Kind::Lock,
        Kind::Unlock,
        Kind::LogonFailed,
        Kind::Elevation,
        Kind::ElevationFailed,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Kind::Logon => "logon",
            Kind::Logoff => "logoff",
            Kind::Lock => "lock",
            Kind::Unlock => "unlock",
            Kind::LogonFailed => "logon_failed",
            Kind::Elevation => "elevation",
            Kind::ElevationFailed => "elevation_failed",
        }
    }

    pub fn from_label(s: &str) -> Option<Self> {
        Kind::ALL.into_iter().find(|k| k.label() == s)
    }

    fn of(k: i32) -> Option<Self> {
        use session_event::Kind as K;
        Some(match K::try_from(k).ok()? {
            K::Logon => Kind::Logon,
            K::Logoff => Kind::Logoff,
            K::Lock => Kind::Lock,
            K::Unlock => Kind::Unlock,
            K::LogonFailed => Kind::LogonFailed,
            K::Elevation => Kind::Elevation,
            K::ElevationFailed => Kind::ElevationFailed,
            K::Unspecified => return None,
        })
    }

    pub fn failed(self) -> bool {
        matches!(self, Kind::LogonFailed | Kind::ElevationFailed)
    }
}

/// One sign-in event, as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignIn {
    pub kind: Kind,
    /// When the agent says it happened, never later than it arrived.
    pub timestamp_ms: i64,
    pub received_ms: i64,
    pub user: String,
    pub method: String,
    pub source: String,
    pub detail: String,
    pub session_id: String,
}

impl SignIn {
    /// A reported event, cleaned and bounded; `None` without a known kind.
    pub fn from_report(e: &SessionEvent, timestamp_ms: i64, received_ms: i64) -> Option<Self> {
        let kind = Kind::of(e.kind)?;
        let clean = |s: &str, max| samara_common::display_safe(s.trim(), max);
        let method = clean(&e.method, MAX_NAME).to_ascii_lowercase();
        let method = if METHODS.contains(&method.as_str()) {
            method
        } else {
            "other".to_string()
        };
        Some(SignIn {
            kind,
            // A future timestamp would keep the event "recent" forever.
            timestamp_ms: timestamp_ms.clamp(0, received_ms),
            received_ms,
            user: clean(&e.user, MAX_NAME),
            method,
            source: clean(&e.source, MAX_NAME),
            detail: clean(&e.detail, MAX_DETAIL),
            session_id: clean(&e.session_id, MAX_NAME),
        })
    }

    /// One line for the event log.
    pub fn summary(&self) -> String {
        let what = match self.kind {
            Kind::Logon => "signed in",
            Kind::Logoff => "signed out",
            Kind::Lock => "locked",
            Kind::Unlock => "unlocked",
            Kind::LogonFailed => "sign-in failed",
            Kind::Elevation => "switched user",
            Kind::ElevationFailed => "switching user failed",
        };
        let mut s = format!(
            "sign-in: {} {what} via {}",
            or_unknown(&self.user),
            self.method
        );
        if !self.source.is_empty() {
            s.push_str(&format!(" from {}", self.source));
        }
        if !self.detail.is_empty() {
            s.push_str(&format!(" ({})", self.detail));
        }
        s
    }
}

fn or_unknown(s: &str) -> &str {
    if s.is_empty() { "(unknown user)" } else { s }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(kind: session_event::Kind) -> SessionEvent {
        SessionEvent {
            kind: kind as i32,
            user: "alice".into(),
            method: "ssh".into(),
            source: "10.0.0.5".into(),
            detail: "wrong password".into(),
            session_id: "42".into(),
        }
    }

    #[test]
    fn reports_are_cleaned_and_bounded() {
        let mut e = ev(session_event::Kind::LogonFailed);
        e.user = format!("  {}\u{1b}[2J\u{202e}  ", "u".repeat(10_000));
        e.method = "SSH".into();
        e.detail = "d\n".repeat(10_000);
        let s = SignIn::from_report(&e, 5, 10).unwrap();
        assert_eq!(s.kind, Kind::LogonFailed);
        assert!(s.user.chars().count() <= MAX_NAME);
        assert!(!s.user.contains('\u{1b}') && !s.user.contains('\u{202e}'));
        assert!(s.detail.chars().count() <= MAX_DETAIL);
        assert!(!s.detail.contains('\n'));
        // Methods are a fixed vocabulary.
        assert_eq!(s.method, "ssh");
        e.method = "<script>".into();
        assert_eq!(SignIn::from_report(&e, 5, 10).unwrap().method, "other");
        // No kind, no record.
        e.kind = 0;
        assert!(SignIn::from_report(&e, 5, 10).is_none());
        e.kind = 99;
        assert!(SignIn::from_report(&e, 5, 10).is_none());
    }

    #[test]
    fn timestamps_are_never_in_the_future() {
        let e = ev(session_event::Kind::Logon);
        assert_eq!(
            SignIn::from_report(&e, i64::MAX, 1_000)
                .unwrap()
                .timestamp_ms,
            1_000
        );
        assert_eq!(SignIn::from_report(&e, -5, 1_000).unwrap().timestamp_ms, 0);
        assert_eq!(
            SignIn::from_report(&e, 900, 1_000).unwrap().timestamp_ms,
            900
        );
    }

    #[test]
    fn kinds_round_trip() {
        for k in Kind::ALL {
            assert_eq!(Kind::from_label(k.label()), Some(k));
            let json = serde_json::to_value(k).unwrap();
            assert_eq!(json, k.label());
        }
        assert!(Kind::LogonFailed.failed() && Kind::ElevationFailed.failed());
        assert!(!Kind::Logon.failed());
        let s = SignIn::from_report(&ev(session_event::Kind::LogonFailed), 1, 2).unwrap();
        assert_eq!(
            s.summary(),
            "sign-in: alice sign-in failed via ssh from 10.0.0.5 (wrong password)"
        );
    }
}
