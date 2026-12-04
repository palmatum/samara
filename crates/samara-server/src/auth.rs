// SPDX-License-Identifier: AGPL-3.0-or-later
//! Admin authentication and authorization (boundary B4).
//!
//! Two ways in:
//! * a **bearer token** (break-glass / automation): configured as SHA-256
//!   hashes, compared in constant time, acts as a global owner;
//! * an **SSO session** (see `oidc.rs`): an HttpOnly, `SameSite=Strict`,
//!   `__Host-` cookie naming a server-side session. Every state-changing
//!   request on a session also needs its CSRF token in a header.
//!
//! What a principal may do comes from the server's own config: each admin
//! email has one role, optionally limited to some organizations. Every API
//! route has an entry in [`required_role`]; a route without one is refused
//! for everyone.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Result, bail, ensure};
use axum::http::Method;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::oidc::{self, Provider};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Read everything in its organizations.
    Viewer,
    /// Also: enrollment tokens, revoking agents, acknowledging alerts.
    Operator,
    /// Also: agent policy and compliance rules.
    PolicyAdmin,
    /// Also: creating organizations. Always global.
    Owner,
}

/// `[[admins]]` in samara-server.toml.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminEntry {
    pub email: String,
    pub role: Role,
    /// Organization ids this admin may see. Omitted: all organizations.
    pub orgs: Option<Vec<String>>,
}

#[derive(Debug, Clone)]
struct Grant {
    role: Role,
    orgs: Option<Arc<HashSet<String>>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Via {
    Token,
    Session { csrf: String },
}

/// Who is making an admin request, and what they may do.
#[derive(Debug, Clone)]
pub struct Principal {
    /// An email, or `admin-token`.
    pub who: String,
    pub role: Role,
    /// `None`: every organization.
    pub orgs: Option<Arc<HashSet<String>>>,
    pub via: Via,
}

impl Principal {
    pub fn sees_org(&self, org: &str) -> bool {
        self.orgs.as_ref().is_none_or(|o| o.contains(org))
    }
}

/// The minimum role for each admin API route (`route` is the matched path
/// below `/api/v1`). `None` means the route is unclassified and refused.
pub fn required_role(method: &Method, route: &str) -> Option<Role> {
    use Role::*;
    let read = method == Method::GET;
    Some(match route {
        "/orgs" if read => Viewer,
        "/orgs" if method == Method::POST => Owner,
        "/orgs/{org}/enrollment-tokens" if read => Viewer,
        "/orgs/{org}/enrollment-tokens" if method == Method::POST => Operator,
        "/orgs/{org}/enrollment-tokens/{id}/revoke" if method == Method::POST => Operator,
        "/orgs/{org}/agents" if read => Viewer,
        "/orgs/{org}/agents/{id}/revoke" if method == Method::POST => Operator,
        "/orgs/{org}/agents/{id}/posture" if read => Viewer,
        "/orgs/{org}/agents/{id}/compliance" if read => Viewer,
        "/orgs/{org}/compliance" if read => Viewer,
        "/orgs/{org}/compliance" if method == Method::PUT => PolicyAdmin,
        "/orgs/{org}/exceptions" if read => Viewer,
        // Accepting a failing check changes compliance, like the policy.
        "/orgs/{org}/exceptions" if method == Method::POST => PolicyAdmin,
        "/orgs/{org}/exceptions/{id}/revoke" if method == Method::POST => PolicyAdmin,
        // Who signed in to the org's devices (not to this console).
        "/orgs/{org}/sign-ins" if read => Viewer,
        "/orgs/{org}/alerts" if read => Viewer,
        "/orgs/{org}/alerts/{id}/acknowledge" if method == Method::POST => Operator,
        "/orgs/{org}/alerts/{id}/resolve" if method == Method::POST => Operator,
        "/orgs/{org}/detections" if read => Viewer,
        "/orgs/{org}/detections" if method == Method::PUT => PolicyAdmin,
        "/orgs/{org}/policy" if read => Viewer,
        "/orgs/{org}/policy" if method == Method::PUT => PolicyAdmin,
        // The browser extension's rules, part of the policy.
        "/orgs/{org}/browser" if read => Viewer,
        "/orgs/{org}/browser" if method == Method::PUT => PolicyAdmin,
        "/orgs/{org}/events" if read => Viewer,
        // Masked samples and full paths of what left the org's devices.
        "/orgs/{org}/dlp/findings" if read => Viewer,
        "/dlp/classifiers" if read => Viewer,
        "/orgs/{org}/audit" if read => Viewer,
        // Includes events outside any organization (sign-ins, new orgs).
        "/audit" if read => Owner,
        // Static starter rulesets, the same for everyone.
        "/baselines" if read => Viewer,
        // Where this org's enrollment URLs send devices.
        "/orgs/{org}/settings" if read => Viewer,
        "/orgs/{org}/settings" if method == Method::PUT => Owner,
        _ => return None,
    })
}

pub const SESSION_COOKIE: &str = "__Host-samara_session";
pub const LOGIN_COOKIE: &str = "__Host-samara_login";
pub const CSRF_HEADER: &str = "x-samara-csrf";
/// Sent by the console on automatic refreshes: such requests are served but
/// don't count as activity, so an unattended console still idles out.
pub const BACKGROUND_HEADER: &str = "x-samara-background";

/// A sign-in must complete within this time.
pub const LOGIN_TTL: Duration = Duration::from_secs(600);
/// Bounds on in-memory state. Oldest entries are evicted beyond these.
const MAX_PENDING: usize = 1024;
const MAX_SESSIONS: usize = 1024;

struct Pending {
    nonce: String,
    verifier: String,
    binding: [u8; 32],
    created: Instant,
}

struct Session {
    email: String,
    csrf: String,
    created: Instant,
    last: Instant,
}

/// A sign-in in progress, as handed to the browser.
pub struct LoginStart {
    pub state: String,
    pub nonce: String,
    pub verifier: String,
    /// Goes into [`LOGIN_COOKIE`]: binds the callback to this browser.
    pub binding: String,
}

fn hash(s: &str) -> [u8; 32] {
    Sha256::digest(s.as_bytes()).into()
}

pub struct Auth {
    token_hashes: Vec<[u8; 32]>,
    admins: HashMap<String, Grant>,
    pub oidc: Option<Provider>,
    session_ttl: Duration,
    idle_ttl: Duration,
    /// Keyed by SHA-256 of the state.
    pending: Mutex<HashMap<[u8; 32], Pending>>,
    /// Keyed by SHA-256 of the session id: the id itself is never stored.
    sessions: Mutex<HashMap<[u8; 32], Session>>,
}

impl Auth {
    /// Validate the admin configuration.
    pub fn new(
        token_hashes: Vec<[u8; 32]>,
        admins: &[AdminEntry],
        oidc: Option<oidc::Settings>,
    ) -> Result<Self> {
        let mut map = HashMap::new();
        for a in admins {
            let email = a.email.trim().to_ascii_lowercase();
            ensure!(
                email.contains('@') && !email.contains(char::is_whitespace),
                "admins: {:?} is not an email address",
                a.email
            );
            let orgs = match &a.orgs {
                None => None,
                Some(o) if o.is_empty() => {
                    bail!("admins: {email}: orgs is empty (omit it for all)")
                }
                Some(_) if a.role == Role::Owner => {
                    bail!("admins: {email}: owner is always global; remove orgs")
                }
                Some(o) => Some(Arc::new(o.iter().cloned().collect())),
            };
            if map
                .insert(email.clone(), Grant { role: a.role, orgs })
                .is_some()
            {
                bail!("admins: {email} is listed twice");
            }
        }
        if !map.is_empty() && oidc.is_none() {
            bail!("[[admins]] needs [oidc] to sign in");
        }
        if oidc.is_some() && map.is_empty() {
            bail!("[oidc] is configured but no [[admins]] may sign in");
        }
        if token_hashes.is_empty() && oidc.is_none() {
            bail!(
                "no admin access configured: set admin_token_sha256 (see `samara-server \
                 admin-token`) or [oidc] with [[admins]]"
            );
        }
        let (session_ttl, idle_ttl) = oidc
            .as_ref()
            .map_or((Duration::ZERO, Duration::ZERO), |s| (s.session, s.idle));
        Ok(Self {
            token_hashes,
            admins: map,
            oidc: oidc.map(Provider::new),
            session_ttl,
            idle_ttl,
            pending: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
        })
    }

    /// The principal for a bearer token, if it is a configured admin token.
    pub fn token(&self, token: &str) -> Option<Principal> {
        let h = hash(token);
        // Check every configured hash without short-circuiting.
        let ok = self
            .token_hashes
            .iter()
            .fold(subtle::Choice::from(0), |acc, t| acc | t.ct_eq(&h));
        // Name the token by a prefix of its configured hash (not secret), so
        // the audit log tells tokens apart. Which one matched is no secret
        // once the token is known to be valid.
        let name = |t: &[u8; 32]| format!("admin-token:{}", &hex::encode(t)[..12]);
        bool::from(ok).then(|| Principal {
            who: self
                .token_hashes
                .iter()
                .find(|t| **t == h)
                .map_or_else(|| "admin-token".into(), name),
            role: Role::Owner,
            orgs: None,
            via: Via::Token,
        })
    }

    pub fn session_ttl(&self) -> Duration {
        self.session_ttl
    }

    /// Whether `email` may sign in at all.
    pub fn is_admin(&self, email: &str) -> bool {
        self.admins.contains_key(email)
    }

    pub fn start_login(&self, now: Instant) -> LoginStart {
        let start = LoginStart {
            state: oidc::random_token(),
            nonce: oidc::random_token(),
            verifier: oidc::random_token(),
            binding: oidc::random_token(),
        };
        let mut p = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        p.retain(|_, v| now.saturating_duration_since(v.created) < LOGIN_TTL);
        while p.len() >= MAX_PENDING {
            let oldest = p.iter().min_by_key(|(_, v)| v.created).map(|(k, _)| *k);
            if let Some(k) = oldest {
                p.remove(&k);
            }
        }
        p.insert(
            hash(&start.state),
            Pending {
                nonce: start.nonce.clone(),
                verifier: start.verifier.clone(),
                binding: hash(&start.binding),
                created: now,
            },
        );
        start
    }

    /// Consume a pending sign-in: single use, unexpired, and only from the
    /// browser that started it. Returns `(nonce, verifier)`.
    pub fn finish_login(
        &self,
        state: &str,
        binding: Option<&str>,
        now: Instant,
    ) -> Option<(String, String)> {
        let p = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&hash(state))?;
        let bound = binding.is_some_and(|b| bool::from(hash(b).ct_eq(&p.binding)));
        let fresh = now.saturating_duration_since(p.created) < LOGIN_TTL;
        (bound && fresh).then_some((p.nonce, p.verifier))
    }

    /// Start a session for an allowlisted admin. Returns `(id, csrf)`.
    pub fn create_session(&self, email: &str, now: Instant) -> Option<(String, String)> {
        if !self.is_admin(email) {
            return None;
        }
        let id = oidc::random_token();
        let csrf = oidc::random_token();
        let mut s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let (ttl, idle) = (self.session_ttl, self.idle_ttl);
        s.retain(|_, v| live(v, now, ttl, idle));
        while s.len() >= MAX_SESSIONS {
            let oldest = s.iter().min_by_key(|(_, v)| v.last).map(|(k, _)| *k);
            if let Some(k) = oldest {
                s.remove(&k);
            }
        }
        s.insert(
            hash(&id),
            Session {
                email: email.to_string(),
                csrf: csrf.clone(),
                created: now,
                last: now,
            },
        );
        Some((id, csrf))
    }

    /// Time until a live session idles out, without counting as use.
    pub fn idle_left(&self, id: &str, now: Instant) -> Option<Duration> {
        let s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let e = s.get(&hash(id))?;
        live(e, now, self.session_ttl, self.idle_ttl).then(|| {
            self.idle_ttl
                .saturating_sub(now.saturating_duration_since(e.last))
        })
    }

    /// The principal for a session cookie, if the session is live. With
    /// `touch`, extends the idle timeout. The role is looked up afresh on
    /// every request.
    pub fn session(&self, id: &str, now: Instant, touch: bool) -> Option<Principal> {
        let key = hash(id);
        let mut s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let entry = s.get_mut(&key)?;
        let grant = self.admins.get(&entry.email);
        if !live(entry, now, self.session_ttl, self.idle_ttl) || grant.is_none() {
            s.remove(&key);
            return None;
        }
        if touch {
            entry.last = now;
        }
        let g = grant?;
        Some(Principal {
            who: entry.email.clone(),
            role: g.role,
            orgs: g.orgs.clone(),
            via: Via::Session {
                csrf: entry.csrf.clone(),
            },
        })
    }

    pub fn end_session(&self, id: &str) -> bool {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&hash(id))
            .is_some()
    }
}

fn live(s: &Session, now: Instant, ttl: Duration, idle: Duration) -> bool {
    now.saturating_duration_since(s.created) < ttl && now.saturating_duration_since(s.last) < idle
}

/// Value of cookie `name` in a `Cookie` header. If it appears more than
/// once the request is ambiguous and nothing is returned.
pub fn cookie<'a>(headers: impl Iterator<Item = &'a str>, name: &str) -> Option<&'a str> {
    let mut found = None;
    for h in headers {
        for pair in h.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=')
                && k == name
            {
                if found.is_some() {
                    return None;
                }
                found = Some(v);
            }
        }
    }
    found
}

/// The CSRF check for a state-changing request on a session.
pub fn csrf_ok(expected: &str, presented: Option<&str>) -> bool {
    presented.is_some_and(|p| bool::from(p.as_bytes().ct_eq(expected.as_bytes())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> oidc::Settings {
        oidc::Settings::new(
            &oidc::OidcConfig {
                issuer: "https://idp.example".into(),
                client_id: "c".into(),
                client_secret_file: None,
                redirect_url: "https://s.example/auth/callback".into(),
                allowed_domain: None,
                session_hours: 8,
                idle_minutes: 60,
            },
            "secret".into(),
        )
        .unwrap()
    }

    fn admin(email: &str, role: Role, orgs: Option<&[&str]>) -> AdminEntry {
        AdminEntry {
            email: email.into(),
            role,
            orgs: orgs.map(|o| o.iter().map(|s| s.to_string()).collect()),
        }
    }

    fn auth() -> Auth {
        Auth::new(
            vec![hash("tok")],
            &[
                admin("Alice@Example.com", Role::Owner, None),
                admin("bob@example.com", Role::Operator, Some(&["org-a"])),
            ],
            Some(settings()),
        )
        .unwrap()
    }

    #[test]
    fn config_is_validated() {
        let s = || Some(settings());
        assert!(Auth::new(vec![], &[], None).is_err(), "no way in");
        assert!(Auth::new(vec![], &[], s()).is_err(), "oidc but no admins");
        assert!(
            Auth::new(vec![hash("t")], &[admin("a@x", Role::Viewer, None)], None).is_err(),
            "admins without oidc"
        );
        assert!(Auth::new(vec![], &[admin("a@x", Role::Viewer, None)], s()).is_ok());
        assert!(Auth::new(vec![], &[admin("nope", Role::Viewer, None)], s()).is_err());
        assert!(
            Auth::new(
                vec![],
                &[
                    admin("a@x", Role::Viewer, None),
                    admin("A@X", Role::Owner, None)
                ],
                s()
            )
            .is_err(),
            "duplicate (case-insensitive)"
        );
        assert!(Auth::new(vec![], &[admin("a@x", Role::Owner, Some(&["o"]))], s()).is_err());
        assert!(Auth::new(vec![], &[admin("a@x", Role::Viewer, Some(&[]))], s()).is_err());
        assert!(Auth::new(vec![hash("t")], &[], None).is_ok(), "token only");
    }

    #[test]
    fn tokens_are_global_owners_and_must_match() {
        let a = auth();
        let p = a.token("tok").unwrap();
        assert_eq!((p.role, &p.via), (Role::Owner, &Via::Token));
        assert!(p.sees_org("anything"));
        assert!(a.token("tok ").is_none());
        assert!(a.token("").is_none());
    }

    #[test]
    fn logins_are_single_use_bound_and_expire() {
        let a = auth();
        let t0 = Instant::now();
        let l = a.start_login(t0);
        // Wrong or missing binding cookie (login CSRF): refused, and the
        // attempt is used up.
        assert!(a.finish_login(&l.state, Some("other"), t0).is_none());
        assert!(a.finish_login(&l.state, Some(&l.binding), t0).is_none());
        let l = a.start_login(t0);
        assert!(a.finish_login(&l.state, None, t0).is_none());
        let l = a.start_login(t0);
        assert_eq!(
            a.finish_login(&l.state, Some(&l.binding), t0),
            Some((l.nonce.clone(), l.verifier.clone()))
        );
        assert!(
            a.finish_login(&l.state, Some(&l.binding), t0).is_none(),
            "replay"
        );
        let l = a.start_login(t0);
        assert!(
            a.finish_login(&l.state, Some(&l.binding), t0 + LOGIN_TTL)
                .is_none(),
            "expired"
        );
        assert!(a.finish_login("unknown", Some(&l.binding), t0).is_none());
        // Every value is fresh.
        let m = a.start_login(t0);
        assert_ne!(l.state, m.state);
        assert_ne!(l.nonce, m.nonce);
        assert_ne!(l.verifier, m.verifier);
        assert_ne!(l.binding, m.binding);
    }

    #[test]
    fn pending_logins_are_bounded() {
        let a = auth();
        let t0 = Instant::now();
        let first = a.start_login(t0);
        for _ in 0..MAX_PENDING {
            a.start_login(t0 + Duration::from_millis(1));
        }
        assert!(a.pending.lock().unwrap().len() <= MAX_PENDING);
        assert!(
            a.finish_login(&first.state, Some(&first.binding), t0)
                .is_none()
        );
    }

    #[test]
    fn sessions_expire_and_follow_the_allowlist() {
        let a = auth();
        let t0 = Instant::now();
        assert!(a.create_session("mallory@example.com", t0).is_none());
        let (id, csrf) = a.create_session("alice@example.com", t0).unwrap();
        let p = a.session(&id, t0, true).unwrap();
        assert_eq!(p.who, "alice@example.com");
        assert_eq!(p.via, Via::Session { csrf: csrf.clone() });
        assert!(a.session("forged", t0, true).is_none());
        // Idle timeout, extended by use.
        let idle = Duration::from_secs(3600);
        let t1 = t0 + idle - Duration::from_secs(1);
        assert!(a.session(&id, t1, true).is_some());
        assert!(
            a.session(&id, t1 + idle - Duration::from_secs(1), true)
                .is_some()
        );
        assert!(a.session(&id, t1 + idle * 2, true).is_none());
        assert!(
            a.session(&id, t0, true).is_none(),
            "an ended session stays ended"
        );
        // Absolute lifetime, even when active.
        let (id, _) = a.create_session("alice@example.com", t0).unwrap();
        let mut t = t0;
        while t < t0 + Duration::from_secs(8 * 3600) - Duration::from_secs(1800) {
            t += Duration::from_secs(1800);
            assert!(a.session(&id, t, true).is_some());
        }
        assert!(
            a.session(&id, t0 + Duration::from_secs(8 * 3600), true)
                .is_none()
        );
        // Background requests are served but don't keep the session alive.
        let (id, _) = a.create_session("alice@example.com", t0).unwrap();
        let mut t = t0;
        while t < t0 + idle - Duration::from_secs(60) {
            t += Duration::from_secs(60);
            assert!(a.session(&id, t, false).is_some());
        }
        assert!(
            a.session(&id, t0 + idle, false).is_none(),
            "polling kept it alive"
        );
        // Sign-out.
        let (id, _) = a.create_session("alice@example.com", t0).unwrap();
        assert!(a.end_session(&id));
        assert!(a.session(&id, t0, true).is_none());
    }

    #[test]
    fn scoped_principals_see_only_their_orgs() {
        let a = auth();
        let t0 = Instant::now();
        let (id, _) = a.create_session("bob@example.com", t0).unwrap();
        let p = a.session(&id, t0, true).unwrap();
        assert_eq!(p.role, Role::Operator);
        assert!(p.sees_org("org-a"));
        assert!(!p.sees_org("org-b"));
    }

    #[test]
    fn cookies_are_parsed_strictly() {
        let one = ["a=1; __Host-samara_session=abc; b=2"];
        assert_eq!(cookie(one.iter().copied(), SESSION_COOKIE), Some("abc"));
        let dup = ["__Host-samara_session=abc", "__Host-samara_session=def"];
        assert_eq!(cookie(dup.iter().copied(), SESSION_COOKIE), None);
        let other = ["samara_session=abc; X__Host-samara_session=d"];
        assert_eq!(cookie(other.iter().copied(), SESSION_COOKIE), None);
    }

    #[test]
    fn csrf_must_match_exactly() {
        assert!(csrf_ok("abc", Some("abc")));
        assert!(!csrf_ok("abc", Some("abd")));
        assert!(!csrf_ok("abc", Some("")));
        assert!(!csrf_ok("abc", None));
    }

    #[test]
    fn every_mutation_needs_more_than_viewer() {
        use Method as M;
        assert_eq!(required_role(&M::POST, "/orgs"), Some(Role::Owner));
        assert_eq!(
            required_role(&M::PUT, "/orgs/{org}/policy"),
            Some(Role::PolicyAdmin)
        );
        assert_eq!(
            required_role(&M::PUT, "/orgs/{org}/compliance"),
            Some(Role::PolicyAdmin)
        );
        assert_eq!(
            required_role(&M::PUT, "/orgs/{org}/detections"),
            Some(Role::PolicyAdmin)
        );
        for r in [
            "/orgs/{org}/enrollment-tokens",
            "/orgs/{org}/enrollment-tokens/{id}/revoke",
            "/orgs/{org}/agents/{id}/revoke",
            "/orgs/{org}/alerts/{id}/acknowledge",
            "/orgs/{org}/alerts/{id}/resolve",
        ] {
            assert_eq!(required_role(&M::POST, r), Some(Role::Operator), "{r}");
        }
        // Unknown routes and methods are unclassified, hence refused.
        assert_eq!(required_role(&M::DELETE, "/orgs"), None);
        assert_eq!(
            required_role(&M::GET, "/orgs/{org}/agents/{id}/revoke"),
            None
        );
        assert_eq!(required_role(&M::GET, "/new-route"), None);
        assert_eq!(required_role(&M::HEAD, "/orgs"), None);
        // Baselines are read-only: there is nothing to write.
        for m in [M::POST, M::PUT, M::DELETE, M::PATCH] {
            assert_eq!(required_role(&m, "/baselines"), None, "{m}");
        }
        // Accepting a failing check is a policy decision.
        let ex = "/orgs/{org}/exceptions";
        assert_eq!(required_role(&M::GET, ex), Some(Role::Viewer));
        assert_eq!(required_role(&M::POST, ex), Some(Role::PolicyAdmin));
        let rv = "/orgs/{org}/exceptions/{id}/revoke";
        assert_eq!(required_role(&M::POST, rv), Some(Role::PolicyAdmin));
        assert_eq!(required_role(&M::GET, rv), None);
        for m in [M::PUT, M::DELETE, M::PATCH] {
            assert_eq!(required_role(&m, ex), None, "{m}");
        }
        // Device sign-in history is read-only.
        let si = "/orgs/{org}/sign-ins";
        assert_eq!(required_role(&M::GET, si), Some(Role::Viewer));
        for m in [M::POST, M::PUT, M::DELETE, M::PATCH] {
            assert_eq!(required_role(&m, si), None, "{m}");
        }
        // Where enrollment URLs point is the owner's call.
        let settings = "/orgs/{org}/settings";
        assert_eq!(required_role(&M::GET, settings), Some(Role::Viewer));
        assert_eq!(required_role(&M::PUT, settings), Some(Role::Owner));
        for m in [M::POST, M::DELETE, M::PATCH] {
            assert_eq!(required_role(&m, settings), None, "{m}");
        }
    }
}
