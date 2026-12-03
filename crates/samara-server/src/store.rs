// SPDX-License-Identifier: AGPL-3.0-or-later
//! Server state.
//!
//! In-memory for the scaffold; the method surface is what a Postgres-backed
//! implementation will provide (all multi-step checks are atomic here and
//! must be single transactions there).

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use rand::RngExt;
use samara_proto::v1::{HostInfo, Policy};

use crate::compliance::CompliancePolicy;
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize)]
pub struct Org {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone)]
struct EnrollmentToken {
    org_id: String,
    expires_at_ms: i64,
    max_uses: Option<u32>,
    uses: u32,
    revoked: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TokenInfo {
    pub id: String,
    pub org_id: String,
    pub expires_at_ms: i64,
    pub max_uses: Option<u32>,
    pub uses: u32,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Agent {
    pub id: String,
    pub org_id: String,
    pub hostname: String,
    pub platform: i32,
    pub os_version: String,
    pub agent_version: String,
    pub enrolled_at_ms: i64,
    pub last_seen_ms: i64,
    pub revoked: bool,
    /// Serial (hex) of the newest certificate issued to this agent.
    #[serde(skip)]
    pub cert_serial: Option<String>,
    /// Serial of the certificate the latest renewal was requested with. It is
    /// accepted only until the agent first uses its new certificate.
    #[serde(skip)]
    pub prev_serial: Option<String>,
}

/// Why an agent certificate was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum CertCheck {
    /// Unknown or revoked agent.
    Denied,
    /// A superseded certificate was used: two parties hold this identity.
    /// The agent has been revoked.
    CloneDetected,
}

#[derive(Debug, Clone, Serialize)]
pub struct StoredEvent {
    pub id: String,
    pub agent_id: String,
    pub org_id: String,
    pub timestamp_ms: i64,
    pub received_ms: i64,
    pub severity: i32,
    pub summary: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TokenError {
    Invalid,
}

#[derive(Default)]
struct Inner {
    orgs: HashMap<String, Org>,
    /// Keyed by SHA-256 of the token; plaintext tokens are never stored.
    tokens: HashMap<[u8; 32], EnrollmentToken>,
    agents: HashMap<String, Agent>,
    policies: HashMap<String, Policy>,
    /// Per-organization ring buffers, so one tenant cannot evict another's
    /// events.
    events: HashMap<String, VecDeque<StoredEvent>>,
    /// Latest posture per agent id.
    posture: HashMap<String, crate::posture::Posture>,
    compliance: HashMap<String, CompliancePolicy>,
    /// Per-organization alerts (bounded, like events).
    alerts: HashMap<String, OrgAlerts>,
    /// Recent alert-creation times per agent, for rate limiting.
    alert_budget: HashMap<String, VecDeque<i64>>,
}

/// Open plus resolved alerts kept per org. Resolved ones are evicted
/// oldest-first; open ones never are (a new one is refused instead).
pub const MAX_ALERTS_PER_ORG: usize = 10_000;

/// One org's alerts. Open alerts are indexed by agent and check, so
/// reconciling a report costs O(checks), not a scan of the whole org.
#[derive(Default)]
struct OrgAlerts {
    open: HashMap<String, HashMap<String, Alert>>,
    open_count: usize,
    /// Oldest first.
    resolved: VecDeque<Alert>,
}

impl OrgAlerts {
    fn resolve_agent(&mut self, agent_id: &str, keep: impl Fn(&str) -> bool, now_ms: i64) -> usize {
        let Some(open) = self.open.get_mut(agent_id) else {
            return 0;
        };
        let done: Vec<String> = open.keys().filter(|c| !keep(c)).cloned().collect();
        for check in &done {
            let mut a = open.remove(check).expect("key listed above");
            a.resolved_ms = Some(now_ms);
            self.resolved.push_back(a);
        }
        if open.is_empty() {
            self.open.remove(agent_id);
        }
        self.open_count -= done.len();
        // Resolving never grows the total, but keep the bound obvious.
        while self.open_count + self.resolved.len() > MAX_ALERTS_PER_ORG
            && self.resolved.pop_front().is_some()
        {}
        done.len()
    }
}
/// A flapping or hostile agent can open at most this many alerts per hour,
/// so it cannot flood its org's alert buffer.
pub const MAX_NEW_ALERTS_PER_AGENT_PER_HOUR: usize = 20;

/// A required posture check failing on one device. At most one open alert
/// exists per (agent, check); it resolves itself when the check recovers,
/// is ignored by policy, or the agent is revoked.
#[derive(Debug, Clone, Serialize)]
pub struct Alert {
    pub id: String,
    pub org_id: String,
    pub agent_id: String,
    pub hostname: String,
    pub kind: &'static str,
    pub check_id: String,
    pub title: String,
    pub severity: &'static str,
    pub detail: String,
    pub opened_ms: i64,
    pub resolved_ms: Option<i64>,
    pub acknowledged_ms: Option<i64>,
}

/// One failing check handed to [`Store::sync_alerts`].
pub struct Failing {
    pub check_id: String,
    pub title: String,
    pub severity: &'static str,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertFilter {
    Open,
    Resolved,
    All,
}

#[derive(Default)]
pub struct Store {
    inner: Mutex<Inner>,
}

const MAX_EVENTS_PER_ORG: usize = 100_000;

/// 256-bit random secret, hex-encoded.
pub fn random_secret() -> String {
    let bytes: [u8; 32] = rand::rng().random();
    hex::encode(bytes)
}

pub fn token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

impl Store {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn create_org(&self, name: String) -> Org {
        let org = Org {
            id: uuid::Uuid::new_v4().to_string(),
            name,
        };
        let mut g = self.lock();
        g.orgs.insert(org.id.clone(), org.clone());
        g.policies.insert(
            org.id.clone(),
            Policy {
                version: 1,
                ..Default::default()
            },
        );
        org
    }

    pub fn orgs(&self) -> Vec<Org> {
        self.lock().orgs.values().cloned().collect()
    }

    pub fn org(&self, id: &str) -> Option<Org> {
        self.lock().orgs.get(id).cloned()
    }

    /// Create an enrollment token; returns `(token_id, plaintext_token)`.
    /// The plaintext is shown to the admin once and never stored.
    pub fn create_token(
        &self,
        org_id: &str,
        expires_at_ms: i64,
        max_uses: Option<u32>,
    ) -> Option<(String, String)> {
        let mut g = self.lock();
        if !g.orgs.contains_key(org_id) {
            return None;
        }
        let token = random_secret();
        let hash = token_hash(&token);
        g.tokens.insert(
            hash,
            EnrollmentToken {
                org_id: org_id.to_string(),
                expires_at_ms,
                max_uses,
                uses: 0,
                revoked: false,
            },
        );
        Some((token_id(&hash), token))
    }

    pub fn tokens(&self, org_id: &str) -> Vec<TokenInfo> {
        self.lock()
            .tokens
            .iter()
            .filter(|(_, t)| t.org_id == org_id)
            .map(|(h, t)| TokenInfo {
                id: token_id(h),
                org_id: t.org_id.clone(),
                expires_at_ms: t.expires_at_ms,
                max_uses: t.max_uses,
                uses: t.uses,
                revoked: t.revoked,
            })
            .collect()
    }

    pub fn revoke_token(&self, org_id: &str, id: &str) -> bool {
        let mut g = self.lock();
        match g
            .tokens
            .iter_mut()
            .find(|(h, t)| t.org_id == org_id && token_id(h) == id)
        {
            Some((_, t)) => {
                t.revoked = true;
                true
            }
            None => false,
        }
    }

    /// Atomically validate and consume one use of an enrollment token,
    /// registering the new agent. Returns the agent and its organization.
    pub fn enroll(
        &self,
        token: &str,
        host: &HostInfo,
        now_ms: i64,
    ) -> Result<(Agent, Org), TokenError> {
        let mut g = self.lock();
        let t = g
            .tokens
            .get_mut(&token_hash(token))
            .ok_or(TokenError::Invalid)?;
        // Deliberately one error for every failure mode: no token oracle.
        let exhausted = t.max_uses.is_some_and(|m| t.uses >= m);
        if t.revoked || exhausted || now_ms >= t.expires_at_ms {
            return Err(TokenError::Invalid);
        }
        t.uses += 1;
        let org_id = t.org_id.clone();
        let org = g.orgs.get(&org_id).cloned().ok_or(TokenError::Invalid)?;
        let agent = Agent {
            id: uuid::Uuid::new_v4().to_string(),
            org_id,
            hostname: host.hostname.clone(),
            platform: host.platform,
            os_version: host.os_version.clone(),
            agent_version: host.agent_version.clone(),
            enrolled_at_ms: now_ms,
            last_seen_ms: now_ms,
            revoked: false,
            cert_serial: None,
            prev_serial: None,
        };
        g.agents.insert(agent.id.clone(), agent.clone());
        Ok((agent, org))
    }

    /// Record the serial of a newly issued certificate. `presented` is the
    /// serial the renewal was authenticated with (None at enrollment).
    pub fn set_cert_serial(&self, id: &str, new_serial: String, presented: Option<String>) {
        if let Some(a) = self.lock().agents.get_mut(id) {
            a.prev_serial = presented;
            a.cert_serial = Some(new_serial);
        }
    }

    /// Atomically check that `serial` is a live certificate for agent `id`.
    ///
    /// * newest serial: accepted; any grace for the previous one ends
    /// * previous serial, before the newest was ever used: accepted (the
    ///   renewal response may have been lost, or the agent not yet reconnected)
    /// * anything else: a superseded certificate, meaning the identity has been
    ///   cloned. The agent is revoked and must re-enroll.
    pub fn check_agent_cert(&self, id: &str, serial: &str) -> Result<Agent, CertCheck> {
        let mut g = self.lock();
        let g = &mut *g;
        let a = g.agents.get_mut(id).ok_or(CertCheck::Denied)?;
        if a.revoked {
            return Err(CertCheck::Denied);
        }
        if a.cert_serial.as_deref() == Some(serial) {
            a.prev_serial = None;
            return Ok(a.clone());
        }
        if a.prev_serial.as_deref() == Some(serial) {
            return Ok(a.clone());
        }
        a.revoked = true;
        // A revoked device no longer has open alerts (like admin revoke).
        if let Some(q) = g.alerts.get_mut(&a.org_id) {
            q.resolve_agent(id, |_| false, samara_common::now_ms());
        }
        Err(CertCheck::CloneDetected)
    }

    /// Look up an active (non-revoked) agent.
    pub fn active_agent(&self, id: &str) -> Option<Agent> {
        self.lock().agents.get(id).filter(|a| !a.revoked).cloned()
    }

    pub fn touch_agent(&self, id: &str, host: Option<&HostInfo>, now_ms: i64) {
        if let Some(a) = self.lock().agents.get_mut(id) {
            a.last_seen_ms = now_ms;
            if let Some(h) = host {
                a.hostname = h.hostname.clone();
                a.os_version = h.os_version.clone();
                a.agent_version = h.agent_version.clone();
            }
        }
    }

    pub fn agents(&self, org_id: &str) -> Vec<Agent> {
        self.lock()
            .agents
            .values()
            .filter(|a| a.org_id == org_id)
            .cloned()
            .collect()
    }

    pub fn revoke_agent(&self, org_id: &str, id: &str) -> bool {
        match self.lock().agents.get_mut(id) {
            Some(a) if a.org_id == org_id => {
                a.revoked = true;
                true
            }
            _ => false,
        }
    }

    pub fn policy(&self, org_id: &str) -> Policy {
        self.lock()
            .policies
            .get(org_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Replace an org's policy; the server assigns the next version.
    pub fn set_policy(&self, org_id: &str, mut policy: Policy) -> Option<u64> {
        let mut g = self.lock();
        if !g.orgs.contains_key(org_id) {
            return None;
        }
        let next = g.policies.get(org_id).map_or(1, |p| p.version + 1);
        policy.version = next;
        g.policies.insert(org_id.to_string(), policy);
        Some(next)
    }

    pub fn add_events(&self, events: Vec<StoredEvent>) {
        let mut g = self.lock();
        for e in events {
            let q = g.events.entry(e.org_id.clone()).or_default();
            if q.len() >= MAX_EVENTS_PER_ORG {
                q.pop_front();
            }
            q.push_back(e);
        }
    }

    /// Record the latest posture for an active agent. Returns `None` if the
    /// agent is unknown or revoked, otherwise whether any check's state
    /// changed since the previous report.
    pub fn set_posture(&self, agent_id: &str, posture: crate::posture::Posture) -> Option<bool> {
        let mut g = self.lock();
        if !g.agents.get(agent_id).is_some_and(|a| !a.revoked) {
            return None;
        }
        let key = |p: &crate::posture::Posture| {
            p.checks
                .iter()
                .map(|c| (c.id.clone(), c.state))
                .collect::<Vec<_>>()
        };
        let changed = g
            .posture
            .get(agent_id)
            .is_none_or(|old| key(old) != key(&posture));
        g.posture.insert(agent_id.to_string(), posture);
        Some(changed)
    }

    /// Latest posture of an agent, scoped to its organization.
    pub fn posture(&self, org_id: &str, agent_id: &str) -> Option<crate::posture::Posture> {
        let g = self.lock();
        match g.agents.get(agent_id) {
            Some(a) if a.org_id == org_id => g.posture.get(agent_id).cloned(),
            _ => None,
        }
    }

    /// Agents of an org with their latest posture, under one lock.
    pub fn agents_with_posture(
        &self,
        org_id: &str,
    ) -> Vec<(Agent, Option<crate::posture::Posture>)> {
        let g = self.lock();
        g.agents
            .values()
            .filter(|a| a.org_id == org_id)
            .map(|a| (a.clone(), g.posture.get(&a.id).cloned()))
            .collect()
    }

    pub fn compliance(&self, org_id: &str) -> CompliancePolicy {
        self.lock()
            .compliance
            .get(org_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Replace an org's compliance policy (already validated); returns the
    /// new version.
    pub fn set_compliance(&self, org_id: &str, mut policy: CompliancePolicy) -> Option<u64> {
        let mut g = self.lock();
        if !g.orgs.contains_key(org_id) {
            return None;
        }
        policy.version = g.compliance.get(org_id).map_or(1, |p| p.version + 1);
        let v = policy.version;
        g.compliance.insert(org_id.to_string(), policy);
        Some(v)
    }

    /// Reconcile an agent's open alerts with its currently failing checks:
    /// open alerts for new failures (rate-limited), resolve the rest.
    /// Revocation is re-checked here, under the lock, so a report racing
    /// a revoke can't leave alerts open. Returns (opened, resolved,
    /// suppressed).
    pub fn sync_alerts(
        &self,
        agent: &Agent,
        failing: &[Failing],
        now_ms: i64,
    ) -> (usize, usize, usize) {
        let mut g = self.lock();
        let g = &mut *g;
        let active = g
            .agents
            .get(&agent.id)
            .is_some_and(|a| !a.revoked && a.org_id == agent.org_id);
        let failing = if active { failing } else { &[] };
        let q = g.alerts.entry(agent.org_id.clone()).or_default();
        let resolved = q.resolve_agent(
            &agent.id,
            |check| failing.iter().any(|f| f.check_id == check),
            now_ms,
        );
        let budget = g.alert_budget.entry(agent.id.clone()).or_default();
        while budget.front().is_some_and(|t| now_ms - t >= 3_600_000) {
            budget.pop_front();
        }
        let (mut opened, mut suppressed) = (0, 0);
        for f in failing {
            if q.open
                .get(&agent.id)
                .is_some_and(|m| m.contains_key(&f.check_id))
            {
                continue;
            }
            if budget.len() >= MAX_NEW_ALERTS_PER_AGENT_PER_HOUR {
                suppressed += 1;
                continue;
            }
            if q.open_count + q.resolved.len() >= MAX_ALERTS_PER_ORG
                && q.resolved.pop_front().is_none()
            {
                // Full of open alerts: refuse rather than evict a live one.
                suppressed += 1;
                continue;
            }
            budget.push_back(now_ms);
            q.open.entry(agent.id.clone()).or_default().insert(
                f.check_id.clone(),
                Alert {
                    id: uuid::Uuid::new_v4().to_string(),
                    org_id: agent.org_id.clone(),
                    agent_id: agent.id.clone(),
                    hostname: samara_common::display_safe(&agent.hostname, 255),
                    kind: "posture_check_failed",
                    check_id: f.check_id.clone(),
                    title: f.title.clone(),
                    severity: f.severity,
                    detail: f.detail.clone(),
                    opened_ms: now_ms,
                    resolved_ms: None,
                    acknowledged_ms: None,
                },
            );
            q.open_count += 1;
            opened += 1;
        }
        (opened, resolved, suppressed)
    }

    /// Newest first.
    pub fn alerts(&self, org_id: &str, filter: AlertFilter, limit: usize) -> Vec<Alert> {
        let g = self.lock();
        let Some(q) = g.alerts.get(org_id) else {
            return vec![];
        };
        let mut out: Vec<&Alert> = Vec::new();
        if filter != AlertFilter::Resolved {
            out.extend(q.open.values().flat_map(|m| m.values()));
        }
        if filter != AlertFilter::Open {
            out.extend(q.resolved.iter());
        }
        out.sort_by(|a, b| b.opened_ms.cmp(&a.opened_ms).then_with(|| a.id.cmp(&b.id)));
        out.into_iter().take(limit).cloned().collect()
    }

    pub fn acknowledge_alert(&self, org_id: &str, id: &str, now_ms: i64) -> bool {
        let mut g = self.lock();
        let Some(q) = g.alerts.get_mut(org_id) else {
            return false;
        };
        let found = q
            .open
            .values_mut()
            .flat_map(|m| m.values_mut())
            .chain(q.resolved.iter_mut())
            .find(|a| a.id == id);
        match found {
            Some(a) => {
                a.acknowledged_ms.get_or_insert(now_ms);
                true
            }
            None => false,
        }
    }

    pub fn events(&self, org_id: &str, limit: usize) -> Vec<StoredEvent> {
        self.lock()
            .events
            .get(org_id)
            .map(|q| q.iter().rev().take(limit).cloned().collect())
            .unwrap_or_default()
    }
}

/// Public, non-secret identifier for a token (prefix of its hash).
fn token_id(hash: &[u8; 32]) -> String {
    hex::encode(&hash[..8])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_lifecycle() {
        let s = Store::default();
        let org = s.create_org("Acme".into());
        let (id, tok) = s.create_token(&org.id, 1_000, Some(2)).unwrap();
        let host = HostInfo::default();

        assert!(s.enroll(&tok, &host, 0).is_ok());
        assert!(s.enroll(&tok, &host, 0).is_ok());
        assert_eq!(s.enroll(&tok, &host, 0).unwrap_err(), TokenError::Invalid); // exhausted

        let (id2, tok2) = s.create_token(&org.id, 1_000, None).unwrap();
        assert!(s.enroll(&tok2, &host, 1_000).is_err()); // expired
        assert!(s.revoke_token(&org.id, &id2));
        assert!(s.enroll(&tok2, &host, 0).is_err()); // revoked
        assert!(s.enroll("nope", &host, 0).is_err());
        assert_ne!(id, id2);
    }

    #[test]
    fn superseded_certificate_revokes_agent() {
        let s = Store::default();
        let org = s.create_org("A".into());
        let (_, tok) = s.create_token(&org.id, i64::MAX, None).unwrap();
        let (agent, _) = s.enroll(&tok, &HostInfo::default(), 0).unwrap();
        let id = &agent.id;
        s.set_cert_serial(id, "s1".into(), None);
        assert!(s.check_agent_cert(id, "s1").is_ok());

        // Renewal: s1 -> s2. Until s2 is used, s1 still works (grace).
        s.set_cert_serial(id, "s2".into(), Some("s1".into()));
        assert!(s.check_agent_cert(id, "s1").is_ok());
        assert!(s.check_agent_cert(id, "s2").is_ok()); // grace ends
        assert_eq!(
            s.check_agent_cert(id, "s1").unwrap_err(),
            CertCheck::CloneDetected
        );
        assert_eq!(s.check_agent_cert(id, "s2").unwrap_err(), CertCheck::Denied);
    }

    #[test]
    fn one_org_cannot_evict_another_orgs_events() {
        let s = Store::default();
        let ev = |org: &str, id: usize| StoredEvent {
            id: id.to_string(),
            agent_id: "a".into(),
            org_id: org.into(),
            timestamp_ms: 0,
            received_ms: 0,
            severity: 0,
            summary: String::new(),
        };
        s.add_events(vec![ev("victim", 0)]);
        s.add_events(
            (0..MAX_EVENTS_PER_ORG + 10)
                .map(|i| ev("noisy", i))
                .collect(),
        );
        assert_eq!(s.events("victim", 10).len(), 1);
        assert_eq!(s.events("noisy", usize::MAX).len(), MAX_EVENTS_PER_ORG);
    }

    #[test]
    fn revoked_agents_are_inactive_and_org_scoped() {
        let s = Store::default();
        let a = s.create_org("A".into());
        let b = s.create_org("B".into());
        let (_, tok) = s.create_token(&a.id, i64::MAX, None).unwrap();
        let (agent, _) = s.enroll(&tok, &HostInfo::default(), 0).unwrap();
        assert!(
            !s.revoke_agent(&b.id, &agent.id),
            "other org must not revoke"
        );
        assert!(s.active_agent(&agent.id).is_some());
        assert!(s.revoke_agent(&a.id, &agent.id));
        assert!(s.active_agent(&agent.id).is_none());
    }

    fn failing(ids: &[&str]) -> Vec<Failing> {
        ids.iter()
            .map(|id| Failing {
                check_id: id.to_string(),
                title: id.to_string(),
                severity: "high",
                detail: String::new(),
            })
            .collect()
    }

    fn open_alerts(s: &Store, org: &str) -> usize {
        s.alerts(org, AlertFilter::Open, usize::MAX).len()
    }

    #[test]
    fn full_org_refuses_new_alerts_rather_than_evicting_open_ones() {
        let s = Store::default();
        let org = s.create_org("A".into());
        let (_, tok) = s.create_token(&org.id, i64::MAX, None).unwrap();
        let checks: Vec<String> = (0..MAX_NEW_ALERTS_PER_AGENT_PER_HOUR)
            .map(|i| format!("c{i}"))
            .collect();
        let ids: Vec<&str> = checks.iter().map(String::as_str).collect();
        let mut first = None;
        for _ in 0..MAX_ALERTS_PER_ORG / ids.len() {
            let (agent, _) = s.enroll(&tok, &HostInfo::default(), 0).unwrap();
            s.sync_alerts(&agent, &failing(&ids), 0);
            first.get_or_insert(agent);
        }
        assert_eq!(open_alerts(&s, &org.id), MAX_ALERTS_PER_ORG);
        let oldest: Vec<String> = s
            .alerts(&org.id, AlertFilter::Open, usize::MAX)
            .into_iter()
            .map(|a| a.id)
            .collect();
        // Another device fails: refused (suppressed), nothing evicted.
        let (extra, _) = s.enroll(&tok, &HostInfo::default(), 0).unwrap();
        assert_eq!(s.sync_alerts(&extra, &failing(&["x"]), 1), (0, 0, 1));
        let now: Vec<String> = s
            .alerts(&org.id, AlertFilter::Open, usize::MAX)
            .into_iter()
            .map(|a| a.id)
            .collect();
        assert_eq!(now, oldest);
        // Once one resolves, its slot goes to the oldest *resolved* alert
        // being evicted, still never an open one.
        let first = first.unwrap();
        assert_eq!(s.sync_alerts(&first, &[], 2).1, ids.len());
        assert_eq!(s.sync_alerts(&extra, &failing(&["x"]), 3).0, 1);
        assert_eq!(open_alerts(&s, &org.id), MAX_ALERTS_PER_ORG - ids.len() + 1);
    }

    #[test]
    fn revocation_closes_alerts_even_when_racing_a_report() {
        let s = Store::default();
        let org = s.create_org("A".into());
        let (_, tok) = s.create_token(&org.id, i64::MAX, None).unwrap();
        let (agent, _) = s.enroll(&tok, &HostInfo::default(), 0).unwrap();
        // The gRPC handler holds a snapshot taken before the revoke.
        let stale = agent.clone();
        assert!(s.revoke_agent(&org.id, &agent.id));
        assert_eq!(s.sync_alerts(&stale, &failing(&["fw"]), 0).0, 0);
        assert_eq!(open_alerts(&s, &org.id), 0);

        // Clone detection revokes and resolves open alerts too.
        let (b, _) = s.enroll(&tok, &HostInfo::default(), 0).unwrap();
        s.set_cert_serial(&b.id, "s1".into(), None);
        s.sync_alerts(&b, &failing(&["fw"]), 0);
        assert_eq!(open_alerts(&s, &org.id), 1);
        s.set_cert_serial(&b.id, "s2".into(), Some("s1".into()));
        assert!(s.check_agent_cert(&b.id, "s2").is_ok());
        assert_eq!(
            s.check_agent_cert(&b.id, "s1").unwrap_err(),
            CertCheck::CloneDetected
        );
        assert_eq!(open_alerts(&s, &org.id), 0);
    }
}
