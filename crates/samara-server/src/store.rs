// SPDX-License-Identifier: AGPL-3.0-or-later
//! Server state, persisted in SQLite (boundary B10).
//!
//! Every multi-step check (consuming an enrollment token, certificate
//! checks, alert reconciliation) runs as one `IMMEDIATE` transaction under
//! the connection lock. It is atomic against concurrent requests and
//! against crashes: a revocation or a consumed token use is on disk before
//! the caller acts on it.
//!
//! The database holds security state: revocations, enrollment token hashes
//! and certificate serials. Anyone who can write it can enroll or un-revoke
//! agents, so [`Store::open`] refuses a file or directory that other users
//! could modify.
//!
//! The connection is synchronous and shared behind a mutex. That is enough
//! for one server process; a PostgreSQL backend with the same method
//! surface is the path to more.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use anyhow::{Context, bail};
use prost::Message;
use rand::RngExt;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Row, Transaction, TransactionBehavior, params,
};
use samara_proto::v1::{HostInfo, Policy};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::compliance::CompliancePolicy;
use crate::detect::DetectionPolicy;
use crate::posture::{Check, Posture};

#[derive(Debug, Clone, Serialize)]
pub struct Org {
    pub id: String,
    pub name: String,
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
    /// The store failed; the certificate could not be checked (fail closed).
    Unavailable,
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
    /// The store failed; nothing was consumed or created.
    Unavailable,
    /// The certificate could not be issued; nothing was consumed or created.
    Issue,
}

/// A database failure. The message is for server logs only: it is never
/// returned to API clients.
#[derive(Debug)]
pub struct StoreError(String);

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "store: {}", self.0)
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        Self(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// Open plus resolved alerts kept per org. Resolved ones are evicted
/// oldest-first; open ones never are (a new one is refused instead).
pub const MAX_ALERTS_PER_ORG: usize = 10_000;

/// A flapping or hostile agent can open at most this many alerts per hour,
/// so it cannot flood its org's alert buffer.
pub const MAX_NEW_ALERTS_PER_AGENT_PER_HOUR: usize = 20;

/// Per-organization event cap, so one tenant cannot evict another's events.
pub const MAX_EVENTS_PER_ORG: usize = 100_000;
/// Per-agent share of that, so one endpoint (say, a user starting processes
/// in a loop) cannot evict the rest of its organization's events: past it,
/// the agent's own oldest events go first.
pub const MAX_EVENTS_PER_AGENT: usize = MAX_EVENTS_PER_ORG / 5;

/// `last_seen_ms` is rewritten at most this often (see [`Store::touch_agent`]).
pub const TOUCH_COALESCE_MS: i64 = 15_000;

/// An alert on one device. At most one is open per (agent, check_id).
/// Posture alerts (`posture_check_failed`) resolve themselves when the
/// check recovers or is ignored by policy; detection and DLP alerts
/// (`detection`, `dlp_violation`, keyed `rule:<id>` / `dlp:<id>`) count
/// repeated hits and are resolved by an operator. Revoking the device
/// resolves all of them.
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
    /// How many times it fired while open (1 for posture alerts).
    pub hits: i64,
    /// When it last fired.
    pub last_ms: i64,
}

/// Alert kinds. Stored labels outside this set read back as `unknown`.
pub const KIND_POSTURE: &str = "posture_check_failed";
pub const KIND_DETECTION: &str = "detection";
pub const KIND_DLP: &str = "dlp_violation";

/// Most entries kept in the alert notification journal.
pub const MAX_JOURNAL: i64 = 50_000;

/// An alert opening or resolving, for the notifier.
#[derive(Debug, Clone, PartialEq)]
pub struct JournalEntry {
    pub seq: i64,
    pub at_ms: i64,
    pub org_id: String,
    pub severity: String,
    /// `opened` or `resolved`.
    pub event: String,
    /// The alert as it was then.
    pub alert: serde_json::Value,
}

/// Outcome of an operator resolving an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolve {
    NotFound,
    /// Posture alerts follow the device's reports; they can't be resolved
    /// by hand.
    SelfResolving,
    Resolved,
    AlreadyResolved,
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

/// "SAMR": marks the file as a Samara database.
const APPLICATION_ID: i64 = 0x5341_4d52;
const SCHEMA_VERSION: i64 = 8;

const SCHEMA_V1: &str = "
CREATE TABLE orgs (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    created_ms  INTEGER NOT NULL
) STRICT;

-- Keyed by SHA-256 of the token; plaintext tokens are never stored.
CREATE TABLE enrollment_tokens (
    hash           BLOB PRIMARY KEY,
    org_id         TEXT NOT NULL REFERENCES orgs(id),
    expires_at_ms  INTEGER NOT NULL,
    max_uses       INTEGER,
    uses           INTEGER NOT NULL DEFAULT 0,
    revoked        INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX enrollment_tokens_org ON enrollment_tokens(org_id);

CREATE TABLE agents (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL REFERENCES orgs(id),
    hostname        TEXT NOT NULL,
    platform        INTEGER NOT NULL,
    os_version      TEXT NOT NULL,
    agent_version   TEXT NOT NULL,
    enrolled_at_ms  INTEGER NOT NULL,
    last_seen_ms    INTEGER NOT NULL,
    revoked         INTEGER NOT NULL DEFAULT 0,
    cert_serial     TEXT,
    prev_serial     TEXT
) STRICT;
CREATE INDEX agents_org ON agents(org_id, enrolled_at_ms);

-- Agent policy, protobuf-encoded.
CREATE TABLE policies (
    org_id   TEXT PRIMARY KEY REFERENCES orgs(id),
    version  INTEGER NOT NULL,
    body     BLOB NOT NULL
) STRICT;

-- Compliance policy, JSON.
CREATE TABLE compliance_policies (
    org_id   TEXT PRIMARY KEY REFERENCES orgs(id),
    version  INTEGER NOT NULL,
    body     TEXT NOT NULL
) STRICT;

-- Latest posture per agent.
CREATE TABLE posture (
    agent_id     TEXT PRIMARY KEY REFERENCES agents(id),
    reported_ms  INTEGER NOT NULL,
    received_ms  INTEGER NOT NULL
) STRICT;
CREATE TABLE posture_checks (
    agent_id  TEXT NOT NULL REFERENCES posture(agent_id),
    idx       INTEGER NOT NULL,
    id        TEXT NOT NULL,
    title     TEXT NOT NULL,
    state     TEXT NOT NULL,
    severity  TEXT NOT NULL,
    detail    TEXT NOT NULL,
    value     TEXT NOT NULL,
    PRIMARY KEY (agent_id, idx)
) STRICT;

CREATE TABLE events (
    seq           INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id        TEXT NOT NULL,
    agent_id      TEXT NOT NULL,
    id            TEXT NOT NULL,
    timestamp_ms  INTEGER NOT NULL,
    received_ms   INTEGER NOT NULL,
    severity      INTEGER NOT NULL,
    summary       TEXT NOT NULL
) STRICT;
CREATE INDEX events_org ON events(org_id, seq);
-- Rows per org in `events`, maintained in the same transaction, so trimming
-- to the cap deletes only the excess instead of scanning the whole org.
CREATE TABLE event_counts (
    org_id  TEXT PRIMARY KEY,
    n       INTEGER NOT NULL
) STRICT;

CREATE TABLE alerts (
    seq              INTEGER PRIMARY KEY AUTOINCREMENT,
    id               TEXT NOT NULL UNIQUE,
    org_id           TEXT NOT NULL REFERENCES orgs(id),
    agent_id         TEXT NOT NULL REFERENCES agents(id),
    hostname         TEXT NOT NULL,
    kind             TEXT NOT NULL,
    check_id         TEXT NOT NULL,
    title            TEXT NOT NULL,
    severity         TEXT NOT NULL,
    detail           TEXT NOT NULL,
    opened_ms        INTEGER NOT NULL,
    resolved_ms      INTEGER,
    acknowledged_ms  INTEGER
) STRICT;
-- At most one open alert per (agent, check), enforced by the database.
CREATE UNIQUE INDEX alerts_open ON alerts(agent_id, check_id) WHERE resolved_ms IS NULL;
CREATE INDEX alerts_org ON alerts(org_id, resolved_ms, seq);
";

/// Version 2: the admin audit log (boundary B4). Append-only: the triggers
/// refuse updates and deletes, and each row's hash covers the previous
/// row's, so a change by someone who bypasses the triggers (with write
/// access to the file) breaks the chain from that row on.
const SCHEMA_V2: &str = "
CREATE TABLE audit (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    at_ms      INTEGER NOT NULL,
    actor      TEXT NOT NULL,
    org_id     TEXT,
    action     TEXT NOT NULL,
    target     TEXT,
    status     INTEGER NOT NULL,
    detail     TEXT NOT NULL,
    prev_hash  BLOB NOT NULL,
    hash       BLOB NOT NULL UNIQUE
) STRICT;
CREATE INDEX audit_org ON audit(org_id, seq);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
    BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
    BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
";

/// Version 3: detection rules, hit counts on alerts, and the journal of
/// alert changes that the notifier ships (written in the same transaction
/// as the change, so a notification is never lost or invented).
const SCHEMA_V3: &str = "
ALTER TABLE alerts ADD COLUMN hits INTEGER NOT NULL DEFAULT 1;
ALTER TABLE alerts ADD COLUMN last_ms INTEGER NOT NULL DEFAULT 0;
UPDATE alerts SET last_ms = opened_ms;
CREATE TABLE detection_policies (
    org_id   TEXT PRIMARY KEY REFERENCES orgs(id),
    version  INTEGER NOT NULL,
    body     TEXT NOT NULL
) STRICT;
CREATE TABLE alert_journal (
    seq       INTEGER PRIMARY KEY AUTOINCREMENT,
    at_ms     INTEGER NOT NULL,
    org_id    TEXT NOT NULL,
    severity  TEXT NOT NULL,
    event     TEXT NOT NULL,
    body      TEXT NOT NULL
) STRICT;
-- How far each notification destination has delivered.
CREATE TABLE notify_cursors (
    destination  TEXT PRIMARY KEY,
    seq          INTEGER NOT NULL
) STRICT;
";

// Per-agent event counts, for MAX_EVENTS_PER_AGENT.
const SCHEMA_V4: &str = "
CREATE INDEX events_agent ON events(agent_id, seq);
CREATE TABLE agent_event_counts (
    agent_id  TEXT PRIMARY KEY,
    n         INTEGER NOT NULL
) STRICT;
INSERT INTO agent_event_counts (agent_id, n)
    SELECT agent_id, count(*) FROM events GROUP BY agent_id;
";

/// Per-org agent address for enrollment URLs; NULL means the server's
/// `agent_public_url`.
const SCHEMA_V5: &str = "
ALTER TABLE orgs ADD COLUMN agent_url TEXT;
";

/// Per-device exceptions: a required check an admin accepts as failing on
/// one device (e.g. Secure Boot on a VM). Never deleted; revoking keeps the
/// row, so who accepted what, and until when, stays on record.
const SCHEMA_V6: &str = "
CREATE TABLE check_exceptions (
    id          TEXT PRIMARY KEY,
    org_id      TEXT NOT NULL REFERENCES orgs(id),
    agent_id    TEXT NOT NULL REFERENCES agents(id),
    check_id    TEXT NOT NULL,
    reason      TEXT NOT NULL,
    created_by  TEXT NOT NULL,
    created_ms  INTEGER NOT NULL,
    expires_ms  INTEGER,
    revoked_ms  INTEGER,
    revoked_by  TEXT
) STRICT;
CREATE INDEX check_exceptions_agent ON check_exceptions(agent_id, check_id);
CREATE INDEX check_exceptions_org ON check_exceptions(org_id, created_ms);
";

/// Sign-in activity reported by agents (see `signin.rs`), kept structured
/// for the device's sign-in history and for threshold detections.
/// Bounded per device and per org; the oldest go first.
const SCHEMA_V7: &str = "
CREATE TABLE sign_ins (
    seq          INTEGER PRIMARY KEY,
    org_id       TEXT NOT NULL REFERENCES orgs(id),
    agent_id     TEXT NOT NULL REFERENCES agents(id),
    timestamp_ms INTEGER NOT NULL,
    received_ms  INTEGER NOT NULL,
    kind         TEXT NOT NULL,
    user         TEXT NOT NULL,
    method       TEXT NOT NULL,
    source       TEXT NOT NULL,
    detail       TEXT NOT NULL,
    session_id   TEXT NOT NULL
) STRICT;
CREATE INDEX sign_ins_agent ON sign_ins(agent_id, seq);
CREATE INDEX sign_ins_agent_time ON sign_ins(agent_id, timestamp_ms);
CREATE INDEX sign_ins_org ON sign_ins(org_id, seq);
";

/// DLP findings reported by agents (see `dlp.rs`), with masked samples and
/// full paths (boundary B8). Bounded per device and per org; the oldest go
/// first. `matches` is JSON: the classifiers, counts and samples.
const SCHEMA_V8: &str = "
CREATE TABLE dlp_findings (
    seq          INTEGER PRIMARY KEY,
    org_id       TEXT NOT NULL REFERENCES orgs(id),
    agent_id     TEXT NOT NULL REFERENCES agents(id),
    timestamp_ms INTEGER NOT NULL,
    received_ms  INTEGER NOT NULL,
    rule_id      TEXT NOT NULL,
    channel      TEXT NOT NULL,
    resource     TEXT NOT NULL,
    process      TEXT NOT NULL,
    user         TEXT NOT NULL,
    action       TEXT NOT NULL,
    truncated    INTEGER NOT NULL,
    skipped      INTEGER NOT NULL,
    size         INTEGER NOT NULL,
    matches      TEXT NOT NULL
) STRICT;
CREATE INDEX dlp_findings_agent ON dlp_findings(agent_id, seq);
CREATE INDEX dlp_findings_org ON dlp_findings(org_id, seq);
";

/// DLP findings kept per device and per org. A finding is at most about
/// 16 classifiers x 3 samples x 200 characters plus a 2,048-character path.
pub const MAX_DLP_FINDINGS_PER_AGENT: usize = 5_000;
pub const MAX_DLP_FINDINGS_PER_ORG: usize = 50_000;

/// A stored DLP finding, with where it came from.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct StoredDlpFinding {
    pub seq: i64,
    pub agent_id: String,
    #[serde(flatten)]
    pub finding: crate::dlp::Finding,
}

const DLP_COLS: &str = "seq, agent_id, timestamp_ms, received_ms, rule_id, channel, resource,
    process, user, action, truncated, skipped, size, matches";

fn dlp_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<StoredDlpFinding> {
    let matches: String = r.get(13)?;
    Ok(StoredDlpFinding {
        seq: r.get(0)?,
        agent_id: r.get(1)?,
        finding: crate::dlp::Finding {
            timestamp_ms: r.get(2)?,
            received_ms: r.get(3)?,
            rule_id: r.get(4)?,
            channel: r.get(5)?,
            resource: r.get(6)?,
            process: r.get(7)?,
            user: r.get(8)?,
            action: r.get(9)?,
            truncated: r.get(10)?,
            skipped: r.get(11)?,
            size: u64::try_from(r.get::<_, i64>(12)?).unwrap_or(0),
            matches: serde_json::from_str(&matches).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    13,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })?,
        },
    })
}

/// Sign-in events kept per device and per org.
pub const MAX_SIGN_INS_PER_AGENT: usize = 5_000;
pub const MAX_SIGN_INS_PER_ORG: usize = 100_000;

/// A stored sign-in event, with where it came from.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct StoredSignIn {
    pub seq: i64,
    pub agent_id: String,
    #[serde(flatten)]
    pub sign_in: crate::signin::SignIn,
}

const SIGN_IN_COLS: &str =
    "seq, agent_id, timestamp_ms, received_ms, kind, user, method, source, detail, session_id";

fn sign_in_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<StoredSignIn> {
    let kind: String = r.get(4)?;
    Ok(StoredSignIn {
        seq: r.get(0)?,
        agent_id: r.get(1)?,
        sign_in: crate::signin::SignIn {
            // Only known kinds are ever written.
            kind: crate::signin::Kind::from_label(&kind).ok_or_else(|| {
                rusqlite::Error::FromSqlConversionFailure(
                    4,
                    rusqlite::types::Type::Text,
                    format!("unknown sign-in kind {kind:?}").into(),
                )
            })?,
            timestamp_ms: r.get(2)?,
            received_ms: r.get(3)?,
            user: r.get(5)?,
            method: r.get(6)?,
            source: r.get(7)?,
            detail: r.get(8)?,
            session_id: r.get(9)?,
        },
    })
}

/// Most exceptions in force at once on one device.
pub const MAX_ACTIVE_EXCEPTIONS: usize = 64;

/// A check accepted as failing on one device.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CheckException {
    pub id: String,
    pub org_id: String,
    pub agent_id: String,
    pub check_id: String,
    pub reason: String,
    pub created_by: String,
    pub created_ms: i64,
    /// `None`: until revoked.
    pub expires_ms: Option<i64>,
    pub revoked_ms: Option<i64>,
    pub revoked_by: Option<String>,
}

impl CheckException {
    /// In force: neither revoked nor expired.
    pub fn active(&self, now_ms: i64) -> bool {
        self.revoked_ms.is_none() && self.expires_ms.is_none_or(|e| now_ms < e)
    }
}

/// Why an exception wasn't created.
#[derive(Debug, PartialEq, Eq)]
pub enum ExceptionError {
    /// No such device in the org, or it is revoked.
    NoDevice,
    /// One is already in force for this device and check.
    Duplicate,
    /// `MAX_ACTIVE_EXCEPTIONS` already in force on this device.
    TooMany,
}

const EXCEPTION_COLS: &str = "id, org_id, agent_id, check_id, reason, created_by, created_ms, \
    expires_ms, revoked_ms, revoked_by";

fn exception_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<CheckException> {
    Ok(CheckException {
        id: r.get(0)?,
        org_id: r.get(1)?,
        agent_id: r.get(2)?,
        check_id: r.get(3)?,
        reason: r.get(4)?,
        created_by: r.get(5)?,
        created_ms: r.get(6)?,
        expires_ms: r.get(7)?,
        revoked_ms: r.get(8)?,
        revoked_by: r.get(9)?,
    })
}

/// Longest stored audit detail (JSON text); longer details are replaced by
/// a marker.
pub const AUDIT_DETAIL_MAX: usize = 4096;

/// An admin action to record.
#[derive(Debug, Clone)]
pub struct NewAudit {
    pub at_ms: i64,
    pub actor: String,
    pub org_id: Option<String>,
    pub action: String,
    pub target: Option<String>,
    pub status: u16,
    pub detail: serde_json::Value,
}

/// A recorded admin action.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct AuditEntry {
    pub seq: i64,
    pub at_ms: i64,
    pub actor: String,
    pub org_id: Option<String>,
    pub action: String,
    pub target: Option<String>,
    pub status: u16,
    pub detail: serde_json::Value,
    /// Hex SHA-256 chaining this entry to the one before.
    pub hash: String,
}

/// Result of checking the audit chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditCheck {
    /// Every entry links to the previous one. `head` is the last hash (hex),
    /// to compare with copies kept elsewhere (the `audit:` log lines).
    Intact { entries: u64, head: String },
    /// The first entry whose hash or link doesn't match.
    Broken { seq: i64 },
}

#[allow(clippy::too_many_arguments)]
fn audit_hash(
    prev: &[u8],
    seq: i64,
    at_ms: i64,
    actor: &str,
    org_id: Option<&str>,
    action: &str,
    target: Option<&str>,
    status: i64,
    detail: &str,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"samara-audit-v1\0");
    h.update(prev);
    h.update(seq.to_be_bytes());
    h.update(at_ms.to_be_bytes());
    h.update(status.to_be_bytes());
    // Length-prefixed, with a presence tag for optional fields, so no two
    // different entries hash the same input.
    for f in [Some(actor), org_id, Some(action), target, Some(detail)] {
        match f {
            Some(v) => {
                h.update([1]);
                h.update((v.len() as u64).to_be_bytes());
                h.update(v.as_bytes());
            }
            None => h.update([0]),
        }
    }
    h.finalize().into()
}

struct Inner {
    conn: Connection,
    /// Recent alert-creation times per agent, for rate limiting. In memory
    /// only: a restart resets it, which at worst grants an agent one more
    /// hour's budget.
    alert_budget: HashMap<String, VecDeque<i64>>,
}

pub struct Store {
    inner: Mutex<Inner>,
}

impl Default for Store {
    /// An in-memory store, for tests.
    fn default() -> Self {
        Self::open_in_memory().expect("in-memory SQLite")
    }
}

/// 256-bit random secret, hex-encoded.
pub fn random_secret() -> String {
    let bytes: [u8; 32] = rand::rng().random();
    hex::encode(bytes)
}

pub fn token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Public, non-secret identifier for a token (prefix of its hash).
fn token_id(hash: &[u8]) -> String {
    hex::encode(&hash[..hash.len().min(8)])
}

/// Map a stored label back to the fixed set the code produces. The database
/// is trusted, but this keeps a tampered or corrupt row from producing an
/// arbitrary string where the API promises an enum.
fn state_label(s: &str) -> &'static str {
    ["pass", "fail", "warn", "not_applicable", "unknown"]
        .into_iter()
        .find(|l| *l == s)
        .unwrap_or("unknown")
}

fn severity_label(s: &str) -> &'static str {
    ["info", "low", "medium", "high", "critical", "unspecified"]
        .into_iter()
        .find(|l| *l == s)
        .unwrap_or("unspecified")
}

fn kind_label(s: &str) -> &'static str {
    [KIND_POSTURE, KIND_DETECTION, KIND_DLP]
        .into_iter()
        .find(|l| *l == s)
        .unwrap_or("unknown")
}

fn to_i64(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

const AGENT_COLS: &str = "id, org_id, hostname, platform, os_version, agent_version, \
    enrolled_at_ms, last_seen_ms, revoked, cert_serial, prev_serial";

fn agent_row(r: &Row<'_>) -> rusqlite::Result<Agent> {
    Ok(Agent {
        id: r.get(0)?,
        org_id: r.get(1)?,
        hostname: r.get(2)?,
        platform: r.get(3)?,
        os_version: r.get(4)?,
        agent_version: r.get(5)?,
        enrolled_at_ms: r.get(6)?,
        last_seen_ms: r.get(7)?,
        revoked: r.get(8)?,
        cert_serial: r.get(9)?,
        prev_serial: r.get(10)?,
    })
}

const ALERT_COLS: &str = "id, org_id, agent_id, hostname, kind, check_id, title, severity, \
    detail, opened_ms, resolved_ms, acknowledged_ms, hits, last_ms";

fn alert_row(r: &Row<'_>) -> rusqlite::Result<Alert> {
    Ok(Alert {
        id: r.get(0)?,
        org_id: r.get(1)?,
        agent_id: r.get(2)?,
        hostname: r.get(3)?,
        kind: kind_label(&r.get::<_, String>(4)?),
        check_id: r.get(5)?,
        title: r.get(6)?,
        severity: severity_label(&r.get::<_, String>(7)?),
        detail: r.get(8)?,
        opened_ms: r.get(9)?,
        resolved_ms: r.get(10)?,
        acknowledged_ms: r.get(11)?,
        hits: r.get(12)?,
        last_ms: r.get(13)?,
    })
}

/// Record an alert change for the notifier, in the caller's transaction.
fn journal(tx: &Transaction<'_>, event: &str, a: &Alert, now_ms: i64) -> Result<()> {
    let body = serde_json::to_string(a).map_err(|e| StoreError(format!("journal: {e}")))?;
    let seq: i64 = tx
        .prepare_cached(
            "INSERT INTO alert_journal (at_ms, org_id, severity, event, body)
             VALUES (?1, ?2, ?3, ?4, ?5) RETURNING seq",
        )?
        .query_row(params![now_ms, a.org_id, a.severity, event, body], |r| {
            r.get(0)
        })?;
    // Bounded: the oldest entries go first (a destination that far behind
    // has lost them; the notifier logs the gap).
    if seq > MAX_JOURNAL && seq % 64 == 0 {
        tx.prepare_cached("DELETE FROM alert_journal WHERE seq <= ?1")?
            .execute([seq - MAX_JOURNAL])?;
    }
    Ok(())
}

fn alert_by_id(c: &Connection, id: &str) -> Result<Option<Alert>> {
    Ok(
        c.prepare_cached(&format!("SELECT {ALERT_COLS} FROM alerts WHERE id = ?1"))?
            .query_row([id], alert_row)
            .optional()?,
    )
}

/// What to open: see [`open_alert`].
struct NewAlert<'a> {
    kind: &'static str,
    check_id: &'a str,
    title: &'a str,
    severity: &'static str,
    detail: &'a str,
}

/// Open an alert unless the agent's hourly budget or the org's cap says
/// no. Returns whether it was opened. The caller has checked there is no
/// open alert for the same (agent, check_id).
fn open_alert(
    tx: &Transaction<'_>,
    budget: &mut VecDeque<i64>,
    total: &mut Option<usize>,
    agent: &Agent,
    new: &NewAlert<'_>,
    now_ms: i64,
) -> Result<bool> {
    while budget.front().is_some_and(|t| now_ms - t >= 3_600_000) {
        budget.pop_front();
    }
    if budget.len() >= MAX_NEW_ALERTS_PER_AGENT_PER_HOUR {
        return Ok(false);
    }
    let count = match *total {
        Some(n) => n,
        None => {
            let n: i64 = tx
                .prepare_cached("SELECT count(*) FROM alerts WHERE org_id = ?1")?
                .query_row([&agent.org_id], |r| r.get(0))?;
            usize::try_from(n).unwrap_or(usize::MAX)
        }
    };
    if count >= MAX_ALERTS_PER_ORG {
        // Evict the oldest resolved alert; if every alert is open, refuse
        // rather than evict a live one.
        let evicted = tx
            .prepare_cached(
                "DELETE FROM alerts WHERE seq = (
                     SELECT seq FROM alerts WHERE org_id = ?1 AND resolved_ms IS NOT NULL
                     ORDER BY resolved_ms, seq LIMIT 1)",
            )?
            .execute([&agent.org_id])?;
        if evicted == 0 {
            *total = Some(count);
            return Ok(false);
        }
        *total = Some(count - evicted);
    } else {
        *total = Some(count);
    }
    budget.push_back(now_ms);
    let a = Alert {
        id: uuid::Uuid::new_v4().to_string(),
        org_id: agent.org_id.clone(),
        agent_id: agent.id.clone(),
        hostname: samara_common::display_safe(&agent.hostname, 255),
        kind: new.kind,
        check_id: new.check_id.to_string(),
        title: new.title.to_string(),
        severity: new.severity,
        detail: new.detail.to_string(),
        opened_ms: now_ms,
        resolved_ms: None,
        acknowledged_ms: None,
        hits: 1,
        last_ms: now_ms,
    };
    tx.prepare_cached(&format!(
        "INSERT INTO alerts ({ALERT_COLS})
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, NULL, 1, ?10)"
    ))?
    .execute(params![
        a.id, a.org_id, a.agent_id, a.hostname, a.kind, a.check_id, a.title, a.severity, a.detail,
        now_ms
    ])?;
    *total = total.map(|n| n + 1);
    journal(tx, "opened", &a, now_ms)?;
    Ok(true)
}

fn get_agent(c: &Connection, id: &str) -> Result<Option<Agent>> {
    Ok(
        c.prepare_cached(&format!("SELECT {AGENT_COLS} FROM agents WHERE id = ?1"))?
            .query_row([id], agent_row)
            .optional()?,
    )
}

fn org_exists(c: &Connection, id: &str) -> Result<bool> {
    Ok(c.prepare_cached("SELECT 1 FROM orgs WHERE id = ?1")?
        .exists([id])?)
}

fn load_posture(c: &Connection, agent_id: &str) -> Result<Option<Posture>> {
    let head: Option<(i64, i64)> = c
        .prepare_cached("SELECT reported_ms, received_ms FROM posture WHERE agent_id = ?1")?
        .query_row([agent_id], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let Some((reported_ms, received_ms)) = head else {
        return Ok(None);
    };
    let mut stmt = c.prepare_cached(
        "SELECT id, title, state, severity, detail, value FROM posture_checks
         WHERE agent_id = ?1 ORDER BY idx",
    )?;
    let checks = stmt
        .query_map([agent_id], |r| {
            Ok(Check {
                id: r.get(0)?,
                title: r.get(1)?,
                state: state_label(&r.get::<_, String>(2)?),
                severity: severity_label(&r.get::<_, String>(3)?),
                detail: r.get(4)?,
                value: r.get(5)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Some(Posture {
        reported_ms,
        received_ms,
        checks,
    }))
}

/// Resolve open alerts of an agent whose check is not kept. Returns how
/// many were resolved.
/// Resolve the agent's open alerts for which `keep(kind, check_id)` is
/// false, journaling each.
fn resolve_alerts(
    tx: &Transaction<'_>,
    agent_id: &str,
    keep: impl Fn(&str, &str) -> bool,
    now_ms: i64,
) -> Result<usize> {
    let open: Vec<Alert> = tx
        .prepare_cached(&format!(
            "SELECT {ALERT_COLS} FROM alerts WHERE agent_id = ?1 AND resolved_ms IS NULL"
        ))?
        .query_map([agent_id], alert_row)?
        .collect::<rusqlite::Result<_>>()?;
    let mut done = 0;
    for mut a in open {
        if !keep(a.kind, &a.check_id) {
            tx.prepare_cached("UPDATE alerts SET resolved_ms = ?2 WHERE id = ?1")?
                .execute(params![a.id, now_ms])?;
            a.resolved_ms = Some(now_ms);
            journal(tx, "resolved", &a, now_ms)?;
            done += 1;
        }
    }
    Ok(done)
}

impl Store {
    /// Open (or create) the database at `path`. Refuses a path that other
    /// users could modify (see [`check_db_path`]) and a file that is not a
    /// Samara database or comes from a newer server version.
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        // Check and open the same resolved path: resolving the path again
        // here would follow a link its owner could retarget in between.
        let real = check_db_path(path)?;
        // No SQLITE_OPEN_CREATE (check_db_path created the file with safe
        // permissions), no SQLITE_OPEN_URI (the path is a plain path), and
        // NOFOLLOW against a symlink swapped in after the check (it refuses
        // a symlink anywhere in the path, so the path must be resolved).
        let conn = Connection::open_with_flags(
            &real,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .with_context(|| format!("opening database {}", path.display()))?;
        // SQLite silently falls back to read-only when it can't write; the
        // server would start and then fail every request.
        if conn.is_readonly(rusqlite::MAIN_DB)? {
            bail!("database {} is not writable", path.display());
        }
        let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            bail!(
                "database {}: could not enable WAL (got {mode})",
                path.display()
            );
        }
        Self::init(conn).with_context(|| format!("database {}", path.display()))
    }

    pub fn open_in_memory() -> anyhow::Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(mut conn: Connection) -> anyhow::Result<Self> {
        // FULL: a commit (a revocation, a consumed token use) survives power
        // loss, not just a process crash. secure_delete overwrites deleted
        // rows. trusted_schema OFF: schema contents can't call functions
        // with side effects.
        conn.execute_batch(
            "PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA secure_delete = ON;
             PRAGMA trusted_schema = OFF;
             PRAGMA cell_size_check = ON;",
        )?;
        // Only an external process (an operator's sqlite3 session) can hold
        // the lock: keep the stall it causes short.
        conn.busy_timeout(std::time::Duration::from_secs(1))?;
        let app: i64 = conn.pragma_query_value(None, "application_id", |r| r.get(0))?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        let objects: i64 =
            conn.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))?;
        // Accept exactly: a Samara database of a known version, or a
        // completely empty file.
        let fresh = app == 0 && version == 0 && objects == 0;
        if !fresh && app != APPLICATION_ID {
            bail!("not a Samara database (application_id {app:#x})");
        }
        if version > SCHEMA_VERSION {
            bail!(
                "schema version {version} is newer than this server supports ({SCHEMA_VERSION}); \
                 refusing to downgrade"
            );
        }
        if !fresh && version < 1 {
            bail!("not a Samara database (schema version {version})");
        }
        if fresh || version < SCHEMA_VERSION {
            let tx = conn.transaction()?;
            if fresh {
                tx.execute_batch(SCHEMA_V1)?;
                tx.pragma_update(None, "application_id", APPLICATION_ID)?;
            }
            if fresh || version < 2 {
                tx.execute_batch(SCHEMA_V2)?;
            }
            if fresh || version < 3 {
                tx.execute_batch(SCHEMA_V3)?;
            }
            if fresh || version < 4 {
                tx.execute_batch(SCHEMA_V4)?;
            }
            if fresh || version < 5 {
                tx.execute_batch(SCHEMA_V5)?;
            }
            if fresh || version < 6 {
                tx.execute_batch(SCHEMA_V6)?;
            }
            if fresh || version < 7 {
                tx.execute_batch(SCHEMA_V7)?;
            }
            if fresh || version < 8 {
                tx.execute_batch(SCHEMA_V8)?;
            }
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            tx.commit()?;
        }
        let check: String = conn.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
        if check != "ok" {
            bail!("integrity check failed: {check}");
        }
        Ok(Self {
            inner: Mutex::new(Inner {
                conn,
                alert_budget: HashMap::new(),
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A panic mid-transaction rolls the transaction back when it drops,
        // so the connection is consistent even if the lock was poisoned.
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Run `f` as one IMMEDIATE transaction, committed if `f` returns `Ok`.
    fn write<T>(
        &self,
        f: impl FnOnce(&Transaction<'_>, &mut HashMap<String, VecDeque<i64>>) -> Result<T>,
    ) -> Result<T> {
        let mut g = self.lock();
        let Inner { conn, alert_budget } = &mut *g;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = f(&tx, alert_budget)?;
        tx.commit()?;
        Ok(out)
    }

    fn read<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        f(&self.lock().conn)
    }

    pub fn create_org(&self, name: String) -> Result<Org> {
        let org = Org {
            id: uuid::Uuid::new_v4().to_string(),
            name,
        };
        self.write(|tx, _| {
            tx.execute(
                "INSERT INTO orgs (id, name, created_ms) VALUES (?1, ?2, ?3)",
                params![org.id, org.name, samara_common::now_ms()],
            )?;
            let policy = Policy {
                version: 1,
                ..Default::default()
            };
            tx.execute(
                "INSERT INTO policies (org_id, version, body) VALUES (?1, 1, ?2)",
                params![org.id, policy.encode_to_vec()],
            )?;
            Ok(())
        })?;
        Ok(org)
    }

    pub fn orgs(&self) -> Result<Vec<Org>> {
        self.read(|c| {
            Ok(
                c.prepare_cached("SELECT id, name FROM orgs ORDER BY created_ms, id")?
                    .query_map([], |r| {
                        Ok(Org {
                            id: r.get(0)?,
                            name: r.get(1)?,
                        })
                    })?
                    .collect::<rusqlite::Result<_>>()?,
            )
        })
    }

    pub fn org(&self, id: &str) -> Result<Option<Org>> {
        self.read(|c| {
            Ok(c.prepare_cached("SELECT id, name FROM orgs WHERE id = ?1")?
                .query_row([id], |r| {
                    Ok(Org {
                        id: r.get(0)?,
                        name: r.get(1)?,
                    })
                })
                .optional()?)
        })
    }

    /// The org's agent address override, or `None` if it has none (outer
    /// `None`: no such org).
    pub fn org_agent_url(&self, id: &str) -> Result<Option<Option<String>>> {
        self.read(|c| {
            Ok(
                c.prepare_cached("SELECT agent_url FROM orgs WHERE id = ?1")?
                    .query_row([id], |r| r.get(0))
                    .optional()?,
            )
        })
    }

    /// Set or clear the org's agent address. The caller validates it.
    /// Returns false if the org doesn't exist.
    pub fn set_org_agent_url(&self, id: &str, url: Option<&str>) -> Result<bool> {
        self.write(|tx, _| {
            Ok(tx.execute(
                "UPDATE orgs SET agent_url = ?2 WHERE id = ?1",
                params![id, url],
            )? == 1)
        })
    }

    /// Create an enrollment token; returns `(token_id, plaintext_token)`,
    /// or `None` if the org doesn't exist. The plaintext is shown to the
    /// admin once and never stored.
    pub fn create_token(
        &self,
        org_id: &str,
        expires_at_ms: i64,
        max_uses: Option<u32>,
    ) -> Result<Option<(String, String)>> {
        self.write(|tx, _| {
            if !org_exists(tx, org_id)? {
                return Ok(None);
            }
            let token = random_secret();
            let hash = token_hash(&token);
            tx.execute(
                "INSERT INTO enrollment_tokens (hash, org_id, expires_at_ms, max_uses)
                 VALUES (?1, ?2, ?3, ?4)",
                params![&hash[..], org_id, expires_at_ms, max_uses],
            )?;
            Ok(Some((token_id(&hash), token)))
        })
    }

    pub fn tokens(&self, org_id: &str) -> Result<Vec<TokenInfo>> {
        self.read(|c| {
            Ok(c.prepare_cached(
                "SELECT hash, org_id, expires_at_ms, max_uses, uses, revoked
                 FROM enrollment_tokens WHERE org_id = ?1 ORDER BY expires_at_ms, hash",
            )?
            .query_map([org_id], |r| {
                Ok(TokenInfo {
                    id: token_id(&r.get::<_, Vec<u8>>(0)?),
                    org_id: r.get(1)?,
                    expires_at_ms: r.get(2)?,
                    max_uses: r.get(3)?,
                    uses: r.get(4)?,
                    revoked: r.get(5)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?)
        })
    }

    pub fn revoke_token(&self, org_id: &str, id: &str) -> Result<bool> {
        self.write(|tx, _| {
            let n = tx.execute(
                "UPDATE enrollment_tokens SET revoked = 1
                 WHERE org_id = ?1 AND lower(hex(substr(hash, 1, 8))) = ?2",
                params![org_id, id],
            )?;
            Ok(n > 0)
        })
    }

    /// Atomically validate and consume one use of an enrollment token,
    /// issue the agent's certificate with `issue(agent_id)` (returning the
    /// certificate and its serial) and register the agent with that serial.
    /// Either all of it commits or none of it does: a failed issue or write
    /// burns no token use and leaves no agent row behind.
    pub fn enroll<C>(
        &self,
        token: &str,
        host: &HostInfo,
        now_ms: i64,
        issue: impl FnOnce(&str) -> anyhow::Result<(C, String)>,
    ) -> std::result::Result<(Agent, Org, C), TokenError> {
        let mut issue_failed = false;
        let r = self.write(|tx, _| {
            let hash = token_hash(token);
            let row: Option<(String, i64, Option<u32>, u32, bool)> = tx
                .prepare_cached(
                    "SELECT org_id, expires_at_ms, max_uses, uses, revoked
                     FROM enrollment_tokens WHERE hash = ?1",
                )?
                .query_row([&hash[..]], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })
                .optional()?;
            // Deliberately one error for every failure mode: no token oracle.
            let Some((org_id, expires_at_ms, max_uses, uses, revoked)) = row else {
                return Ok(Err(TokenError::Invalid));
            };
            let exhausted = max_uses.is_some_and(|m| uses >= m);
            if revoked || exhausted || now_ms >= expires_at_ms {
                return Ok(Err(TokenError::Invalid));
            }
            tx.execute(
                "UPDATE enrollment_tokens SET uses = uses + 1 WHERE hash = ?1",
                [&hash[..]],
            )?;
            let Some(name) = tx
                .query_row("SELECT name FROM orgs WHERE id = ?1", [&org_id], |r| {
                    r.get::<_, String>(0)
                })
                .optional()?
            else {
                return Ok(Err(TokenError::Invalid));
            };
            let agent = Agent {
                id: uuid::Uuid::new_v4().to_string(),
                org_id: org_id.clone(),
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
            let (cert, serial) = match issue(&agent.id) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %format!("{e:#}"), "issuing agent certificate");
                    issue_failed = true;
                    // Err, not Ok(Err): roll back the consumed use.
                    return Err(StoreError("certificate issue failed".into()));
                }
            };
            let agent = Agent {
                cert_serial: Some(serial),
                ..agent
            };
            tx.execute(
                &format!("INSERT INTO agents ({AGENT_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9, NULL)"),
                params![
                    agent.id,
                    agent.org_id,
                    agent.hostname,
                    agent.platform,
                    agent.os_version,
                    agent.agent_version,
                    now_ms,
                    now_ms,
                    agent.cert_serial
                ],
            )?;
            Ok(Ok((agent, Org { id: org_id, name }, cert)))
        });
        r.unwrap_or_else(|e| {
            if issue_failed {
                return Err(TokenError::Issue);
            }
            tracing::error!(error = %e, "enrollment failed: store unavailable");
            Err(TokenError::Unavailable)
        })
    }

    /// Record the serial of a newly issued certificate. `presented` is the
    /// serial the renewal was authenticated with (None at enrollment).
    pub fn set_cert_serial(
        &self,
        id: &str,
        new_serial: String,
        presented: Option<String>,
    ) -> Result<()> {
        self.write(|tx, _| {
            tx.execute(
                "UPDATE agents SET cert_serial = ?2, prev_serial = ?3 WHERE id = ?1",
                params![id, new_serial, presented],
            )?;
            Ok(())
        })
    }

    /// Atomically check that `serial` is a live certificate for agent `id`.
    ///
    /// * newest serial: accepted; any grace for the previous one ends
    /// * previous serial, before the newest was ever used: accepted (the
    ///   renewal response may have been lost, or the agent not yet reconnected)
    /// * anything else: a superseded certificate, meaning the identity has been
    ///   cloned. The agent is revoked and must re-enroll.
    pub fn check_agent_cert(
        &self,
        id: &str,
        serial: &str,
    ) -> std::result::Result<Agent, CertCheck> {
        let r = self.write(|tx, _| {
            let Some(mut a) = get_agent(tx, id)? else {
                return Ok(Err(CertCheck::Denied));
            };
            if a.revoked {
                return Ok(Err(CertCheck::Denied));
            }
            if a.cert_serial.as_deref() == Some(serial) {
                if a.prev_serial.take().is_some() {
                    tx.execute("UPDATE agents SET prev_serial = NULL WHERE id = ?1", [id])?;
                }
                return Ok(Ok(a));
            }
            if a.prev_serial.as_deref() == Some(serial) {
                return Ok(Ok(a));
            }
            // Logged before the write so the signal survives a failed write.
            tracing::warn!(agent_id = ?id, "audit: superseded certificate presented");
            tx.execute("UPDATE agents SET revoked = 1 WHERE id = ?1", [id])?;
            // A revoked device no longer has open alerts (like admin revoke).
            resolve_alerts(tx, id, |_, _| false, samara_common::now_ms())?;
            Ok(Err(CertCheck::CloneDetected))
        });
        r.unwrap_or_else(|e| {
            tracing::error!(error = %e, "certificate check failed: store unavailable");
            Err(CertCheck::Unavailable)
        })
    }

    /// Look up an active (non-revoked) agent.
    pub fn active_agent(&self, id: &str) -> Result<Option<Agent>> {
        Ok(self.read(|c| get_agent(c, id))?.filter(|a| !a.revoked))
    }

    /// Record that an agent was seen. To keep durable writes (each an
    /// fsync) off the hot path, `last_seen_ms` is only rewritten once it is
    /// [`TOUCH_COALESCE_MS`] old, unless the host details changed. A no-op
    /// transaction writes nothing to the WAL.
    pub fn touch_agent(&self, id: &str, host: Option<&HostInfo>, now_ms: i64) -> Result<()> {
        self.write(|tx, _| {
            let stale = now_ms.saturating_sub(TOUCH_COALESCE_MS);
            match host {
                Some(h) => tx.execute(
                    "UPDATE agents SET last_seen_ms = ?2, hostname = ?3, os_version = ?4,
                     agent_version = ?5
                     WHERE id = ?1 AND (last_seen_ms <= ?6 OR hostname IS NOT ?3
                        OR os_version IS NOT ?4 OR agent_version IS NOT ?5)",
                    params![id, now_ms, h.hostname, h.os_version, h.agent_version, stale],
                )?,
                None => tx.execute(
                    "UPDATE agents SET last_seen_ms = ?2 WHERE id = ?1 AND last_seen_ms <= ?3",
                    params![id, now_ms, stale],
                )?,
            };
            Ok(())
        })
    }

    pub fn agents(&self, org_id: &str) -> Result<Vec<Agent>> {
        self.read(|c| {
            Ok(c.prepare_cached(&format!(
                "SELECT {AGENT_COLS} FROM agents WHERE org_id = ?1 ORDER BY enrolled_at_ms, id"
            ))?
            .query_map([org_id], agent_row)?
            .collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Accept `check_id` failing on one device. Checked and written in one
    /// transaction, so two admins can't both add the same exception.
    #[allow(clippy::too_many_arguments)]
    pub fn create_exception(
        &self,
        org_id: &str,
        agent_id: &str,
        check_id: &str,
        reason: &str,
        created_by: &str,
        now_ms: i64,
        expires_ms: Option<i64>,
    ) -> Result<std::result::Result<CheckException, ExceptionError>> {
        self.write(|tx, _| {
            let live: Option<bool> = tx
                .prepare_cached("SELECT revoked FROM agents WHERE id = ?1 AND org_id = ?2")?
                .query_row(params![agent_id, org_id], |r| {
                    r.get::<_, bool>(0).map(|v| !v)
                })
                .optional()?;
            if live != Some(true) {
                return Ok(Err(ExceptionError::NoDevice));
            }
            let active: Vec<CheckException> = tx
                .prepare_cached(&format!(
                    "SELECT {EXCEPTION_COLS} FROM check_exceptions
                     WHERE agent_id = ?1 AND revoked_ms IS NULL"
                ))?
                .query_map([agent_id], exception_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?
                .into_iter()
                .filter(|e| e.active(now_ms))
                .collect();
            if active.iter().any(|e| e.check_id == check_id) {
                return Ok(Err(ExceptionError::Duplicate));
            }
            if active.len() >= MAX_ACTIVE_EXCEPTIONS {
                return Ok(Err(ExceptionError::TooMany));
            }
            let e = CheckException {
                id: uuid::Uuid::new_v4().to_string(),
                org_id: org_id.to_string(),
                agent_id: agent_id.to_string(),
                check_id: check_id.to_string(),
                reason: reason.to_string(),
                created_by: created_by.to_string(),
                created_ms: now_ms,
                expires_ms,
                revoked_ms: None,
                revoked_by: None,
            };
            tx.execute(
                &format!(
                    "INSERT INTO check_exceptions ({EXCEPTION_COLS})
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, NULL)"
                ),
                params![
                    e.id,
                    e.org_id,
                    e.agent_id,
                    e.check_id,
                    e.reason,
                    e.created_by,
                    e.created_ms,
                    e.expires_ms
                ],
            )?;
            Ok(Ok(e))
        })
    }

    /// Every exception in an org, newest first, including expired and
    /// revoked ones (they are the record of what was accepted).
    /// `agent_id` limits it to one device.
    pub fn exceptions(
        &self,
        org_id: &str,
        agent_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<CheckException>> {
        self.read(|c| {
            Ok(c.prepare_cached(&format!(
                "SELECT {EXCEPTION_COLS} FROM check_exceptions WHERE org_id = ?1
                 AND (?2 IS NULL OR agent_id = ?2)
                 ORDER BY created_ms DESC, id LIMIT ?3"
            ))?
            .query_map(
                params![org_id, agent_id, i64::try_from(limit).unwrap_or(i64::MAX)],
                exception_row,
            )?
            .collect::<rusqlite::Result<_>>()?)
        })
    }

    /// The exceptions in force on one device.
    pub fn active_exceptions(
        &self,
        org_id: &str,
        agent_id: &str,
        now_ms: i64,
    ) -> Result<Vec<CheckException>> {
        self.read(|c| {
            Ok(c.prepare_cached(&format!(
                "SELECT {EXCEPTION_COLS} FROM check_exceptions
                 WHERE org_id = ?1 AND agent_id = ?2 AND revoked_ms IS NULL"
            ))?
            .query_map(params![org_id, agent_id], exception_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .filter(|e| e.active(now_ms))
            .collect())
        })
    }

    /// Revoke an exception that isn't already revoked; returns it, or `None`
    /// if there is no such unrevoked exception in the org.
    pub fn revoke_exception(
        &self,
        org_id: &str,
        id: &str,
        by: &str,
        now_ms: i64,
    ) -> Result<Option<CheckException>> {
        self.write(|tx, _| {
            let n = tx.execute(
                "UPDATE check_exceptions SET revoked_ms = ?3, revoked_by = ?4
                 WHERE id = ?1 AND org_id = ?2 AND revoked_ms IS NULL",
                params![id, org_id, now_ms, by],
            )?;
            if n == 0 {
                return Ok(None);
            }
            Ok(tx
                .prepare_cached(&format!(
                    "SELECT {EXCEPTION_COLS} FROM check_exceptions WHERE id = ?1"
                ))?
                .query_row([id], exception_row)
                .optional()?)
        })
    }

    /// Revoke an agent and resolve its open alerts, in one transaction.
    pub fn revoke_agent(&self, org_id: &str, id: &str) -> Result<bool> {
        self.write(|tx, _| {
            let n = tx.execute(
                "UPDATE agents SET revoked = 1 WHERE id = ?1 AND org_id = ?2",
                params![id, org_id],
            )?;
            if n > 0 {
                resolve_alerts(tx, id, |_, _| false, samara_common::now_ms())?;
            }
            Ok(n > 0)
        })
    }

    pub fn policy(&self, org_id: &str) -> Result<Policy> {
        self.read(|c| {
            let body: Option<Vec<u8>> = c
                .prepare_cached("SELECT body FROM policies WHERE org_id = ?1")?
                .query_row([org_id], |r| r.get(0))
                .optional()?;
            match body {
                None => Ok(Policy::default()),
                Some(b) => Policy::decode(b.as_slice())
                    .map_err(|e| StoreError(format!("policy for org {org_id}: {e}"))),
            }
        })
    }

    /// Replace an org's policy; the server assigns the next version.
    pub fn set_policy(&self, org_id: &str, policy: Policy) -> Result<Option<u64>> {
        self.update_policy(org_id, |_| policy)
    }

    /// Replace the organization's policy with `change(current)`, in one
    /// transaction, so that two admins saving different parts of it (the
    /// DLP rules and the browser rules) don't undo each other.
    pub fn update_policy(
        &self,
        org_id: &str,
        change: impl FnOnce(Policy) -> Policy,
    ) -> Result<Option<u64>> {
        self.write(|tx, _| {
            if !org_exists(tx, org_id)? {
                return Ok(None);
            }
            let current: Option<(i64, Vec<u8>)> = tx
                .query_row(
                    "SELECT version, body FROM policies WHERE org_id = ?1",
                    [org_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let before = match &current {
                Some((_, body)) => Policy::decode(body.as_slice())
                    .map_err(|e| StoreError(format!("policy for org {org_id}: {e}")))?,
                None => Policy::default(),
            };
            let mut policy = change(before);
            let next = current.map_or(1, |(v, _)| v.saturating_add(1));
            policy.version = u64::try_from(next).unwrap_or(1);
            tx.execute(
                "INSERT INTO policies (org_id, version, body) VALUES (?1, ?2, ?3)
                 ON CONFLICT(org_id) DO UPDATE SET version = excluded.version, body = excluded.body",
                params![org_id, next, policy.encode_to_vec()],
            )?;
            Ok(Some(policy.version))
        })
    }

    pub fn add_events(&self, events: Vec<StoredEvent>) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        self.write(|tx, _| {
            let mut added: HashMap<String, i64> = HashMap::new();
            let mut by_agent: HashMap<&str, i64> = HashMap::new();
            let mut org_of: HashMap<&str, &str> = HashMap::new();
            let mut insert = tx.prepare_cached(
                "INSERT INTO events (org_id, agent_id, id, timestamp_ms, received_ms, severity, summary)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for e in &events {
                insert.execute(params![
                    e.org_id,
                    e.agent_id,
                    e.id,
                    e.timestamp_ms,
                    e.received_ms,
                    e.severity,
                    e.summary
                ])?;
                *added.entry(e.org_id.clone()).or_default() += 1;
                *by_agent.entry(e.agent_id.as_str()).or_default() += 1;
                org_of.insert(e.agent_id.as_str(), e.org_id.as_str());
            }
            // Removed rows per agent, to keep agent_event_counts exact.
            let mut removed: HashMap<String, i64> = HashMap::new();
            // First each agent's share: its own oldest go.
            let agent_cap = to_i64(MAX_EVENTS_PER_AGENT);
            let mut count_agent = tx.prepare_cached(
                "INSERT INTO agent_event_counts (agent_id, n) VALUES (?1, ?2)
                 ON CONFLICT(agent_id) DO UPDATE SET n = n + excluded.n
                 RETURNING n",
            )?;
            let mut trim_agent = tx.prepare_cached(
                "DELETE FROM events WHERE seq IN (
                     SELECT seq FROM events WHERE agent_id = ?1 ORDER BY seq LIMIT ?2)",
            )?;
            for (agent, n) in &by_agent {
                let total: i64 = count_agent.query_row(params![agent, n], |r| r.get(0))?;
                if total > agent_cap {
                    let gone = to_i64(trim_agent.execute(params![agent, total - agent_cap])?);
                    *removed.entry(agent.to_string()).or_default() += gone;
                    *added.entry(org_of[agent].to_string()).or_default() -= gone;
                }
            }
            // Then each org's newest MAX_EVENTS_PER_ORG.
            let cap = to_i64(MAX_EVENTS_PER_ORG);
            let mut count = tx.prepare_cached(
                "INSERT INTO event_counts (org_id, n) VALUES (?1, ?2)
                 ON CONFLICT(org_id) DO UPDATE SET n = n + excluded.n
                 RETURNING n",
            )?;
            let mut trim = tx.prepare_cached(
                "DELETE FROM events WHERE seq IN (
                     SELECT seq FROM events WHERE org_id = ?1 ORDER BY seq LIMIT ?2)
                 RETURNING agent_id",
            )?;
            let mut set = tx.prepare_cached("UPDATE event_counts SET n = ?2 WHERE org_id = ?1")?;
            for (org, n) in &added {
                let total: i64 = count.query_row(params![org, n], |r| r.get(0))?;
                if total > cap {
                    let mut rows = trim.query(params![org, total - cap])?;
                    while let Some(r) = rows.next()? {
                        *removed.entry(r.get(0)?).or_default() += 1;
                    }
                    set.execute(params![org, cap])?;
                }
            }
            let mut uncount = tx.prepare_cached(
                "UPDATE agent_event_counts SET n = n - ?2 WHERE agent_id = ?1",
            )?;
            for (agent, gone) in removed {
                uncount.execute(params![agent, gone])?;
            }
            Ok(())
        })
    }

    /// Record the latest posture for an active agent. Returns `None` if the
    /// agent is unknown or revoked, otherwise whether any check's state
    /// changed since the previous report.
    pub fn set_posture(&self, agent_id: &str, posture: Posture) -> Result<Option<bool>> {
        self.write(|tx, _| {
            if !get_agent(tx, agent_id)?.is_some_and(|a| !a.revoked) {
                return Ok(None);
            }
            let key = |p: &Posture| {
                p.checks
                    .iter()
                    .map(|c| (c.id.clone(), c.state))
                    .collect::<Vec<_>>()
            };
            let changed = load_posture(tx, agent_id)?.is_none_or(|old| key(&old) != key(&posture));
            tx.execute("DELETE FROM posture_checks WHERE agent_id = ?1", [agent_id])?;
            tx.execute(
                "INSERT INTO posture (agent_id, reported_ms, received_ms) VALUES (?1, ?2, ?3)
                 ON CONFLICT(agent_id) DO UPDATE SET
                     reported_ms = excluded.reported_ms, received_ms = excluded.received_ms",
                params![agent_id, posture.reported_ms, posture.received_ms],
            )?;
            let mut insert = tx.prepare_cached(
                "INSERT INTO posture_checks (agent_id, idx, id, title, state, severity, detail, value)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for (i, c) in posture.checks.iter().enumerate() {
                insert.execute(params![
                    agent_id,
                    to_i64(i),
                    c.id,
                    c.title,
                    c.state,
                    c.severity,
                    c.detail,
                    c.value
                ])?;
            }
            Ok(Some(changed))
        })
    }

    /// Latest posture of an agent, scoped to its organization.
    pub fn posture(&self, org_id: &str, agent_id: &str) -> Result<Option<Posture>> {
        self.read(|c| match get_agent(c, agent_id)? {
            Some(a) if a.org_id == org_id => load_posture(c, agent_id),
            _ => Ok(None),
        })
    }

    /// Agents of an org with their latest posture, under one lock.
    pub fn agents_with_posture(&self, org_id: &str) -> Result<Vec<(Agent, Option<Posture>)>> {
        let g = self.lock();
        let c = &g.conn;
        let agents: Vec<Agent> = c
            .prepare_cached(&format!(
                "SELECT {AGENT_COLS} FROM agents WHERE org_id = ?1 ORDER BY enrolled_at_ms, id"
            ))?
            .query_map([org_id], agent_row)?
            .collect::<rusqlite::Result<_>>()?;
        agents
            .into_iter()
            .map(|a| {
                let p = load_posture(c, &a.id)?;
                Ok((a, p))
            })
            .collect()
    }

    pub fn compliance(&self, org_id: &str) -> Result<CompliancePolicy> {
        self.read(|c| {
            let row: Option<(i64, String)> = c
                .prepare_cached("SELECT version, body FROM compliance_policies WHERE org_id = ?1")?
                .query_row([org_id], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?;
            let Some((version, body)) = row else {
                return Ok(CompliancePolicy::default());
            };
            let mut p: CompliancePolicy = serde_json::from_str(&body)
                .map_err(|e| StoreError(format!("compliance policy for org {org_id}: {e}")))?;
            p.version = u64::try_from(version).unwrap_or(0);
            Ok(p)
        })
    }

    /// Replace an org's compliance policy (already validated); returns the
    /// new version.
    pub fn set_compliance(
        &self,
        org_id: &str,
        mut policy: CompliancePolicy,
    ) -> Result<Option<u64>> {
        self.write(|tx, _| {
            if !org_exists(tx, org_id)? {
                return Ok(None);
            }
            let current: Option<i64> = tx
                .query_row(
                    "SELECT version FROM compliance_policies WHERE org_id = ?1",
                    [org_id],
                    |r| r.get(0),
                )
                .optional()?;
            let next = current.map_or(1, |v| v.saturating_add(1));
            policy.version = u64::try_from(next).unwrap_or(1);
            // The version lives in its own column (and the policy's own
            // deserializer refuses it).
            let mut body = serde_json::to_value(&policy)
                .map_err(|e| StoreError(format!("serializing compliance policy: {e}")))?;
            if let Some(o) = body.as_object_mut() {
                o.remove("version");
            }
            let body = body.to_string();
            tx.execute(
                "INSERT INTO compliance_policies (org_id, version, body) VALUES (?1, ?2, ?3)
                 ON CONFLICT(org_id) DO UPDATE SET version = excluded.version, body = excluded.body",
                params![org_id, next, body],
            )?;
            Ok(Some(policy.version))
        })
    }

    /// Reconcile an agent's open alerts with its currently failing checks:
    /// open alerts for new failures (rate-limited), resolve the rest.
    /// Revocation is re-checked here, in the transaction, so a report racing
    /// a revoke can't leave alerts open. Returns (opened, resolved,
    /// suppressed).
    pub fn sync_alerts(
        &self,
        agent: &Agent,
        failing: &[Failing],
        now_ms: i64,
    ) -> Result<(usize, usize, usize)> {
        self.write(|tx, budgets| {
            let active =
                get_agent(tx, &agent.id)?.is_some_and(|a| !a.revoked && a.org_id == agent.org_id);
            let failing = if active { failing } else { &[] };
            // Only posture alerts follow the report: detection and DLP
            // alerts stay open until an operator resolves them.
            let resolved = resolve_alerts(
                tx,
                &agent.id,
                |kind, check| kind != KIND_POSTURE || failing.iter().any(|f| f.check_id == check),
                now_ms,
            )?;
            let open: HashSet<String> = tx
                .prepare_cached(
                    "SELECT check_id FROM alerts WHERE agent_id = ?1 AND resolved_ms IS NULL",
                )?
                .query_map([&agent.id], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            let budget = budgets.entry(agent.id.clone()).or_default();
            let (mut opened, mut suppressed) = (0, 0);
            let mut total = None;
            for f in failing {
                if open.contains(&f.check_id) {
                    continue;
                }
                let new = NewAlert {
                    kind: KIND_POSTURE,
                    check_id: &f.check_id,
                    title: &f.title,
                    severity: f.severity,
                    detail: &f.detail,
                };
                if open_alert(tx, budget, &mut total, agent, &new, now_ms)? {
                    opened += 1;
                } else {
                    suppressed += 1;
                }
            }
            Ok((opened, resolved, suppressed))
        })
    }

    /// Record detection and DLP hits: a hit whose key already has an open
    /// alert on this device counts towards it; others open alerts (under
    /// the same budget and cap as posture alerts). Nothing is recorded for
    /// a revoked or moved agent. Returns (opened, counted, suppressed).
    pub fn record_hits(
        &self,
        agent: &Agent,
        hits: &[crate::detect::Hit],
        now_ms: i64,
    ) -> Result<(usize, usize, usize)> {
        if hits.is_empty() {
            return Ok((0, 0, 0));
        }
        self.write(|tx, budgets| {
            let active =
                get_agent(tx, &agent.id)?.is_some_and(|a| !a.revoked && a.org_id == agent.org_id);
            if !active {
                return Ok((0, 0, 0));
            }
            let budget = budgets.entry(agent.id.clone()).or_default();
            let (mut opened, mut counted, mut suppressed) = (0, 0, 0);
            let mut total = None;
            for h in hits {
                let n = tx
                    .prepare_cached(
                        "UPDATE alerts SET hits = hits + 1, last_ms = ?3
                         WHERE agent_id = ?1 AND check_id = ?2 AND resolved_ms IS NULL",
                    )?
                    .execute(params![agent.id, h.key, now_ms])?;
                if n > 0 {
                    counted += 1;
                    continue;
                }
                let new = NewAlert {
                    kind: h.kind,
                    check_id: &h.key,
                    title: &h.title,
                    severity: h.severity,
                    detail: &h.detail,
                };
                if open_alert(tx, budget, &mut total, agent, &new, now_ms)? {
                    opened += 1;
                } else {
                    suppressed += 1;
                }
            }
            Ok((opened, counted, suppressed))
        })
    }

    /// An operator resolving a detection or DLP alert.
    pub fn resolve_alert(&self, org_id: &str, id: &str, now_ms: i64) -> Result<Resolve> {
        self.write(|tx, _| {
            let Some(mut a) = alert_by_id(tx, id)?.filter(|a| a.org_id == org_id) else {
                return Ok(Resolve::NotFound);
            };
            if a.resolved_ms.is_some() {
                return Ok(Resolve::AlreadyResolved);
            }
            if a.kind == KIND_POSTURE {
                return Ok(Resolve::SelfResolving);
            }
            tx.prepare_cached("UPDATE alerts SET resolved_ms = ?2 WHERE id = ?1")?
                .execute(params![a.id, now_ms])?;
            a.resolved_ms = Some(now_ms);
            journal(tx, "resolved", &a, now_ms)?;
            Ok(Resolve::Resolved)
        })
    }

    pub fn detection(&self, org_id: &str) -> Result<DetectionPolicy> {
        self.read(|c| {
            let row: Option<(i64, String)> = c
                .prepare_cached("SELECT version, body FROM detection_policies WHERE org_id = ?1")?
                .query_row([org_id], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?;
            let Some((version, body)) = row else {
                return Ok(DetectionPolicy::default());
            };
            let mut p: DetectionPolicy = serde_json::from_str(&body)
                .map_err(|e| StoreError(format!("detection policy for org {org_id}: {e}")))?;
            p.version = u64::try_from(version).unwrap_or(0);
            Ok(p)
        })
    }

    /// Replace an org's detection policy (already validated); returns the
    /// new version.
    pub fn set_detection(&self, org_id: &str, mut policy: DetectionPolicy) -> Result<Option<u64>> {
        self.write(|tx, _| {
            if !org_exists(tx, org_id)? {
                return Ok(None);
            }
            let current: Option<i64> = tx
                .query_row(
                    "SELECT version FROM detection_policies WHERE org_id = ?1",
                    [org_id],
                    |r| r.get(0),
                )
                .optional()?;
            let next = current.map_or(1, |v| v.saturating_add(1));
            policy.version = u64::try_from(next).unwrap_or(1);
            let mut body = serde_json::to_value(&policy)
                .map_err(|e| StoreError(format!("serializing detection policy: {e}")))?;
            if let Some(o) = body.as_object_mut() {
                o.remove("version");
            }
            tx.execute(
                "INSERT INTO detection_policies (org_id, version, body) VALUES (?1, ?2, ?3)
                 ON CONFLICT(org_id) DO UPDATE SET version = excluded.version, body = excluded.body",
                params![org_id, next, body.to_string()],
            )?;
            Ok(Some(policy.version))
        })
    }

    /// The newest journal sequence number (0 if empty).
    pub fn journal_head(&self) -> Result<i64> {
        self.read(|c| {
            Ok(c.query_row(
                "SELECT coalesce(max(seq), (SELECT seq FROM sqlite_sequence WHERE name = 'alert_journal'), 0)
                 FROM alert_journal",
                [],
                |r| r.get(0),
            )?)
        })
    }

    /// Journal entries after `seq`, oldest first.
    pub fn journal_after(&self, seq: i64, limit: usize) -> Result<Vec<JournalEntry>> {
        self.read(|c| {
            c.prepare_cached(
                "SELECT seq, at_ms, org_id, severity, event, body FROM alert_journal
                 WHERE seq > ?1 ORDER BY seq LIMIT ?2",
            )?
            .query_map(params![seq, to_i64(limit)], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get::<_, String>(5)?,
                ))
            })?
            .map(|row| {
                let (seq, at_ms, org_id, severity, event, body) = row?;
                Ok(JournalEntry {
                    seq,
                    at_ms,
                    org_id,
                    severity,
                    event,
                    alert: serde_json::from_str(&body)
                        .map_err(|e| StoreError(format!("journal entry {seq}: {e}")))?,
                })
            })
            .collect()
        })
    }

    pub fn notify_cursor(&self, destination: &str) -> Result<Option<i64>> {
        self.read(|c| {
            Ok(
                c.prepare_cached("SELECT seq FROM notify_cursors WHERE destination = ?1")?
                    .query_row([destination], |r| r.get(0))
                    .optional()?,
            )
        })
    }

    pub fn set_notify_cursor(&self, destination: &str, seq: i64) -> Result<()> {
        self.write(|tx, _| {
            tx.prepare_cached(
                "INSERT INTO notify_cursors (destination, seq) VALUES (?1, ?2)
                 ON CONFLICT(destination) DO UPDATE SET seq = excluded.seq",
            )?
            .execute(params![destination, seq])?;
            Ok(())
        })
    }

    /// Newest first.
    pub fn alerts(&self, org_id: &str, filter: AlertFilter, limit: usize) -> Result<Vec<Alert>> {
        let cond = match filter {
            AlertFilter::Open => "AND resolved_ms IS NULL",
            AlertFilter::Resolved => "AND resolved_ms IS NOT NULL",
            AlertFilter::All => "",
        };
        self.read(|c| {
            Ok(c.prepare_cached(&format!(
                "SELECT {ALERT_COLS} FROM alerts WHERE org_id = ?1 {cond}
                 ORDER BY opened_ms DESC, id LIMIT ?2"
            ))?
            .query_map(params![org_id, to_i64(limit)], alert_row)?
            .collect::<rusqlite::Result<_>>()?)
        })
    }

    pub fn acknowledge_alert(&self, org_id: &str, id: &str, now_ms: i64) -> Result<bool> {
        self.write(|tx, _| {
            let n = tx.execute(
                "UPDATE alerts SET acknowledged_ms = coalesce(acknowledged_ms, ?3)
                 WHERE org_id = ?1 AND id = ?2",
                params![org_id, id, now_ms],
            )?;
            Ok(n > 0)
        })
    }

    pub fn events(&self, org_id: &str, limit: usize) -> Result<Vec<StoredEvent>> {
        self.read(|c| {
            Ok(c.prepare_cached(
                "SELECT id, agent_id, org_id, timestamp_ms, received_ms, severity, summary
                 FROM events WHERE org_id = ?1 ORDER BY seq DESC LIMIT ?2",
            )?
            .query_map(params![org_id, to_i64(limit)], |r| {
                Ok(StoredEvent {
                    id: r.get(0)?,
                    agent_id: r.get(1)?,
                    org_id: r.get(2)?,
                    timestamp_ms: r.get(3)?,
                    received_ms: r.get(4)?,
                    severity: r.get(5)?,
                    summary: r.get(6)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?)
        })
    }
}

impl Store {
    /// Append an admin action to the audit log, chained to the last entry.
    pub fn append_audit(&self, e: NewAudit) -> Result<AuditEntry> {
        let mut detail = serde_json::to_string(&e.detail).unwrap_or_else(|_| "null".into());
        if detail.len() > AUDIT_DETAIL_MAX {
            detail = serde_json::json!({"truncated": true, "bytes": detail.len()}).to_string();
        }
        self.write(|tx, _| {
            let (last_seq, prev): (i64, Vec<u8>) = tx
                .query_row(
                    "SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?
                .unwrap_or((0, vec![0; 32]));
            // Also covers AUTOINCREMENT never reusing a sequence number.
            let seq: i64 = tx.query_row(
                "SELECT max(?1, coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'audit'), 0)) + 1",
                params![last_seq],
                |r| r.get(0),
            )?;
            let status = i64::from(e.status);
            let hash = audit_hash(
                &prev,
                seq,
                e.at_ms,
                &e.actor,
                e.org_id.as_deref(),
                &e.action,
                e.target.as_deref(),
                status,
                &detail,
            );
            tx.execute(
                "INSERT INTO audit (seq, at_ms, actor, org_id, action, target, status, detail,
                                    prev_hash, hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    seq, e.at_ms, e.actor, e.org_id, e.action, e.target, status, detail,
                    prev, hash.to_vec()
                ],
            )?;
            Ok(AuditEntry {
                seq,
                at_ms: e.at_ms,
                actor: e.actor,
                org_id: e.org_id,
                action: e.action,
                target: e.target,
                status: e.status,
                detail: serde_json::from_str(&detail).unwrap_or(serde_json::Value::Null),
                hash: hex::encode(hash),
            })
        })
    }

    /// Audit entries, newest first: all of them, or one organization's.
    /// `before` pages back from a sequence number.
    pub fn audit(
        &self,
        org_id: Option<&str>,
        before: Option<i64>,
        limit: usize,
    ) -> Result<Vec<AuditEntry>> {
        self.read(|c| {
            Ok(c.prepare_cached(
                "SELECT seq, at_ms, actor, org_id, action, target, status, detail, hash
                 FROM audit
                 WHERE (?1 IS NULL OR org_id = ?1) AND seq < ?2
                 ORDER BY seq DESC LIMIT ?3",
            )?
            .query_map(
                params![org_id, before.unwrap_or(i64::MAX), to_i64(limit)],
                |r| {
                    let detail: String = r.get(7)?;
                    let hash: Vec<u8> = r.get(8)?;
                    let status: i64 = r.get(6)?;
                    Ok(AuditEntry {
                        seq: r.get(0)?,
                        at_ms: r.get(1)?,
                        actor: r.get(2)?,
                        org_id: r.get(3)?,
                        action: r.get(4)?,
                        target: r.get(5)?,
                        status: u16::try_from(status).unwrap_or(0),
                        detail: serde_json::from_str(&detail).unwrap_or(serde_json::Value::Null),
                        hash: hex::encode(hash),
                    })
                },
            )?
            .collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Recompute the audit chain from the start.
    pub fn verify_audit(&self) -> Result<AuditCheck> {
        self.read(|c| {
            let mut stmt = c.prepare(
                "SELECT seq, at_ms, actor, org_id, action, target, status, detail, prev_hash, hash
                 FROM audit ORDER BY seq",
            )?;
            let mut rows = stmt.query([])?;
            let mut prev = vec![0u8; 32];
            let mut n = 0u64;
            while let Some(r) = rows.next()? {
                let seq: i64 = r.get(0)?;
                let org: Option<String> = r.get(3)?;
                let target: Option<String> = r.get(5)?;
                let stored_prev: Vec<u8> = r.get(8)?;
                let stored: Vec<u8> = r.get(9)?;
                let want = audit_hash(
                    &prev,
                    seq,
                    r.get(1)?,
                    &r.get::<_, String>(2)?,
                    org.as_deref(),
                    &r.get::<_, String>(4)?,
                    target.as_deref(),
                    r.get(6)?,
                    &r.get::<_, String>(7)?,
                );
                // Numbers are consecutive from 1: appends take theirs from
                // sqlite_sequence, so a deleted row leaves a gap even if
                // later rows were chained past it.
                let consecutive = i64::try_from(n).is_ok_and(|n| seq == n + 1);
                if !consecutive || stored_prev != prev || stored != want {
                    return Ok(AuditCheck::Broken { seq });
                }
                prev = stored;
                n += 1;
            }
            Ok(AuditCheck::Intact {
                entries: n,
                head: hex::encode(prev),
            })
        })
    }
}

/// Refuse a database that someone other than the server's user could
/// modify, and create a missing one with owner-only permissions.
///
/// Unix: the path must not be a symlink; the file (and any `-wal`/`-shm`
/// next to it) must be owned by the server's effective user and not
/// accessible to group or others; the directory must be owned by that user
/// or root and not writable by group or others (so the file can't be
/// replaced). Windows: the same rules in terms of owners and DACLs (see
/// [`crate::winacl`]); the directory also must not pass any access for
/// others on to new files, since files inherit its ACL.
pub fn check_db_path(path: &Path) -> anyhow::Result<std::path::PathBuf> {
    let written = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => std::path::PathBuf::from("."),
    };
    let name = path
        .file_name()
        .with_context(|| format!("database {}: no file name", path.display()))?;
    // Resolve links in the directory once and check (and open) that: a link
    // in the path as written (a junction pre-created under C:\ProgramData,
    // a symlink in a sticky directory) can be retargeted by its owner
    // between a check and a later resolution. The resolved path has no
    // links, and the ancestor checks stop anyone else renaming its parts.
    // The file itself isn't resolved; a link there is refused.
    let dir = std::fs::canonicalize(&written)
        .with_context(|| format!("database directory {}", written.display()))?;
    let path = &dir.join(name);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let euid = rustix::process::geteuid().as_raw();
        let dmeta = std::fs::metadata(&dir)
            .with_context(|| format!("database directory {}", dir.display()))?;
        if (dmeta.uid() != euid && dmeta.uid() != 0) || dmeta.mode() & 0o022 != 0 {
            bail!(
                "database directory {} must be owned by this user (or root) and not \
                 writable by group or others",
                dir.display()
            );
        }
        // Every ancestor, both as written and with symlinks resolved: one
        // that others can write (and isn't sticky) lets them rename the
        // database directory away and substitute their own.
        let lexical = std::path::absolute(&written)
            .with_context(|| format!("database directory {}", written.display()))?;
        for a in lexical.ancestors().skip(1).chain(dir.ancestors().skip(1)) {
            let m = std::fs::metadata(a)
                .with_context(|| format!("database directory ancestor {}", a.display()))?;
            let others_write = m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0;
            if (m.uid() != euid && m.uid() != 0) || others_write {
                bail!(
                    "{} (an ancestor of the database directory) must be owned by this user \
                     (or root) and not writable by group or others unless sticky",
                    a.display()
                );
            }
        }
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)
                    .with_context(|| format!("creating database {}", path.display()))?;
            }
            Err(e) => {
                return Err(e).with_context(|| format!("database {}", path.display()));
            }
            Ok(_) => {}
        }
        let name = name.to_string_lossy();
        for (file, required) in [
            (path.to_path_buf(), true),
            (dir.join(format!("{name}-wal")), false),
            (dir.join(format!("{name}-shm")), false),
            (dir.join(format!("{name}-journal")), false),
        ] {
            let meta = match std::fs::symlink_metadata(&file) {
                Ok(m) => m,
                Err(e) if !required && e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e).with_context(|| format!("database {}", file.display())),
            };
            if !meta.file_type().is_file() {
                bail!(
                    "database {} must be a regular file, not a symlink",
                    file.display()
                );
            }
            if meta.nlink() != 1 {
                bail!("database {} must not have other hard links", file.display());
            }
            if meta.uid() != euid || meta.mode() & 0o077 != 0 {
                bail!(
                    "database {} must be owned by this user with mode 0600 (got uid {} mode {:o})",
                    file.display(),
                    meta.uid(),
                    meta.mode() & 0o7777
                );
            }
        }
    }
    #[cfg(windows)]
    {
        use crate::winacl::{Kind, check_path, current_user};
        let me = current_user()?;
        // The directory first: new files (this one, and SQLite's -wal and
        // -shm) inherit its ACL, which this limits to trusted accounts.
        check_path(&dir, &me, Kind::Dir)?;
        let lexical = std::path::absolute(&written)
            .with_context(|| format!("database directory {}", written.display()))?;
        for a in lexical.ancestors().skip(1).chain(dir.ancestors().skip(1)) {
            check_path(a, &me, Kind::Ancestor)?;
        }
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path)
                    .with_context(|| format!("creating database {}", path.display()))?;
            }
            Err(e) => {
                return Err(e).with_context(|| format!("database {}", path.display()));
            }
            Ok(_) => {}
        }
        let name = name.to_string_lossy();
        for (file, required) in [
            (path.to_path_buf(), true),
            (dir.join(format!("{name}-wal")), false),
            (dir.join(format!("{name}-shm")), false),
            (dir.join(format!("{name}-journal")), false),
        ] {
            let meta = match std::fs::symlink_metadata(&file) {
                Ok(m) => m,
                Err(e) if !required && e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e).with_context(|| format!("database {}", file.display())),
            };
            if !meta.file_type().is_file() {
                bail!(
                    "database {} must be a regular file, not a symlink or junction",
                    file.display()
                );
            }
            check_path(&file, &me, Kind::File)?;
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = &dir;
        bail!("database permission checks aren't implemented on this platform");
    }
    Ok(path.clone())
}

impl Store {
    /// Store an agent's sign-in events, keeping the newest
    /// [`MAX_SIGN_INS_PER_AGENT`] per device and [`MAX_SIGN_INS_PER_ORG`]
    /// per org. Returns the first new row's `seq` (rows from it on are this
    /// batch's), or `None` if nothing was stored (none given, or the agent
    /// is unknown, revoked or moved).
    pub fn add_sign_ins(
        &self,
        agent: &Agent,
        rows: &[crate::signin::SignIn],
    ) -> Result<Option<i64>> {
        if rows.is_empty() {
            return Ok(None);
        }
        self.write(|tx, _| {
            let active =
                get_agent(tx, &agent.id)?.is_some_and(|a| !a.revoked && a.org_id == agent.org_id);
            if !active {
                return Ok(None);
            }
            let mut insert = tx.prepare_cached(
                "INSERT INTO sign_ins (org_id, agent_id, timestamp_ms, received_ms, kind, user,
                     method, source, detail, session_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )?;
            let mut first = None;
            for s in rows {
                insert.execute(params![
                    agent.org_id,
                    agent.id,
                    s.timestamp_ms,
                    s.received_ms,
                    s.kind.label(),
                    s.user,
                    s.method,
                    s.source,
                    s.detail,
                    s.session_id
                ])?;
                first.get_or_insert(tx.last_insert_rowid());
            }
            for (col, id, cap) in [
                ("agent_id", &agent.id, MAX_SIGN_INS_PER_AGENT),
                ("org_id", &agent.org_id, MAX_SIGN_INS_PER_ORG),
            ] {
                let n: i64 = tx
                    .prepare_cached(&format!("SELECT count(*) FROM sign_ins WHERE {col} = ?1"))?
                    .query_row([id], |r| r.get(0))?;
                let over = n - to_i64(cap);
                if over > 0 {
                    tx.prepare_cached(&format!(
                        "DELETE FROM sign_ins WHERE seq IN (
                             SELECT seq FROM sign_ins WHERE {col} = ?1 ORDER BY seq LIMIT ?2)"
                    ))?
                    .execute(params![id, over])?;
                }
            }
            Ok(first)
        })
    }

    /// An org's sign-in events, or one device's, newest first.
    pub fn sign_ins(
        &self,
        org_id: &str,
        agent_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<StoredSignIn>> {
        self.read(|c| {
            Ok(c.prepare_cached(&format!(
                "SELECT {SIGN_IN_COLS} FROM sign_ins WHERE org_id = ?1
                 AND (?2 IS NULL OR agent_id = ?2)
                 ORDER BY seq DESC LIMIT ?3"
            ))?
            .query_map(params![org_id, agent_id, to_i64(limit)], sign_in_row)?
            .collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Store an agent's DLP findings, keeping the newest
    /// [`MAX_DLP_FINDINGS_PER_AGENT`] per device and
    /// [`MAX_DLP_FINDINGS_PER_ORG`] per org. Returns how many were stored:
    /// none if the agent is unknown, revoked or moved.
    pub fn add_dlp_findings(&self, agent: &Agent, rows: &[crate::dlp::Finding]) -> Result<usize> {
        if rows.is_empty() {
            return Ok(0);
        }
        self.write(|tx, _| {
            let active =
                get_agent(tx, &agent.id)?.is_some_and(|a| !a.revoked && a.org_id == agent.org_id);
            if !active {
                return Ok(0);
            }
            let mut insert = tx.prepare_cached(
                "INSERT INTO dlp_findings (org_id, agent_id, timestamp_ms, received_ms, rule_id,
                     channel, resource, process, user, action, truncated, skipped, size, matches)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            )?;
            for f in rows {
                let matches = serde_json::to_string(&f.matches)
                    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
                insert.execute(params![
                    agent.org_id,
                    agent.id,
                    f.timestamp_ms,
                    f.received_ms,
                    f.rule_id,
                    f.channel,
                    f.resource,
                    f.process,
                    f.user,
                    f.action,
                    f.truncated,
                    f.skipped,
                    i64::try_from(f.size).unwrap_or(i64::MAX),
                    matches
                ])?;
            }
            for (col, id, cap) in [
                ("agent_id", &agent.id, MAX_DLP_FINDINGS_PER_AGENT),
                ("org_id", &agent.org_id, MAX_DLP_FINDINGS_PER_ORG),
            ] {
                let n: i64 = tx
                    .prepare_cached(&format!(
                        "SELECT count(*) FROM dlp_findings WHERE {col} = ?1"
                    ))?
                    .query_row([id], |r| r.get(0))?;
                let over = n - to_i64(cap);
                if over > 0 {
                    tx.prepare_cached(&format!(
                        "DELETE FROM dlp_findings WHERE seq IN (
                             SELECT seq FROM dlp_findings WHERE {col} = ?1 ORDER BY seq LIMIT ?2)"
                    ))?
                    .execute(params![id, over])?;
                }
            }
            Ok(rows.len())
        })
    }

    /// An org's DLP findings, or one device's, newest first; only those
    /// before `before` (a `seq`) if given, for paging.
    pub fn dlp_findings(
        &self,
        org_id: &str,
        agent_id: Option<&str>,
        before: Option<i64>,
        limit: usize,
    ) -> Result<Vec<StoredDlpFinding>> {
        self.read(|c| {
            Ok(c.prepare_cached(&format!(
                "SELECT {DLP_COLS} FROM dlp_findings WHERE org_id = ?1
                 AND (?2 IS NULL OR agent_id = ?2) AND (?3 IS NULL OR seq < ?3)
                 ORDER BY seq DESC LIMIT ?4"
            ))?
            .query_map(params![org_id, agent_id, before, to_i64(limit)], dlp_row)?
            .collect::<rusqlite::Result<_>>()?)
        })
    }

    /// One device's sign-in events that happened between two times
    /// (inclusive), for threshold detections.
    pub fn sign_ins_between(
        &self,
        agent_id: &str,
        from_ms: i64,
        to_ms: i64,
    ) -> Result<Vec<StoredSignIn>> {
        self.read(|c| {
            Ok(c.prepare_cached(&format!(
                "SELECT {SIGN_IN_COLS} FROM sign_ins WHERE agent_id = ?1
                 AND timestamp_ms BETWEEN ?2 AND ?3 ORDER BY seq LIMIT ?4"
            ))?
            .query_map(
                params![agent_id, from_ms, to_ms, to_i64(MAX_SIGN_INS_PER_AGENT)],
                sign_in_row,
            )?
            .collect::<rusqlite::Result<_>>()?)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cert(id: &str) -> anyhow::Result<((), String)> {
        Ok(((), format!("serial-{id}")))
    }

    fn enroll_one(s: &Store, org: &Org) -> Agent {
        let (_, tok) = s.create_token(&org.id, i64::MAX, None).unwrap().unwrap();
        s.enroll(&tok, &HostInfo::default(), 0, test_cert)
            .unwrap()
            .0
    }

    #[test]
    fn token_lifecycle() {
        let s = Store::default();
        let org = s.create_org("Acme".into()).unwrap();
        let (id, tok) = s.create_token(&org.id, 1_000, Some(2)).unwrap().unwrap();
        let host = HostInfo::default();

        assert!(s.enroll(&tok, &host, 0, test_cert).is_ok());
        assert!(s.enroll(&tok, &host, 0, test_cert).is_ok());
        assert_eq!(
            s.enroll(&tok, &host, 0, test_cert).unwrap_err(),
            TokenError::Invalid
        ); // exhausted

        let (id2, tok2) = s.create_token(&org.id, 1_000, None).unwrap().unwrap();
        assert!(s.enroll(&tok2, &host, 1_000, test_cert).is_err()); // expired
        assert!(s.revoke_token(&org.id, &id2).unwrap());
        assert!(s.enroll(&tok2, &host, 0, test_cert).is_err()); // revoked
        assert!(s.enroll("nope", &host, 0, test_cert).is_err());
        assert_ne!(id, id2);
        assert!(
            s.create_token("no-such-org", 1_000, None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn tokens_are_stored_only_as_hashes() {
        let s = Store::default();
        let org = s.create_org("Acme".into()).unwrap();
        let (_, tok) = s.create_token(&org.id, i64::MAX, None).unwrap().unwrap();
        let g = s.lock();
        let found: i64 = g
            .conn
            .query_row(
                "SELECT count(*) FROM enrollment_tokens WHERE hex(hash) = upper(?1)",
                [&tok],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(found, 0, "plaintext token stored");
        let hashed: Vec<u8> = g
            .conn
            .query_row("SELECT hash FROM enrollment_tokens", [], |r| r.get(0))
            .unwrap();
        assert_eq!(hashed, token_hash(&tok));
    }

    #[test]
    fn superseded_certificate_revokes_agent() {
        let s = Store::default();
        let org = s.create_org("A".into()).unwrap();
        let agent = enroll_one(&s, &org);
        let id = &agent.id;
        s.set_cert_serial(id, "s1".into(), None).unwrap();
        assert!(s.check_agent_cert(id, "s1").is_ok());

        // Renewal: s1 -> s2. Until s2 is used, s1 still works (grace).
        s.set_cert_serial(id, "s2".into(), Some("s1".into()))
            .unwrap();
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
        // Spread over enough agents to stay under the per-agent share.
        let ev = |org: &str, id: usize| StoredEvent {
            id: id.to_string(),
            agent_id: format!("{org}-{}", id % 6),
            org_id: org.into(),
            timestamp_ms: 0,
            received_ms: 0,
            severity: 0,
            summary: String::new(),
        };
        s.add_events(vec![ev("victim", 0)]).unwrap();
        s.add_events(
            (0..MAX_EVENTS_PER_ORG + 10)
                .map(|i| ev("noisy", i))
                .collect(),
        )
        .unwrap();
        assert_eq!(s.events("victim", 10).unwrap().len(), 1);
        let noisy = s.events("noisy", usize::MAX).unwrap();
        assert_eq!(noisy.len(), MAX_EVENTS_PER_ORG);
        // The oldest were evicted, newest first.
        assert_eq!(noisy[0].id, (MAX_EVENTS_PER_ORG + 9).to_string());
        assert_eq!(noisy.last().unwrap().id, "10");
        // Later batches trim only their excess (the count is maintained).
        s.add_events((0..5).map(|i| ev("noisy", 1_000_000 + i)).collect())
            .unwrap();
        let noisy = s.events("noisy", usize::MAX).unwrap();
        assert_eq!(noisy.len(), MAX_EVENTS_PER_ORG);
        assert_eq!(noisy.last().unwrap().id, "15");
        assert_eq!(s.events("victim", 10).unwrap().len(), 1);
        assert_counts_exact(&s);
    }

    /// agent_event_counts matches the events table.
    fn assert_counts_exact(s: &Store) {
        let wrong: i64 = s
            .read(|c| {
                Ok(c.query_row(
                    "SELECT count(*) FROM (
                     SELECT agent_id, count(*) AS n FROM events GROUP BY agent_id) e
                 FULL OUTER JOIN agent_event_counts a USING (agent_id)
                 WHERE coalesce(e.n, 0) != coalesce(a.n, 0)",
                    [],
                    |r| r.get(0),
                )?)
            })
            .unwrap();
        assert_eq!(wrong, 0);
    }

    #[test]
    fn one_agent_cannot_evict_the_rest_of_its_org() {
        let s = Store::default();
        let ev = |agent: &str, id: usize| StoredEvent {
            id: id.to_string(),
            agent_id: agent.into(),
            org_id: "o".into(),
            timestamp_ms: 0,
            received_ms: 0,
            severity: 0,
            summary: String::new(),
        };
        s.add_events((0..100).map(|i| ev("quiet", i)).collect())
            .unwrap();
        // A loop on one endpoint, over many syncs and one huge one.
        for round in 0..30 {
            s.add_events((0..5_000).map(|i| ev("noisy", round * 5_000 + i)).collect())
                .unwrap();
        }
        s.add_events(
            (0..MAX_EVENTS_PER_ORG + 1)
                .map(|i| ev("noisy", 10_000_000 + i))
                .collect(),
        )
        .unwrap();
        let all = s.events("o", usize::MAX).unwrap();
        let quiet = all.iter().filter(|e| e.agent_id == "quiet").count();
        let noisy: Vec<_> = all.iter().filter(|e| e.agent_id == "noisy").collect();
        assert_eq!(quiet, 100);
        assert_eq!(noisy.len(), MAX_EVENTS_PER_AGENT);
        // The noisy agent's newest are kept.
        assert_eq!(noisy[0].id, (10_000_000 + MAX_EVENTS_PER_ORG).to_string());
        assert_counts_exact(&s);
        // The org total is still exact: filling it from other agents trims
        // the oldest overall.
        for a in 0..6 {
            s.add_events(
                (0..MAX_EVENTS_PER_AGENT)
                    .map(|i| ev(&format!("b{a}"), i))
                    .collect(),
            )
            .unwrap();
        }
        assert_eq!(s.events("o", usize::MAX).unwrap().len(), MAX_EVENTS_PER_ORG);
        assert_counts_exact(&s);
    }

    #[test]
    fn failed_certificate_issue_consumes_nothing() {
        let s = Store::default();
        let org = s.create_org("A".into()).unwrap();
        let (_, tok) = s.create_token(&org.id, i64::MAX, Some(1)).unwrap().unwrap();
        let fail = |_: &str| -> anyhow::Result<((), String)> { anyhow::bail!("pki down") };
        assert_eq!(
            s.enroll(&tok, &HostInfo::default(), 0, fail).unwrap_err(),
            TokenError::Issue
        );
        assert!(s.agents(&org.id).unwrap().is_empty(), "no orphan agent row");
        assert_eq!(s.tokens(&org.id).unwrap()[0].uses, 0, "no use burned");
        // The single use is still there, and the serial is recorded with the
        // agent in the same step.
        let (agent, _, ()) = s.enroll(&tok, &HostInfo::default(), 0, test_cert).unwrap();
        let serial = format!("serial-{}", agent.id);
        assert_eq!(agent.cert_serial.as_deref(), Some(serial.as_str()));
        assert!(s.check_agent_cert(&agent.id, &serial).is_ok());
        assert!(s.enroll(&tok, &HostInfo::default(), 0, test_cert).is_err());
    }

    #[test]
    fn heartbeats_coalesce_last_seen_writes() {
        let s = Store::default();
        let org = s.create_org("A".into()).unwrap();
        let agent = enroll_one(&s, &org);
        let seen = |s: &Store| s.agents(&org.id).unwrap()[0].last_seen_ms;
        s.touch_agent(&agent.id, None, TOUCH_COALESCE_MS - 1)
            .unwrap();
        assert_eq!(seen(&s), 0, "within the window: not rewritten");
        s.touch_agent(&agent.id, None, TOUCH_COALESCE_MS).unwrap();
        assert_eq!(seen(&s), TOUCH_COALESCE_MS);
        // Changed host details are always written.
        let host = HostInfo {
            hostname: "renamed".into(),
            ..Default::default()
        };
        s.touch_agent(&agent.id, Some(&host), TOUCH_COALESCE_MS + 1)
            .unwrap();
        assert_eq!(s.agents(&org.id).unwrap()[0].hostname, "renamed");
        assert_eq!(seen(&s), TOUCH_COALESCE_MS + 1);
        // Unchanged host details within the window: not rewritten.
        s.touch_agent(&agent.id, Some(&host), TOUCH_COALESCE_MS + 2)
            .unwrap();
        assert_eq!(seen(&s), TOUCH_COALESCE_MS + 1);
    }

    #[test]
    fn revoked_agents_are_inactive_and_org_scoped() {
        let s = Store::default();
        let a = s.create_org("A".into()).unwrap();
        let b = s.create_org("B".into()).unwrap();
        let agent = enroll_one(&s, &a);
        assert!(
            !s.revoke_agent(&b.id, &agent.id).unwrap(),
            "other org must not revoke"
        );
        assert!(s.active_agent(&agent.id).unwrap().is_some());
        assert!(s.revoke_agent(&a.id, &agent.id).unwrap());
        assert!(s.active_agent(&agent.id).unwrap().is_none());
    }

    #[test]
    fn admin_revocation_resolves_open_alerts() {
        let s = Store::default();
        let org = s.create_org("A".into()).unwrap();
        let agent = enroll_one(&s, &org);
        let other = enroll_one(&s, &org);
        s.sync_alerts(&agent, &failing(&["fw", "disk"]), 0).unwrap();
        s.sync_alerts(&other, &failing(&["fw"]), 0).unwrap();
        assert_eq!(open_alerts(&s, &org.id), 3);
        assert!(s.revoke_agent(&org.id, &agent.id).unwrap());
        let open = s.alerts(&org.id, AlertFilter::Open, usize::MAX).unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(
            open[0].agent_id, other.id,
            "only the revoked agent's alerts"
        );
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
        s.alerts(org, AlertFilter::Open, usize::MAX).unwrap().len()
    }

    #[test]
    fn full_org_refuses_new_alerts_rather_than_evicting_open_ones() {
        let s = Store::default();
        let org = s.create_org("A".into()).unwrap();
        let (_, tok) = s.create_token(&org.id, i64::MAX, None).unwrap().unwrap();
        let checks: Vec<String> = (0..MAX_NEW_ALERTS_PER_AGENT_PER_HOUR)
            .map(|i| format!("c{i}"))
            .collect();
        let ids: Vec<&str> = checks.iter().map(String::as_str).collect();
        let mut first = None;
        for _ in 0..MAX_ALERTS_PER_ORG / ids.len() {
            let (agent, _, ()) = s.enroll(&tok, &HostInfo::default(), 0, test_cert).unwrap();
            s.sync_alerts(&agent, &failing(&ids), 0).unwrap();
            first.get_or_insert(agent);
        }
        assert_eq!(open_alerts(&s, &org.id), MAX_ALERTS_PER_ORG);
        let ids_of = |s: &Store| -> Vec<String> {
            s.alerts(&org.id, AlertFilter::Open, usize::MAX)
                .unwrap()
                .into_iter()
                .map(|a| a.id)
                .collect()
        };
        let oldest = ids_of(&s);
        // Another device fails: refused (suppressed), nothing evicted.
        let (extra, _, ()) = s.enroll(&tok, &HostInfo::default(), 0, test_cert).unwrap();
        assert_eq!(
            s.sync_alerts(&extra, &failing(&["x"]), 1).unwrap(),
            (0, 0, 1)
        );
        assert_eq!(ids_of(&s), oldest);
        // Once one resolves, its slot goes to the oldest *resolved* alert
        // being evicted, still never an open one.
        let first = first.unwrap();
        assert_eq!(s.sync_alerts(&first, &[], 2).unwrap().1, ids.len());
        assert_eq!(s.sync_alerts(&extra, &failing(&["x"]), 3).unwrap().0, 1);
        assert_eq!(open_alerts(&s, &org.id), MAX_ALERTS_PER_ORG - ids.len() + 1);
        let total = s.alerts(&org.id, AlertFilter::All, usize::MAX).unwrap();
        assert_eq!(total.len(), MAX_ALERTS_PER_ORG);
    }

    #[test]
    fn revocation_closes_alerts_even_when_racing_a_report() {
        let s = Store::default();
        let org = s.create_org("A".into()).unwrap();
        let agent = enroll_one(&s, &org);
        // The gRPC handler holds a snapshot taken before the revoke.
        let stale = agent.clone();
        assert!(s.revoke_agent(&org.id, &agent.id).unwrap());
        assert_eq!(s.sync_alerts(&stale, &failing(&["fw"]), 0).unwrap().0, 0);
        assert_eq!(open_alerts(&s, &org.id), 0);

        // Clone detection revokes and resolves open alerts too.
        let b = enroll_one(&s, &org);
        s.set_cert_serial(&b.id, "s1".into(), None).unwrap();
        s.sync_alerts(&b, &failing(&["fw"]), 0).unwrap();
        assert_eq!(open_alerts(&s, &org.id), 1);
        s.set_cert_serial(&b.id, "s2".into(), Some("s1".into()))
            .unwrap();
        assert!(s.check_agent_cert(&b.id, "s2").is_ok());
        assert_eq!(
            s.check_agent_cert(&b.id, "s1").unwrap_err(),
            CertCheck::CloneDetected
        );
        assert_eq!(open_alerts(&s, &org.id), 0);
    }

    fn hit(key: &str) -> crate::detect::Hit {
        crate::detect::Hit {
            kind: KIND_DETECTION,
            key: format!("rule:{key}"),
            title: key.to_string(),
            severity: "high",
            detail: format!("{key} detail"),
        }
    }

    fn journal_events(s: &Store) -> Vec<(String, String)> {
        s.journal_after(0, usize::MAX)
            .unwrap()
            .into_iter()
            .map(|e| (e.event, e.alert["check_id"].as_str().unwrap().to_string()))
            .collect()
    }

    #[test]
    fn repeated_hits_add_to_the_open_alert() {
        let s = Store::default();
        let org = s.create_org("A".into()).unwrap();
        let agent = enroll_one(&s, &org);
        let other = enroll_one(&s, &org);
        assert_eq!(
            s.record_hits(&agent, &[hit("x"), hit("x"), hit("y")], 5)
                .unwrap(),
            (2, 1, 0)
        );
        assert_eq!(s.record_hits(&agent, &[hit("x")], 9).unwrap(), (0, 1, 0));
        // Another device's hit is its own alert.
        assert_eq!(s.record_hits(&other, &[hit("x")], 9).unwrap(), (1, 0, 0));
        let open = s.alerts(&org.id, AlertFilter::Open, usize::MAX).unwrap();
        let x = open
            .iter()
            .find(|a| a.agent_id == agent.id && a.check_id == "rule:x")
            .unwrap();
        assert_eq!((x.hits, x.opened_ms, x.last_ms), (3, 5, 9));
        assert_eq!(x.kind, KIND_DETECTION);
        // Only openings are journaled, not repeat hits.
        assert_eq!(journal_events(&s).len(), 3);
        // Once resolved, the next hit opens a fresh alert.
        assert_eq!(
            s.resolve_alert(&org.id, &x.id, 10).unwrap(),
            Resolve::Resolved
        );
        assert_eq!(s.record_hits(&agent, &[hit("x")], 11).unwrap(), (1, 0, 0));
        assert_eq!(open_alerts(&s, &org.id), 3);
    }

    #[test]
    fn posture_sync_leaves_detections_open() {
        let s = Store::default();
        let org = s.create_org("A".into()).unwrap();
        let agent = enroll_one(&s, &org);
        s.record_hits(&agent, &[hit("x")], 0).unwrap();
        s.sync_alerts(&agent, &failing(&["fw"]), 1).unwrap();
        assert_eq!(open_alerts(&s, &org.id), 2);
        // The device now passes everything: only the posture alert closes.
        assert_eq!(s.sync_alerts(&agent, &[], 2).unwrap().1, 1);
        let open = s.alerts(&org.id, AlertFilter::Open, usize::MAX).unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].check_id, "rule:x");
    }

    #[test]
    fn hits_respect_revocation_and_budgets() {
        let s = Store::default();
        let org = s.create_org("A".into()).unwrap();
        let agent = enroll_one(&s, &org);
        let stale = agent.clone();
        // A hit from an agent revoked mid-stream opens nothing.
        assert!(s.revoke_agent(&org.id, &agent.id).unwrap());
        assert_eq!(s.record_hits(&stale, &[hit("x")], 0).unwrap(), (0, 0, 0));
        // An agent whose snapshot claims another org opens nothing.
        let b = enroll_one(&s, &org);
        let other = s.create_org("B".into()).unwrap();
        let forged = Agent {
            org_id: other.id.clone(),
            ..b.clone()
        };
        assert_eq!(s.record_hits(&forged, &[hit("x")], 0).unwrap(), (0, 0, 0));
        assert_eq!(open_alerts(&s, &other.id), 0);
        // The hourly budget is shared with posture alerts.
        let many: Vec<_> = (0..MAX_NEW_ALERTS_PER_AGENT_PER_HOUR + 5)
            .map(|i| hit(&format!("r{i}")))
            .collect();
        let (opened, _, suppressed) = s.record_hits(&b, &many, 0).unwrap();
        assert_eq!(opened, MAX_NEW_ALERTS_PER_AGENT_PER_HOUR);
        assert_eq!(suppressed, 5);
        assert_eq!(s.sync_alerts(&b, &failing(&["fw"]), 1).unwrap().2, 1);
    }

    #[test]
    fn resolving_alerts_by_hand() {
        let s = Store::default();
        let org = s.create_org("A".into()).unwrap();
        let other = s.create_org("B".into()).unwrap();
        let agent = enroll_one(&s, &org);
        s.record_hits(&agent, &[hit("x")], 0).unwrap();
        s.sync_alerts(&agent, &failing(&["fw"]), 0).unwrap();
        let open = s.alerts(&org.id, AlertFilter::Open, usize::MAX).unwrap();
        let det = open.iter().find(|a| a.kind == KIND_DETECTION).unwrap();
        let pos = open.iter().find(|a| a.kind == KIND_POSTURE).unwrap();
        // Not from another org, not a posture alert, not a made-up id.
        assert_eq!(
            s.resolve_alert(&other.id, &det.id, 1).unwrap(),
            Resolve::NotFound
        );
        assert_eq!(
            s.resolve_alert(&org.id, "nope", 1).unwrap(),
            Resolve::NotFound
        );
        assert_eq!(
            s.resolve_alert(&org.id, &pos.id, 1).unwrap(),
            Resolve::SelfResolving
        );
        assert_eq!(
            s.resolve_alert(&org.id, &det.id, 1).unwrap(),
            Resolve::Resolved
        );
        assert_eq!(
            s.resolve_alert(&org.id, &det.id, 2).unwrap(),
            Resolve::AlreadyResolved
        );
        let all = s.alerts(&org.id, AlertFilter::All, usize::MAX).unwrap();
        let det = all.iter().find(|a| a.id == det.id).unwrap();
        assert_eq!(
            det.resolved_ms,
            Some(1),
            "resolving again keeps the first time"
        );
        assert_eq!(open_alerts(&s, &org.id), 1);
    }

    #[test]
    fn every_alert_change_is_journaled() {
        let s = Store::default();
        let org = s.create_org("A".into()).unwrap();
        let agent = enroll_one(&s, &org);
        assert_eq!(s.journal_head().unwrap(), 0);
        s.sync_alerts(&agent, &failing(&["fw"]), 0).unwrap();
        s.record_hits(&agent, &[hit("x")], 0).unwrap();
        s.sync_alerts(&agent, &[], 1).unwrap();
        let id = s.alerts(&org.id, AlertFilter::Open, 1).unwrap()[0]
            .id
            .clone();
        s.resolve_alert(&org.id, &id, 2).unwrap();
        s.record_hits(&agent, &[hit("y")], 3).unwrap();
        assert!(s.revoke_agent(&org.id, &agent.id).unwrap());
        let want = [
            ("opened", "fw"),
            ("opened", "rule:x"),
            ("resolved", "fw"),
            ("resolved", "rule:x"),
            ("opened", "rule:y"),
            ("resolved", "rule:y"),
        ];
        let got = journal_events(&s);
        assert_eq!(
            got,
            want.iter()
                .map(|(e, c)| (e.to_string(), c.to_string()))
                .collect::<Vec<_>>()
        );
        let entries = s.journal_after(0, usize::MAX).unwrap();
        assert!(entries.windows(2).all(|w| w[0].seq < w[1].seq));
        assert!(entries.iter().all(|e| e.org_id == org.id));
        assert_eq!(entries[1].severity, "high");
        assert_eq!(s.journal_head().unwrap(), entries[5].seq);
        // Paging.
        let page = s.journal_after(entries[1].seq, 2).unwrap();
        assert_eq!(page.len(), 2);
        assert_eq!(page[0].seq, entries[2].seq);
        // Cursors.
        assert_eq!(s.notify_cursor("soc").unwrap(), None);
        s.set_notify_cursor("soc", 4).unwrap();
        s.set_notify_cursor("soc", 5).unwrap();
        assert_eq!(s.notify_cursor("soc").unwrap(), Some(5));
        assert_eq!(s.notify_cursor("other").unwrap(), None);
    }

    #[test]
    fn detection_policies_are_per_org_and_versioned() {
        let s = Store::default();
        let a = s.create_org("A".into()).unwrap();
        let b = s.create_org("B".into()).unwrap();
        assert_eq!(s.detection(&a.id).unwrap(), DetectionPolicy::default());
        let p: DetectionPolicy = serde_json::from_value(serde_json::json!({
            "disabled_builtin": ["encoded_powershell"],
            "rules": [{"id": "r1", "title": "T", "severity": "low",
                       "process": {"executable": ["*evil.exe"]}}]
        }))
        .unwrap();
        assert_eq!(s.set_detection(&a.id, p.clone()).unwrap(), Some(1));
        assert_eq!(s.set_detection(&a.id, p.clone()).unwrap(), Some(2));
        assert_eq!(s.set_detection("nope", p.clone()).unwrap(), None);
        let got = s.detection(&a.id).unwrap();
        assert_eq!(got.version, 2);
        assert_eq!(got.rules, p.rules);
        assert_eq!(s.detection(&b.id).unwrap(), DetectionPolicy::default());
    }

    #[cfg(unix)]
    fn private_dir() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        d
    }

    #[cfg(not(unix))]
    fn private_dir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    /// Everything security-relevant survives a restart: orgs, token use
    /// counts and revocation, agents, certificate serials (so clone
    /// detection still works), revocations, posture, policies and alerts.
    #[test]
    fn state_survives_restart() {
        let dir = private_dir();
        let db = dir.path().join("samara.db");
        let (org, agent, tok, revoked_tok, revoked_agent) = {
            let s = Store::open(&db).unwrap();
            let org = s.create_org("Acme".into()).unwrap();
            let (_, tok) = s.create_token(&org.id, i64::MAX, Some(2)).unwrap().unwrap();
            let (revoked_id, revoked_tok) =
                s.create_token(&org.id, i64::MAX, None).unwrap().unwrap();
            assert!(s.revoke_token(&org.id, &revoked_id).unwrap());
            let host = HostInfo {
                hostname: "laptop".into(),
                ..Default::default()
            };
            let (agent, _, ()) = s.enroll(&tok, &host, 5, test_cert).unwrap();
            s.set_cert_serial(&agent.id, "s1".into(), None).unwrap();
            s.set_cert_serial(&agent.id, "s2".into(), Some("s1".into()))
                .unwrap();
            assert!(s.check_agent_cert(&agent.id, "s2").is_ok());
            let (other, _, ()) = s.enroll(&tok, &host, 5, test_cert).unwrap();
            assert!(s.revoke_agent(&org.id, &other.id).unwrap());
            let posture = Posture {
                reported_ms: 1,
                received_ms: 2,
                checks: vec![Check {
                    id: "firewall".into(),
                    title: "Firewall".into(),
                    state: "fail",
                    severity: "high",
                    detail: "off".into(),
                    value: String::new(),
                }],
            };
            assert_eq!(s.set_posture(&agent.id, posture).unwrap(), Some(true));
            s.sync_alerts(&agent, &failing(&["firewall"]), 3).unwrap();
            let policy = Policy {
                posture_interval_secs: 600,
                ..Default::default()
            };
            assert_eq!(s.set_policy(&org.id, policy).unwrap(), Some(2));
            let compliance = CompliancePolicy {
                stale_after_secs: 99,
                ..Default::default()
            };
            assert_eq!(s.set_compliance(&org.id, compliance).unwrap(), Some(1));
            (org, agent, tok, revoked_tok, other)
        };

        let s = Store::open(&db).unwrap();
        assert_eq!(s.org(&org.id).unwrap().unwrap().name, "Acme");
        let host = HostInfo::default();
        // Both uses were consumed before the restart.
        assert_eq!(
            s.enroll(&tok, &host, 6, test_cert).unwrap_err(),
            TokenError::Invalid
        );
        assert_eq!(
            s.enroll(&revoked_tok, &host, 6, test_cert).unwrap_err(),
            TokenError::Invalid
        );
        let agents = s.agents(&org.id).unwrap();
        assert_eq!(agents.len(), 2);
        assert_eq!(agents[0].hostname, "laptop");
        // The superseded serial is still recognised as a clone.
        assert!(s.check_agent_cert(&agent.id, "s2").is_ok());
        assert_eq!(
            s.check_agent_cert(&agent.id, "s1").unwrap_err(),
            CertCheck::CloneDetected
        );
        assert!(s.active_agent(&revoked_agent.id).unwrap().is_none());
        let p = s.posture(&org.id, &agent.id).unwrap().unwrap();
        assert_eq!(p.checks[0].state, "fail");
        assert_eq!(p.checks[0].severity, "high");
        assert_eq!(s.policy(&org.id).unwrap().posture_interval_secs, 600);
        assert_eq!(s.policy(&org.id).unwrap().version, 2);
        let c = s.compliance(&org.id).unwrap();
        assert_eq!((c.version, c.stale_after_secs), (1, 99));
        // Clone detection resolved the alert, and that was persisted too.
        let all = s.alerts(&org.id, AlertFilter::All, 10).unwrap();
        assert_eq!(all.len(), 1);
        assert!(all[0].resolved_ms.is_some());
    }

    fn audit_entry(actor: &str, org: Option<&str>, action: &str) -> NewAudit {
        NewAudit {
            at_ms: 1_000,
            actor: actor.into(),
            org_id: org.map(Into::into),
            action: action.into(),
            target: None,
            status: 200,
            detail: serde_json::json!({"k": "v"}),
        }
    }

    #[test]
    fn audit_log_is_append_only_and_chained() {
        let s = Store::default();
        assert_eq!(
            s.verify_audit().unwrap(),
            AuditCheck::Intact {
                entries: 0,
                head: hex::encode([0u8; 32])
            }
        );
        let a = s
            .append_audit(audit_entry("alice", Some("o1"), "x"))
            .unwrap();
        let b = s.append_audit(audit_entry("bob", Some("o2"), "y")).unwrap();
        let c = s.append_audit(audit_entry("carol", None, "z")).unwrap();
        assert_eq!((a.seq, b.seq, c.seq), (1, 2, 3));
        assert_ne!(a.hash, b.hash);
        assert_eq!(
            s.verify_audit().unwrap(),
            AuditCheck::Intact {
                entries: 3,
                head: c.hash.clone()
            }
        );
        // Newest first, per org, and paging.
        let all = s.audit(None, None, 10).unwrap();
        assert_eq!(all.iter().map(|e| e.seq).collect::<Vec<_>>(), [3, 2, 1]);
        assert_eq!(all[2], a);
        assert_eq!(
            s.audit(Some("o2"), None, 10).unwrap(),
            std::slice::from_ref(&b)
        );
        assert_eq!(s.audit(None, Some(3), 1).unwrap(), std::slice::from_ref(&b));
        // Huge details are replaced, not stored.
        let mut big = audit_entry("dave", None, "big");
        big.detail = serde_json::json!({"x": "a".repeat(AUDIT_DETAIL_MAX)});
        assert_eq!(s.append_audit(big).unwrap().detail["truncated"], true);

        // The database refuses changes.
        let g = s.lock();
        for sql in [
            "UPDATE audit SET actor = 'mallory' WHERE seq = 1",
            "DELETE FROM audit WHERE seq = 1",
            "DELETE FROM audit",
        ] {
            let err = g.conn.execute(sql, []).unwrap_err().to_string();
            assert!(err.contains("append-only"), "{sql}: {err}");
        }
    }

    /// Someone with write access to the file can drop the triggers; the
    /// chain still shows the first changed entry.
    #[test]
    fn audit_tampering_breaks_the_chain() {
        let tampered = |sql: &str| {
            let s = Store::default();
            for i in 0..4 {
                s.append_audit(audit_entry(&format!("u{i}"), Some("o"), "a"))
                    .unwrap();
            }
            s.lock()
                .conn
                .execute_batch(&format!(
                    "DROP TRIGGER audit_no_update; DROP TRIGGER audit_no_delete; {sql}"
                ))
                .unwrap();
            s
        };
        for (sql, first_bad) in [
            ("UPDATE audit SET actor = 'mallory' WHERE seq = 2", 2),
            ("UPDATE audit SET status = 403 WHERE seq = 3", 3),
            ("UPDATE audit SET detail = '{}' WHERE seq = 1", 1),
            ("UPDATE audit SET org_id = NULL WHERE seq = 4", 4),
            ("UPDATE audit SET target = 'x' WHERE seq = 2", 2),
            ("UPDATE audit SET at_ms = 0 WHERE seq = 2", 2),
            ("UPDATE audit SET action = 'sign-in' WHERE seq = 3", 3),
            // The stored link alone (the hashes still agree).
            ("UPDATE audit SET prev_hash = zeroblob(32) WHERE seq = 3", 3),
            ("DELETE FROM audit WHERE seq = 2", 3),
            ("DELETE FROM audit WHERE seq = 1", 2),
            // Swapping two entries' content.
            (
                "UPDATE audit SET seq = 99 WHERE seq = 2; UPDATE audit SET seq = 2 WHERE seq = 3; \
              UPDATE audit SET seq = 3 WHERE seq = 99",
                2,
            ),
        ] {
            let s = tampered(sql);
            assert_eq!(
                s.verify_audit().unwrap(),
                AuditCheck::Broken { seq: first_bad },
                "{sql}"
            );
        }
        // Deleting the newest entry and appending again leaves a gap.
        let s = tampered("DELETE FROM audit WHERE seq = 4");
        assert!(matches!(
            s.verify_audit().unwrap(),
            AuditCheck::Intact { entries: 3, .. }
        ));
        s.append_audit(audit_entry("next", None, "a")).unwrap();
        assert_eq!(s.verify_audit().unwrap(), AuditCheck::Broken { seq: 5 });
    }

    #[test]
    fn version_1_databases_are_upgraded() {
        let dir = private_dir();
        let db = dir.path().join("samara.db");
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&db)
                    .unwrap();
            }
            let c = Connection::open(&db).unwrap();
            c.execute_batch(SCHEMA_V1).unwrap();
            c.pragma_update(None, "application_id", APPLICATION_ID)
                .unwrap();
            c.pragma_update(None, "user_version", 1).unwrap();
            c.execute(
                "INSERT INTO orgs (id, name, created_ms) VALUES ('o1', 'Old', 1)",
                [],
            )
            .unwrap();
        }
        let s = Store::open(&db).unwrap();
        assert_eq!(s.orgs().unwrap()[0].name, "Old");
        s.append_audit(audit_entry("a", Some("o1"), "x")).unwrap();
        drop(s);
        let c = Connection::open(&db).unwrap();
        let v: i64 = c
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(v, SCHEMA_VERSION);
        drop(c);
        assert_eq!(
            Store::open(&db)
                .unwrap()
                .audit(None, None, 5)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn version_2_alerts_gain_hit_counts() {
        let dir = private_dir();
        let db = dir.path().join("samara.db");
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&db)
                    .unwrap();
            }
            let c = Connection::open(&db).unwrap();
            c.execute_batch(SCHEMA_V1).unwrap();
            c.execute_batch(SCHEMA_V2).unwrap();
            c.pragma_update(None, "application_id", APPLICATION_ID)
                .unwrap();
            c.pragma_update(None, "user_version", 2).unwrap();
            c.execute_batch(
                "INSERT INTO orgs (id, name, created_ms) VALUES ('o1', 'Old', 1);
                 INSERT INTO agents (id, org_id, hostname, platform, os_version,
                     agent_version, enrolled_at_ms, last_seen_ms)
                 VALUES ('ag', 'o1', 'h', 1, '', '', 1, 1);
                 INSERT INTO alerts (id, org_id, agent_id, hostname, kind, check_id,
                     title, severity, detail, opened_ms)
                 VALUES ('a1', 'o1', 'ag', 'h', 'posture_check_failed', 'fw', 'FW',
                     'high', '', 77);",
            )
            .unwrap();
        }
        {
            let c = Connection::open(&db).unwrap();
            c.execute_batch(
                "INSERT INTO events (org_id, agent_id, id, timestamp_ms, received_ms, severity, summary)
                 VALUES ('o1', 'ag', 'e1', 1, 1, 0, ''), ('o1', 'ag', 'e2', 1, 1, 0, '');",
            )
            .unwrap();
        }
        let s = Store::open(&db).unwrap();
        assert_counts_exact(&s);
        let a = &s.alerts("o1", AlertFilter::All, 10).unwrap()[0];
        assert_eq!((a.hits, a.last_ms), (1, 77));
        assert_eq!(s.journal_head().unwrap(), 0);
        assert_eq!(s.detection("o1").unwrap(), DetectionPolicy::default());
        // v5: existing orgs get no agent address of their own.
        assert_eq!(s.org_agent_url("o1").unwrap(), Some(None));
        assert_eq!(s.org_agent_url("nope").unwrap(), None);
        assert!(
            s.set_org_agent_url("o1", Some("https://a.example"))
                .unwrap()
        );
        assert!(!s.set_org_agent_url("nope", None).unwrap());
        assert_eq!(
            s.org_agent_url("o1").unwrap(),
            Some(Some("https://a.example".into()))
        );
        // v6: devices from before can be given exceptions.
        assert!(s.active_exceptions("o1", "ag", 0).unwrap().is_empty());
        s.create_exception("o1", "ag", "secure_boot", "VM", "a", 1, None)
            .unwrap()
            .unwrap();
        assert_eq!(s.active_exceptions("o1", "ag", 2).unwrap().len(), 1);
        // v7: and their sign-ins kept.
        let ag = s.active_agent("ag").unwrap().unwrap();
        assert!(s.add_sign_ins(&ag, &[sign_in(5)]).unwrap().is_some());
        assert_eq!(s.sign_ins("o1", Some("ag"), 10).unwrap().len(), 1);
    }

    #[test]
    fn exceptions_are_per_device_and_kept_on_record() {
        let s = Store::default();
        let org = s.create_org("Acme".into()).unwrap();
        let other = s.create_org("Other".into()).unwrap();
        let a = enroll_one(&s, &org);
        let b = enroll_one(&s, &org);
        let mk = |org: &str, agent: &str, check: &str, now: i64, exp: Option<i64>| {
            s.create_exception(org, agent, check, "VM", "alice", now, exp)
                .unwrap()
        };
        let e = mk(&org.id, &a.id, "secure_boot", 10, Some(100)).unwrap();
        assert_eq!(
            (e.created_by.as_str(), e.reason.as_str(), e.expires_ms),
            ("alice", "VM", Some(100))
        );
        // One in force per device and check; other devices are separate.
        assert_eq!(
            mk(&org.id, &a.id, "secure_boot", 20, None),
            Err(ExceptionError::Duplicate)
        );
        mk(&org.id, &b.id, "secure_boot", 20, None).unwrap();
        // Only devices of this org, and not revoked ones.
        assert_eq!(
            mk(&other.id, &a.id, "tpm", 20, None),
            Err(ExceptionError::NoDevice)
        );
        assert_eq!(
            mk(&org.id, "nope", "tpm", 20, None),
            Err(ExceptionError::NoDevice)
        );
        // Once expired, it no longer applies and can be replaced.
        assert_eq!(s.active_exceptions(&org.id, &a.id, 99).unwrap().len(), 1);
        assert!(s.active_exceptions(&org.id, &a.id, 100).unwrap().is_empty());
        let e2 = mk(&org.id, &a.id, "secure_boot", 100, None).unwrap();
        // Revoking is scoped to the org and happens once; the row stays.
        assert!(
            s.revoke_exception(&other.id, &e2.id, "bob", 120)
                .unwrap()
                .is_none()
        );
        let r = s
            .revoke_exception(&org.id, &e2.id, "bob", 120)
            .unwrap()
            .unwrap();
        assert_eq!(
            (r.revoked_ms, r.revoked_by.as_deref()),
            (Some(120), Some("bob"))
        );
        assert!(
            s.revoke_exception(&org.id, &e2.id, "bob", 130)
                .unwrap()
                .is_none()
        );
        assert!(s.active_exceptions(&org.id, &a.id, 130).unwrap().is_empty());
        assert_eq!(s.exceptions(&org.id, None, 100).unwrap().len(), 3);
        assert_eq!(s.exceptions(&org.id, Some(&a.id), 100).unwrap().len(), 2);
        assert!(s.exceptions(&other.id, None, 100).unwrap().is_empty());
        // Newest first.
        assert_eq!(s.exceptions(&org.id, Some(&a.id), 1).unwrap()[0].id, e2.id);
        // Revoked devices can't get new ones.
        assert!(s.revoke_agent(&org.id, &b.id).unwrap());
        assert_eq!(
            mk(&org.id, &b.id, "tpm", 140, None),
            Err(ExceptionError::NoDevice)
        );
    }

    fn sign_in(t: i64) -> crate::signin::SignIn {
        crate::signin::SignIn {
            kind: crate::signin::Kind::LogonFailed,
            timestamp_ms: t,
            received_ms: t,
            user: "alice".into(),
            method: "ssh".into(),
            source: "10.0.0.5".into(),
            detail: String::new(),
            session_id: String::new(),
        }
    }

    #[test]
    fn sign_ins_are_per_device_bounded_and_org_scoped() {
        let s = Store::default();
        let org = s.create_org("Acme".into()).unwrap();
        let other = s.create_org("Other".into()).unwrap();
        let a = enroll_one(&s, &org);
        let b = enroll_one(&s, &org);
        let x = enroll_one(&s, &other);
        assert_eq!(s.add_sign_ins(&a, &[]).unwrap(), None);
        let first = s
            .add_sign_ins(&a, &[sign_in(1), sign_in(2)])
            .unwrap()
            .unwrap();
        let rows = s.sign_ins(&org.id, Some(&a.id), 10).unwrap();
        // Newest first, from the returned row on.
        assert_eq!(
            rows.iter().map(|r| r.seq).collect::<Vec<_>>(),
            [first + 1, first]
        );
        assert_eq!(rows[0].sign_in, sign_in(2));
        assert_eq!(rows[0].agent_id, a.id);
        s.add_sign_ins(&b, &[sign_in(3)]).unwrap().unwrap();
        s.add_sign_ins(&x, &[sign_in(4)]).unwrap().unwrap();
        assert_eq!(s.sign_ins(&org.id, None, 10).unwrap().len(), 3);
        assert_eq!(s.sign_ins(&org.id, None, 1).unwrap()[0].agent_id, b.id);
        // Another org's devices can't be read through this one.
        assert!(s.sign_ins(&org.id, Some(&x.id), 10).unwrap().is_empty());
        assert_eq!(s.sign_ins(&other.id, None, 10).unwrap().len(), 1);
        // By time, one device only.
        let t: Vec<i64> = s
            .sign_ins_between(&a.id, 2, 10)
            .unwrap()
            .iter()
            .map(|r| r.sign_in.timestamp_ms)
            .collect();
        assert_eq!(t, [2]);
        // An agent moved to another org, or revoked, adds nothing.
        let mut moved = a.clone();
        moved.org_id = other.id.clone();
        assert_eq!(s.add_sign_ins(&moved, &[sign_in(9)]).unwrap(), None);
        assert!(s.revoke_agent(&org.id, &b.id).unwrap());
        assert_eq!(s.add_sign_ins(&b, &[sign_in(9)]).unwrap(), None);
        assert_eq!(s.sign_ins(&org.id, None, 10).unwrap().len(), 3);
        assert_eq!(s.sign_ins(&other.id, None, 10).unwrap().len(), 1);

        // Each device keeps its newest MAX_SIGN_INS_PER_AGENT.
        let many: Vec<_> = (0..MAX_SIGN_INS_PER_AGENT + 10)
            .map(|i| sign_in(100 + i as i64))
            .collect();
        s.add_sign_ins(&a, &many).unwrap().unwrap();
        let kept = s.sign_ins(&org.id, Some(&a.id), usize::MAX).unwrap();
        assert_eq!(kept.len(), MAX_SIGN_INS_PER_AGENT);
        assert_eq!(kept.last().unwrap().sign_in.timestamp_ms, 110);
        // ... without touching the other devices'.
        assert_eq!(s.sign_ins(&org.id, Some(&b.id), 10).unwrap().len(), 1);
    }

    #[test]
    fn sign_ins_are_bounded_per_org() {
        let s = Store::default();
        let org = s.create_org("Acme".into()).unwrap();
        let per = MAX_SIGN_INS_PER_AGENT;
        let devices = MAX_SIGN_INS_PER_ORG / per + 1;
        for d in 0..devices {
            let a = enroll_one(&s, &org);
            let rows: Vec<_> = (0..per).map(|i| sign_in((d * per + i) as i64)).collect();
            s.add_sign_ins(&a, &rows).unwrap().unwrap();
        }
        let all = s.sign_ins(&org.id, None, usize::MAX).unwrap();
        assert_eq!(all.len(), MAX_SIGN_INS_PER_ORG);
        // The oldest went.
        assert_eq!(all.last().unwrap().sign_in.timestamp_ms, per as i64);
    }

    fn dlp_finding(t: i64) -> crate::dlp::Finding {
        crate::dlp::Finding {
            timestamp_ms: t,
            received_ms: t,
            rule_id: "r".into(),
            channel: "usb".into(),
            resource: format!("/f{t}"),
            process: String::new(),
            user: String::new(),
            action: "audit".into(),
            truncated: false,
            skipped: 0,
            size: 1,
            matches: vec![crate::dlp::Match {
                detector: "us_ssn".into(),
                category: "phi_pii".into(),
                count: 1,
                capped: false,
                samples: vec!["SSN ***-**-6789".into()],
            }],
        }
    }

    #[test]
    fn dlp_findings_are_bounded_per_device_and_org_and_respect_revocation() {
        let s = Store::default();
        let org = s.create_org("Acme".into()).unwrap();
        let per = MAX_DLP_FINDINGS_PER_AGENT;
        let a = enroll_one(&s, &org);
        let rows: Vec<_> = (0..=per as i64).map(dlp_finding).collect();
        assert_eq!(s.add_dlp_findings(&a, &rows).unwrap(), per + 1);
        let mine = s
            .dlp_findings(&org.id, Some(&a.id), None, usize::MAX)
            .unwrap();
        assert_eq!(mine.len(), per);
        assert_eq!(mine[0].finding, dlp_finding(per as i64));
        // The oldest went.
        assert_eq!(mine.last().unwrap().finding.timestamp_ms, 1);
        for d in 1..=MAX_DLP_FINDINGS_PER_ORG / per {
            let b = enroll_one(&s, &org);
            let rows: Vec<_> = (0..per)
                .map(|i| dlp_finding((d * per + i) as i64))
                .collect();
            s.add_dlp_findings(&b, &rows).unwrap();
        }
        let all = s.dlp_findings(&org.id, None, None, usize::MAX).unwrap();
        assert_eq!(all.len(), MAX_DLP_FINDINGS_PER_ORG);
        assert!(
            s.dlp_findings(&org.id, Some(&a.id), None, 10)
                .unwrap()
                .is_empty()
        );
        // A revoked agent stores nothing more.
        let c = enroll_one(&s, &org);
        s.revoke_agent(&org.id, &c.id).unwrap();
        assert_eq!(s.add_dlp_findings(&c, &[dlp_finding(1)]).unwrap(), 0);
        // Paging.
        let first = &all[9];
        let page = s.dlp_findings(&org.id, None, Some(first.seq), 5).unwrap();
        assert_eq!(page[0].seq, all[10].seq);
        assert_eq!(page.len(), 5);
    }

    #[test]
    fn exceptions_in_force_per_device_are_capped() {
        let s = Store::default();
        let org = s.create_org("Acme".into()).unwrap();
        let a = enroll_one(&s, &org);
        for i in 0..MAX_ACTIVE_EXCEPTIONS {
            s.create_exception(&org.id, &a.id, &format!("c{i}"), "r", "x", 1, Some(50))
                .unwrap()
                .unwrap();
        }
        assert_eq!(
            s.create_exception(&org.id, &a.id, "more", "r", "x", 1, None)
                .unwrap(),
            Err(ExceptionError::TooMany)
        );
        // Expired ones don't count against the cap.
        s.create_exception(&org.id, &a.id, "more", "r", "x", 50, None)
            .unwrap()
            .unwrap();
    }

    #[test]
    fn refuses_foreign_and_newer_databases() {
        let dir = private_dir();
        let db = dir.path().join("samara.db");
        drop(Store::open(&db).unwrap());
        {
            let c = Connection::open(&db).unwrap();
            c.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
                .unwrap();
        }
        let err = Store::open(&db).err().unwrap().to_string();
        assert!(err.contains("database"), "{err}");
        let msg = format!("{:#}", Store::open(&db).err().unwrap());
        assert!(msg.contains("newer"), "{msg}");

        let other = dir.path().join("other.db");
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&other)
                    .unwrap();
            }
            let c = Connection::open(&other).unwrap();
            c.execute_batch("CREATE TABLE t (x)").unwrap();
        }
        let msg = format!("{:#}", Store::open(&other).err().unwrap());
        assert!(msg.contains("not a Samara database"), "{msg}");

        // A version without Samara's application_id, or a negative version
        // with it, is not ours either.
        Connection::open(&other)
            .unwrap()
            .pragma_update(None, "user_version", 1)
            .unwrap();
        let msg = format!("{:#}", Store::open(&other).err().unwrap());
        assert!(msg.contains("not a Samara database"), "{msg}");
        let c = Connection::open(&db).unwrap();
        c.pragma_update(None, "user_version", -1).unwrap();
        drop(c);
        let msg = format!("{:#}", Store::open(&db).err().unwrap());
        assert!(msg.contains("schema version -1"), "{msg}");
    }

    #[cfg(unix)]
    #[test]
    fn refuses_database_others_could_modify() {
        use std::os::unix::fs::PermissionsExt;
        let dir = private_dir();
        let db = dir.path().join("samara.db");
        drop(Store::open(&db).unwrap());
        let mode = std::fs::metadata(&db).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "created with owner-only permissions");

        // Group-readable or -writable file.
        for bad in [0o640, 0o620, 0o604] {
            std::fs::set_permissions(&db, std::fs::Permissions::from_mode(bad)).unwrap();
            assert!(Store::open(&db).is_err(), "mode {bad:o} accepted");
        }
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Store::open(&db).is_ok());

        // A WAL file others can write would let them inject transactions.
        let wal = dir.path().join("samara.db-wal");
        std::fs::write(&wal, b"").unwrap();
        std::fs::set_permissions(&wal, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(Store::open(&db).is_err(), "writable -wal accepted");
        std::fs::remove_file(&wal).unwrap();

        // Symlinked database.
        let link = dir.path().join("link.db");
        std::os::unix::fs::symlink(&db, &link).unwrap();
        assert!(Store::open(&link).is_err(), "symlink accepted");

        // A leftover rollback journal is replayed too.
        let journal = dir.path().join("samara.db-journal");
        std::fs::write(&journal, b"").unwrap();
        std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Store::open(&db).is_err(), "readable -journal accepted");
        std::fs::remove_file(&journal).unwrap();

        // A hard link elsewhere is a second way in.
        let hard = dir.path().join("hard.db");
        std::fs::hard_link(&db, &hard).unwrap();
        let msg = format!("{:#}", Store::open(&db).err().unwrap());
        assert!(msg.contains("hard link"), "{msg}");
        std::fs::remove_file(&hard).unwrap();

        // Directory others can write (they could swap the file).
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(Store::open(&db).is_err(), "world-writable dir accepted");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

        // An ancestor others can write (they could rename the directory
        // away), unless it is sticky like /tmp.
        let nested = dir.path().join("a").join("b");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o700)).unwrap();
        let ndb = nested.join("samara.db");
        let a = dir.path().join("a");
        std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o777)).unwrap();
        let msg = format!("{:#}", Store::open(&ndb).err().unwrap());
        assert!(msg.contains("ancestor"), "{msg}");
        // Also through a symlinked path into that ancestor.
        let via = dir.path().join("via");
        std::os::unix::fs::symlink(&nested, &via).unwrap();
        let msg = format!("{:#}", Store::open(&via.join("samara.db")).err().unwrap());
        assert!(msg.contains("ancestor"), "{msg}");
        std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o1777)).unwrap();
        assert!(Store::open(&ndb).is_ok(), "sticky ancestor refused");
        // What's checked is the resolved path, and that's what is opened: a
        // link in the path as written can be retargeted by its owner.
        assert_eq!(
            check_db_path(&via.join("samara.db")).unwrap(),
            std::fs::canonicalize(&ndb).unwrap()
        );

        // Read-only for us: refused at startup, not on every request. (Root
        // ignores permissions, so this can only be checked unprivileged.)
        if rustix::process::geteuid().as_raw() != 0 {
            std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o400)).unwrap();
            let msg = format!("{:#}", Store::open(&db).err().unwrap());
            assert!(msg.contains("not writable"), "{msg}");
            std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    /// The Windows counterpart, with real ACLs (set with icacls, using SIDs
    /// so it works in any language).
    #[cfg(windows)]
    #[test]
    fn refuses_database_others_could_modify_windows() {
        const USERS: &str = "*S-1-5-32-545";
        let icacls = |path: &Path, args: &[&str]| {
            let out = std::process::Command::new("icacls")
                .arg(path)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "icacls {args:?}: {out:?}");
        };
        let refused = |db: &Path, want: &str| {
            let msg = format!("{:#}", Store::open(db).err().expect("accepted"));
            assert!(msg.contains(want), "{msg}");
        };
        let dir = private_dir();
        let db = dir.path().join("samara.db");
        // Created, then used (with -wal and -shm), then reopened.
        drop(Store::open(&db).unwrap());
        drop(Store::open(&db).unwrap());

        // Anyone else able to read or write the file.
        for grant in ["(R)", "(W)", "(F)"] {
            icacls(&db, &["/grant", &format!("{USERS}:{grant}")]);
            refused(&db, "S-1-5-32-545");
            icacls(&db, &["/reset"]);
        }
        assert!(Store::open(&db).is_ok());

        // A -wal or a leftover -journal others can write would let them
        // inject transactions.
        for suffix in ["-wal", "-journal"] {
            let f = dir.path().join(format!("samara.db{suffix}"));
            std::fs::write(&f, b"").unwrap();
            icacls(&f, &["/grant", "*S-1-1-0:(M)"]);
            refused(&db, "S-1-1-0");
            std::fs::remove_file(&f).unwrap();
        }

        // A file someone else owns (pre-created before first start). Needs
        // SeRestorePrivilege, which an elevated administrator has (CI).
        let owned = std::process::Command::new("icacls")
            .arg(&db)
            .args(["/setowner", USERS])
            .output()
            .unwrap();
        if owned.status.success() {
            refused(&db, "owned by S-1-5-32-545");
            let me = crate::winacl::current_user().unwrap();
            icacls(&db, &["/setowner", &format!("*{me}")]);
            assert!(Store::open(&db).is_ok());
        } else {
            eprintln!("skipping the owner case: {owned:?}");
        }

        // A symlink to the database (creating one may need privileges).
        let link = dir.path().join("link.db");
        if std::os::windows::fs::symlink_file(&db, &link).is_ok() {
            refused(&link, "symlink");
        }

        // A directory others can write, or that passes even read access
        // on to new files (the default under C:\ProgramData).
        for grant in ["(WD)", "(AD)", "(DC)", "(OI)(R)", "(OI)(IO)(R)"] {
            icacls(dir.path(), &["/grant", &format!("{USERS}:{grant}")]);
            refused(&db, "database directory");
            let msg = format!("{:#}", Store::open(&db).err().unwrap());
            assert!(!msg.contains("ancestor"), "{msg}");
            icacls(dir.path(), &["/remove:g", USERS]);
        }
        // Listing it is fine.
        icacls(dir.path(), &["/grant", &format!("{USERS}:(RX)")]);
        assert!(Store::open(&db).is_ok());
        icacls(dir.path(), &["/remove:g", USERS]);

        // An ancestor that lets others rename or delete its entries, or
        // take it over; creating entries is fine (like C:\ProgramData).
        let nested = dir.path().join("a").join("b");
        std::fs::create_dir_all(&nested).unwrap();
        let ndb = nested.join("samara.db");
        let a = dir.path().join("a");
        for grant in ["(D)", "(DC)", "(WDAC)", "(WO)"] {
            icacls(&a, &["/grant", &format!("{USERS}:{grant}")]);
            refused(&ndb, "ancestor");
            icacls(&a, &["/remove:g", USERS]);
        }
        icacls(&a, &["/grant", &format!("{USERS}:(WD,AD)")]);
        assert!(Store::open(&ndb).is_ok());
        // What's checked is the resolved path, and that's what is opened: a
        // junction or symlink in the path as written can be retargeted by
        // its owner (creating a symlink may need privileges).
        let via = dir.path().join("via");
        if std::os::windows::fs::symlink_dir(&nested, &via).is_ok() {
            assert_eq!(
                check_db_path(&via.join("samara.db")).unwrap(),
                std::fs::canonicalize(&ndb).unwrap()
            );
        }
    }

    /// A tampered row can't put an arbitrary string where the API promises
    /// one of a fixed set of labels.
    #[test]
    fn stored_labels_are_mapped_to_known_values() {
        let s = Store::default();
        let org = s.create_org("A".into()).unwrap();
        let agent = enroll_one(&s, &org);
        s.sync_alerts(&agent, &failing(&["fw"]), 0).unwrap();
        s.lock()
            .conn
            .execute("UPDATE alerts SET severity = '<script>', kind = 'x'", [])
            .unwrap();
        let a = &s.alerts(&org.id, AlertFilter::Open, 1).unwrap()[0];
        assert_eq!((a.severity, a.kind), ("unspecified", "unknown"));
    }
}
