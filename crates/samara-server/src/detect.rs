// SPDX-License-Identifier: AGPL-3.0-or-later
//! Server-side detection: per-organization rules matched against the
//! telemetry agents report, turning events into alerts.
//!
//! Rules are data, not code. Matching is plain, case-insensitive (ASCII)
//! string comparison with an optional `*` at either end of a pattern
//! (`abc` exact, `abc*` prefix, `*abc` suffix, `*abc*` substring), so
//! evaluation is linear in the input and a rule can't be made slow
//! (no regular expressions). Built-in rules ship with the server; an
//! organization can turn any of them off and add its own.
//!
//! Telemetry is self-reported (boundary B6): a detection means "the agent
//! said this happened". A compromised endpoint can stay silent or lie.

use std::sync::LazyLock;

use samara_proto::v1::{DlpViolation, FileActivity, ProcessStart, event, file_activity};
use serde::{Deserialize, Serialize};

use crate::signin::{self, SignIn};

pub const MAX_RULES: usize = 200;
pub const MAX_PATTERNS: usize = 32;
pub const MAX_PATTERN_LEN: usize = 256;
const MAX_ID: usize = 64;
const MAX_TITLE: usize = 100;
/// Bounds on what a single event contributes to matching and to an alert.
const MAX_FIELD: usize = 4096;
const MAX_COMMAND_LINE: usize = 8192;
const MAX_DETAIL: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Level::Info => "info",
            Level::Low => "low",
            Level::Medium => "medium",
            Level::High => "high",
            Level::Critical => "critical",
        }
    }

    /// The level for a stored severity label; unknown labels rank lowest.
    pub fn from_label(s: &str) -> Option<Self> {
        [
            Level::Info,
            Level::Low,
            Level::Medium,
            Level::High,
            Level::Critical,
        ]
        .into_iter()
        .find(|l| l.label() == s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileOp {
    Create,
    Write,
    Rename,
    Delete,
}

impl FileOp {
    fn of(op: i32) -> Option<Self> {
        use file_activity::Operation as O;
        match O::try_from(op).ok()? {
            O::Create => Some(FileOp::Create),
            O::Write => Some(FileOp::Write),
            O::Rename => Some(FileOp::Rename),
            O::Delete => Some(FileOp::Delete),
            O::Unspecified => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            FileOp::Create => "create",
            FileOp::Write => "write",
            FileOp::Rename => "rename",
            FileOp::Delete => "delete",
        }
    }
}

/// Matches a process start. Every non-empty list must match (AND); within
/// a list, any pattern may (OR).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessMatch {
    /// Full path of the executable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub executable: Vec<String>,
    /// The arguments joined by spaces, starting with the program itself.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command_line: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user: Vec<String>,
    /// Code-signing identity (Authenticode subject or Apple team id).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signer: Vec<String>,
    /// Hex SHA-256 of the executable, exact.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sha256: Vec<String>,
}

/// Matches file activity. `path` also matches a rename's target.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileMatch {
    pub path: Vec<String>,
    /// Empty = any operation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operation: Vec<FileOp>,
    /// The process doing it (optional).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub executable: Vec<String>,
}

/// Matches sign-in activity (see [`crate::signin`]). With `at_least`, the
/// rule fires only when that many matching events happen on one device
/// within `within_minutes` (e.g. repeated failed sign-ins), by the events'
/// own times.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignInMatch {
    /// Empty = any kind.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kind: Vec<signin::Kind>,
    /// The account signing in or switched to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user: Vec<String>,
    /// `console`, `ssh`, `remote_desktop`, ... (see `signin::METHODS`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub method: Vec<String>,
    /// The remote address or host.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_least: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub within_minutes: Option<u32>,
}

/// Bounds on `at_least` and `within_minutes`.
pub const MAX_AT_LEAST: u32 = 1000;
pub const MAX_WITHIN_MINUTES: u32 = 24 * 60;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Lowercase letters, digits, `_` and `-`; unique, and distinct from
    /// the built-in ids.
    pub id: String,
    pub title: String,
    pub severity: Level,
    /// Exactly one of `process`, `file` and `sign_in`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<FileMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<SignInMatch>,
}

/// An organization's detection settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetectionPolicy {
    /// Assigned by the server.
    #[serde(default, skip_deserializing)]
    pub version: u64,
    /// Built-in rules turned off for this organization, by id.
    #[serde(default)]
    pub disabled_builtin: Vec<String>,
    /// The organization's own rules, in addition to the built-in ones.
    #[serde(default)]
    pub rules: Vec<Rule>,
}

/// Built-in rules: high-signal commands that ransomware and intrusions use
/// and administrators rarely run. Organizations can turn each off.
const BUILTIN_JSON: &str = r#"[
  {"id": "encoded_powershell", "title": "PowerShell run with an encoded command",
   "severity": "high",
   "process": {"executable": ["*\\powershell.exe", "*\\pwsh.exe"],
               "command_line": ["* -e *", "* -en*", "* -ec *", "* /e *", "* /en*", "* /ec *"]}},
  {"id": "shadow_copy_deletion", "title": "Volume shadow copies deleted",
   "severity": "critical",
   "process": {"executable": ["*\\vssadmin.exe"],
               "command_line": ["* delete shadows*", "* resize shadowstorage*"]}},
  {"id": "shadow_copy_deletion_wmic", "title": "Volume shadow copies deleted (WMIC)",
   "severity": "critical",
   "process": {"executable": ["*\\wmic.exe"], "command_line": ["* shadowcopy delete*"]}},
  {"id": "event_log_cleared", "title": "Windows event log cleared",
   "severity": "high",
   "process": {"executable": ["*\\wevtutil.exe"], "command_line": ["* cl *", "* clear-log *"]}},
  {"id": "recovery_disabled", "title": "Windows recovery disabled",
   "severity": "critical",
   "process": {"executable": ["*\\bcdedit.exe"],
               "command_line": ["*recoveryenabled no*", "*bootstatuspolicy ignoreallfailures*"]}},
  {"id": "certutil_download", "title": "certutil used to download a file",
   "severity": "medium",
   "process": {"executable": ["*\\certutil.exe"], "command_line": ["*-urlcache*", "*/urlcache*"]}},
  {"id": "macos_sip_disabled", "title": "System Integrity Protection disabled",
   "severity": "critical",
   "process": {"executable": ["*/csrutil"], "command_line": ["* disable*"]}},
  {"id": "macos_gatekeeper_disabled", "title": "Gatekeeper disabled",
   "severity": "high",
   "process": {"executable": ["*/spctl"],
               "command_line": ["*--master-disable*", "*--global-disable*", "* --disable*"]}},
  {"id": "failed_sign_ins", "title": "Repeated failed sign-ins",
   "severity": "medium",
   "sign_in": {"kind": ["logon_failed", "elevation_failed"], "at_least": 5, "within_minutes": 10}}
]"#;

pub static BUILTIN: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    serde_json::from_str(BUILTIN_JSON).expect("built-in detection rules are valid JSON")
});

fn valid_id(id: &str) -> bool {
    (1..=MAX_ID).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn valid_pattern(p: &str) -> bool {
    let inner = p.strip_prefix('*').unwrap_or(p);
    let inner = inner.strip_suffix('*').unwrap_or(inner);
    !inner.is_empty()
        && p.len() <= MAX_PATTERN_LEN
        && !inner.contains('*')
        && samara_common::display_safe(p, MAX_PATTERN_LEN) == p
}

fn check_patterns(what: &str, list: &[String]) -> Result<(), String> {
    if list.len() > MAX_PATTERNS {
        return Err(format!("{what}: at most {MAX_PATTERNS} patterns"));
    }
    for p in list {
        if !valid_pattern(p) {
            return Err(format!(
                "{what}: invalid pattern {p:?} (1-{MAX_PATTERN_LEN} characters, no control \
                 characters, `*` only at the start or end)"
            ));
        }
    }
    Ok(())
}

impl Rule {
    fn validate(&self) -> Result<(), String> {
        if !valid_id(&self.id) {
            return Err("invalid id (1-64 of a-z, 0-9, _ and -)".into());
        }
        if !samara_common::valid_name(&self.title) || self.title.chars().count() > MAX_TITLE {
            return Err("title must be 1-100 characters with no control characters".into());
        }
        match (&self.process, &self.file, &self.sign_in) {
            (Some(p), None, None) => {
                check_patterns("process.executable", &p.executable)?;
                check_patterns("process.command_line", &p.command_line)?;
                check_patterns("process.user", &p.user)?;
                check_patterns("process.signer", &p.signer)?;
                if p.sha256.len() > MAX_PATTERNS {
                    return Err(format!("process.sha256: at most {MAX_PATTERNS} hashes"));
                }
                if !p
                    .sha256
                    .iter()
                    .all(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
                {
                    return Err("process.sha256: expected 64 hex digits".into());
                }
                if p.executable.is_empty()
                    && p.command_line.is_empty()
                    && p.user.is_empty()
                    && p.signer.is_empty()
                    && p.sha256.is_empty()
                {
                    return Err("process: match on at least one field".into());
                }
            }
            (None, Some(f), None) => {
                if f.path.is_empty() {
                    return Err("file.path: at least one pattern".into());
                }
                check_patterns("file.path", &f.path)?;
                check_patterns("file.executable", &f.executable)?;
                if f.operation.len() > 4 {
                    return Err("file.operation: at most 4".into());
                }
            }
            (None, None, Some(m)) => {
                check_patterns("sign_in.user", &m.user)?;
                check_patterns("sign_in.method", &m.method)?;
                check_patterns("sign_in.source", &m.source)?;
                if m.kind.len() > signin::Kind::ALL.len() {
                    return Err("sign_in.kind: too many entries".into());
                }
                if m.kind.is_empty()
                    && m.user.is_empty()
                    && m.method.is_empty()
                    && m.source.is_empty()
                {
                    return Err("sign_in: match on at least one field".into());
                }
                match (m.at_least, m.within_minutes) {
                    (None, None) => {}
                    (Some(n), Some(w))
                        if (2..=MAX_AT_LEAST).contains(&n)
                            && (1..=MAX_WITHIN_MINUTES).contains(&w) => {}
                    _ => {
                        return Err(format!(
                            "sign_in: at_least (2-{MAX_AT_LEAST}) and within_minutes \
                             (1-{MAX_WITHIN_MINUTES}) go together"
                        ));
                    }
                }
            }
            _ => return Err("exactly one of process, file and sign_in".into()),
        }
        Ok(())
    }
}

impl DetectionPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.rules.len() > MAX_RULES {
            return Err(format!("at most {MAX_RULES} rules"));
        }
        for (i, r) in self.rules.iter().enumerate() {
            r.validate().map_err(|e| format!("rule {i}: {e}"))?;
            if BUILTIN.iter().any(|b| b.id == r.id) {
                return Err(format!("rule {i}: {} is a built-in rule id", r.id));
            }
            if self.rules[..i].iter().any(|o| o.id == r.id) {
                return Err(format!("rule {i}: duplicate id {}", r.id));
            }
        }
        if self.disabled_builtin.len() > BUILTIN.len() {
            return Err("disabled_builtin: too many entries".into());
        }
        for id in &self.disabled_builtin {
            if !BUILTIN.iter().any(|b| &b.id == id) {
                return Err(format!(
                    "disabled_builtin: no built-in rule {:?}",
                    samara_common::display_safe(id, MAX_ID)
                ));
            }
        }
        Ok(())
    }
}

/// A rule that matched an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// `detection` or `dlp_violation`.
    pub kind: &'static str,
    /// Alert key: `rule:<id>` or `dlp:<id>`. Repeated hits of one key on
    /// one device add to its open alert rather than opening another.
    pub key: String,
    pub title: String,
    pub severity: &'static str,
    pub detail: String,
}

/// A compiled pattern: lowercase, with its anchoring.
#[derive(Debug)]
enum Pat {
    Exact(String),
    Prefix(String),
    Suffix(String),
    Contains(String),
}

impl Pat {
    fn new(p: &str) -> Self {
        let p = p.to_ascii_lowercase();
        match (p.strip_prefix('*'), p.strip_suffix('*')) {
            (Some(_), Some(_)) if p.len() >= 2 => Pat::Contains(p[1..p.len() - 1].to_string()),
            (Some(rest), _) => Pat::Suffix(rest.to_string()),
            (None, Some(rest)) => Pat::Prefix(rest.to_string()),
            (None, None) => Pat::Exact(p),
        }
    }

    /// `text` is already lowercase.
    fn matches(&self, text: &str) -> bool {
        match self {
            Pat::Exact(p) => text == p,
            Pat::Prefix(p) => text.starts_with(p.as_str()),
            Pat::Suffix(p) => text.ends_with(p.as_str()),
            Pat::Contains(p) => text.contains(p.as_str()),
        }
    }
}

/// Empty list = no condition.
fn any(pats: &[Pat], text: &str) -> bool {
    pats.is_empty() || pats.iter().any(|p| p.matches(text))
}

fn compile(list: &[String]) -> Vec<Pat> {
    list.iter().map(|p| Pat::new(p)).collect()
}

#[derive(Debug)]
enum Matcher {
    Process {
        executable: Vec<Pat>,
        command_line: Vec<Pat>,
        user: Vec<Pat>,
        signer: Vec<Pat>,
        sha256: Vec<String>,
    },
    File {
        path: Vec<Pat>,
        operation: Vec<FileOp>,
        executable: Vec<Pat>,
    },
    SignIn(SignInMatcher),
}

#[derive(Debug)]
struct SignInMatcher {
    kind: Vec<signin::Kind>,
    user: Vec<Pat>,
    method: Vec<Pat>,
    source: Vec<Pat>,
    /// (count, window in ms)
    threshold: Option<(usize, i64)>,
}

impl SignInMatcher {
    fn matches(&self, s: &SignIn) -> bool {
        (self.kind.is_empty() || self.kind.contains(&s.kind))
            && any(&self.user, &norm(&s.user, MAX_FIELD))
            && any(&self.method, &norm(&s.method, MAX_FIELD))
            && any(&self.source, &norm(&s.source, MAX_FIELD))
    }
}

#[derive(Debug)]
struct Compiled {
    key: String,
    title: String,
    severity: &'static str,
    matcher: Matcher,
}

/// An organization's rules (built-in and its own), ready to match.
#[derive(Debug)]
pub struct Engine {
    rules: Vec<Compiled>,
}

/// Lowercased, bounded, with unsafe characters replaced.
fn norm(s: &str, max: usize) -> String {
    samara_common::display_safe(s, max).to_ascii_lowercase()
}

impl Engine {
    pub fn new(policy: &DetectionPolicy) -> Self {
        let builtin = BUILTIN
            .iter()
            .filter(|r| !policy.disabled_builtin.contains(&r.id));
        let rules = builtin
            .chain(&policy.rules)
            .map(|r| Compiled {
                key: format!("rule:{}", r.id),
                title: r.title.clone(),
                severity: r.severity.label(),
                matcher: match (&r.process, &r.file, &r.sign_in) {
                    (Some(p), _, _) => Matcher::Process {
                        executable: compile(&p.executable),
                        command_line: compile(&p.command_line),
                        user: compile(&p.user),
                        signer: compile(&p.signer),
                        sha256: p.sha256.iter().map(|h| h.to_ascii_lowercase()).collect(),
                    },
                    (None, Some(f), _) => Matcher::File {
                        path: compile(&f.path),
                        operation: f.operation.clone(),
                        executable: compile(&f.executable),
                    },
                    (None, None, Some(m)) => Matcher::SignIn(SignInMatcher {
                        kind: m.kind.clone(),
                        user: compile(&m.user),
                        method: compile(&m.method),
                        source: compile(&m.source),
                        threshold: m
                            .at_least
                            .zip(m.within_minutes)
                            .map(|(n, w)| (n as usize, i64::from(w) * 60_000)),
                    }),
                    // Excluded by validation; matches nothing if stored anyway.
                    (None, None, None) => Matcher::File {
                        path: vec![Pat::Exact(String::new())],
                        operation: vec![],
                        executable: vec![],
                    },
                },
            })
            .collect();
        Engine { rules }
    }

    pub fn evaluate(&self, kind: &event::Kind) -> Vec<Hit> {
        match kind {
            event::Kind::ProcessStart(p) => self.process(p),
            event::Kind::FileActivity(f) => self.file(f),
            event::Kind::DlpViolation(d) => dlp(d),
            // Sign-ins are matched once validated: see `sign_in`.
            event::Kind::PostureReport(_) | event::Kind::Session(_) => vec![],
        }
    }

    /// Match a (validated) sign-in event. Rules without a threshold give
    /// their hits at once; for threshold rules the indexes of those that
    /// matched are returned, to be counted over the device's recent
    /// sign-ins with [`Engine::threshold`] once the events are stored.
    pub fn sign_in(&self, s: &SignIn) -> (Vec<Hit>, Vec<usize>) {
        let mut hits = vec![];
        let mut pending = vec![];
        for (i, r) in self.rules.iter().enumerate() {
            let Matcher::SignIn(m) = &r.matcher else {
                continue;
            };
            if !m.matches(s) {
                continue;
            }
            if m.threshold.is_some() {
                pending.push(i);
            } else {
                hits.push(Hit {
                    kind: "detection",
                    key: r.key.clone(),
                    title: r.title.clone(),
                    severity: r.severity,
                    detail: samara_common::display_safe(&s.summary(), MAX_DETAIL),
                });
            }
        }
        (hits, pending)
    }

    /// The window a threshold rule needs looked at: how far before the
    /// earliest new event matching rows can count.
    pub fn window_ms(&self, rule: usize) -> Option<i64> {
        match &self.rules.get(rule)?.matcher {
            Matcher::SignIn(SignInMatcher {
                threshold: Some((_, w)),
                ..
            }) => Some(*w),
            _ => None,
        }
    }

    /// Whether threshold rule `rule` fires over a device's sign-ins
    /// (any order): at least its count of matching events within its
    /// window of each other, at least one of them new (row `first_new` or later).
    pub fn threshold(&self, rule: usize, recent: &[(i64, SignIn)], first_new: i64) -> Option<Hit> {
        let r = self.rules.get(rule)?;
        let Matcher::SignIn(m) = &r.matcher else {
            return None;
        };
        let (count, window) = m.threshold?;
        let mut hits: Vec<(i64, &SignIn)> = recent
            .iter()
            .filter(|(_, s)| m.matches(s))
            .map(|(q, s)| (*q, s))
            .collect();
        hits.sort_by_key(|(q, s)| (s.timestamp_ms, *q));
        // The first window of `count` events, with a new one in it.
        let mut start = 0;
        for end in 0..hits.len() {
            while hits[end].1.timestamp_ms - hits[start].1.timestamp_ms >= window {
                start += 1;
            }
            let run = &hits[start..=end];
            if run.len() >= count && run.iter().any(|(q, _)| *q >= first_new) {
                return Some(Hit {
                    kind: "detection",
                    key: r.key.clone(),
                    title: r.title.clone(),
                    severity: r.severity,
                    detail: samara_common::display_safe(&describe(run, window), MAX_DETAIL),
                });
            }
        }
        None
    }

    fn process(&self, ev: &ProcessStart) -> Vec<Hit> {
        let Some(p) = &ev.process else { return vec![] };
        let exe = norm(&p.executable, MAX_FIELD);
        let cmd = norm(&p.argv.join(" "), MAX_COMMAND_LINE);
        let user = norm(&p.user, MAX_FIELD);
        let signer = norm(&p.signer, MAX_FIELD);
        let sha = norm(&p.sha256, 64);
        let mut hits = vec![];
        for r in &self.rules {
            let Matcher::Process {
                executable,
                command_line,
                user: u,
                signer: s,
                sha256,
            } = &r.matcher
            else {
                continue;
            };
            if any(executable, &exe)
                && any(command_line, &cmd)
                && any(u, &user)
                && any(s, &signer)
                && (sha256.is_empty() || sha256.contains(&sha))
            {
                hits.push(Hit {
                    kind: "detection",
                    key: r.key.clone(),
                    title: r.title.clone(),
                    severity: r.severity,
                    detail: samara_common::display_safe(
                        &format!(
                            "{} (pid {}, user {}): {}",
                            p.executable,
                            p.pid,
                            p.user,
                            p.argv.join(" ")
                        ),
                        MAX_DETAIL,
                    ),
                });
            }
        }
        hits
    }

    fn file(&self, ev: &FileActivity) -> Vec<Hit> {
        let path = norm(&ev.path, MAX_FIELD);
        let target = norm(&ev.target_path, MAX_FIELD);
        let op = FileOp::of(ev.operation);
        let exe_raw = ev.process.as_ref().map_or("", |p| p.executable.as_str());
        let exe = norm(exe_raw, MAX_FIELD);
        let mut hits = vec![];
        for r in &self.rules {
            let Matcher::File {
                path: pats,
                operation,
                executable,
            } = &r.matcher
            else {
                continue;
            };
            let path_hit = pats
                .iter()
                .any(|p| p.matches(&path) || (!target.is_empty() && p.matches(&target)));
            let op_hit = operation.is_empty() || op.is_some_and(|o| operation.contains(&o));
            if path_hit && op_hit && any(executable, &exe) {
                let mut detail = format!("{} {}", op.map_or("change", FileOp::label), ev.path);
                if !ev.target_path.is_empty() {
                    detail.push_str(&format!(" -> {}", ev.target_path));
                }
                if !exe_raw.is_empty() {
                    detail.push_str(&format!(" by {exe_raw}"));
                }
                hits.push(Hit {
                    kind: "detection",
                    key: r.key.clone(),
                    title: r.title.clone(),
                    severity: r.severity,
                    detail: samara_common::display_safe(&detail, MAX_DETAIL),
                });
            }
        }
        hits
    }
}

/// "6 in 10 minutes: alice, root via ssh from 10.0.0.5".
fn describe(run: &[(i64, &SignIn)], window: i64) -> String {
    fn few<'a>(it: impl Iterator<Item = &'a str>) -> String {
        let mut v: Vec<&str> = vec![];
        let mut more = false;
        for x in it.filter(|x| !x.is_empty()) {
            if !v.contains(&x) {
                if v.len() == 5 {
                    more = true;
                    break;
                }
                v.push(x);
            }
        }
        let mut s = v
            .iter()
            .map(|x| samara_common::display_safe(x, 64))
            .collect::<Vec<_>>()
            .join(", ");
        if more {
            s.push_str(", ...");
        }
        s
    }
    let mut s = format!("{} in {} minutes", run.len(), window / 60_000);
    let users = few(run.iter().map(|(_, x)| x.user.as_str()));
    if !users.is_empty() {
        s.push_str(&format!(": {users}"));
    }
    s.push_str(&format!(
        " via {}",
        few(run.iter().map(|(_, x)| x.method.as_str()))
    ));
    let sources = few(run.iter().map(|(_, x)| x.source.as_str()));
    if !sources.is_empty() {
        s.push_str(&format!(" from {sources}"));
    }
    s
}

/// Agent-side DLP findings become alerts as reported. Redacted samples are
/// left out: only detector names and counts are kept.
fn dlp(d: &DlpViolation) -> Vec<Hit> {
    let channel = samara_common::display_safe(&d.channel, 64);
    // No matches and files not scanned: a gap in what the agent saw.
    if d.matches.is_empty() && d.unscanned > 0 {
        return vec![Hit {
            kind: "dlp_violation",
            key: "dlp:unscanned".into(),
            title: samara_common::display_safe(
                &format!("Files not scanned for sensitive data via {channel}"),
                MAX_TITLE,
            ),
            severity: "medium",
            detail: samara_common::display_safe(
                &format!(
                    "{} files written to {} weren't scanned: too many at once, or the system lost track",
                    d.unscanned, d.resource
                ),
                MAX_DETAIL,
            ),
        }];
    }
    let rule = d
        .matches
        .first()
        .map(|m| m.rule_id.as_str())
        .filter(|id| valid_id(id))
        .unwrap_or("unknown");
    let detectors: Vec<String> = d
        .matches
        .iter()
        .take(10)
        .map(|m| {
            format!(
                "{} x{}",
                samara_common::display_safe(&m.detector, 64),
                m.count
            )
        })
        .collect();
    vec![Hit {
        kind: "dlp_violation",
        key: format!("dlp:{rule}"),
        title: samara_common::display_safe(&format!("Sensitive data via {channel}"), MAX_TITLE),
        // Agents can't choose a severity above high for their own reports.
        severity: "high",
        detail: samara_common::display_safe(
            &format!(
                "{} ({}) by {}",
                d.resource,
                detectors.join(", "),
                d.process.as_ref().map_or("", |p| p.executable.as_str())
            ),
            MAX_DETAIL,
        ),
    }]
}

#[cfg(test)]
mod tests {
    use super::*;
    use samara_proto::v1::{DlpMatch, ProcessInfo};

    fn proc(exe: &str, argv: &[&str]) -> event::Kind {
        event::Kind::ProcessStart(ProcessStart {
            process: Some(ProcessInfo {
                pid: 42,
                executable: exe.into(),
                argv: argv.iter().map(|s| s.to_string()).collect(),
                user: "alice".into(),
                ..Default::default()
            }),
        })
    }

    fn keys(e: &Engine, k: &event::Kind) -> Vec<String> {
        e.evaluate(k).into_iter().map(|h| h.key).collect()
    }

    fn rule(json: serde_json::Value) -> Rule {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn builtin_rules_are_valid() {
        assert!(!BUILTIN.is_empty());
        for r in BUILTIN.iter() {
            r.validate().unwrap_or_else(|e| panic!("{}: {e}", r.id));
        }
        let mut ids: Vec<&str> = BUILTIN.iter().map(|r| r.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), BUILTIN.len(), "duplicate built-in id");
    }

    #[test]
    fn builtin_rules_catch_what_they_should_and_not_more() {
        let e = Engine::new(&DetectionPolicy::default());
        let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        for (k, want) in [
            (
                proc(ps, &[ps, "-NoP", "-Enc", "SQBFAFgA"]),
                "rule:encoded_powershell",
            ),
            (
                proc(ps, &["powershell", "-EncodedCommand", "x"]),
                "rule:encoded_powershell",
            ),
            (
                proc(ps, &["powershell", "-e", "x"]),
                "rule:encoded_powershell",
            ),
            (
                proc(
                    r"C:\Windows\System32\vssadmin.exe",
                    &["vssadmin.exe", "Delete", "Shadows", "/All", "/Quiet"],
                ),
                "rule:shadow_copy_deletion",
            ),
            (
                proc(
                    r"C:\Windows\System32\wbem\WMIC.exe",
                    &["wmic", "shadowcopy", "delete"],
                ),
                "rule:shadow_copy_deletion_wmic",
            ),
            (
                proc(
                    r"C:\Windows\System32\wevtutil.exe",
                    &["wevtutil", "cl", "Security"],
                ),
                "rule:event_log_cleared",
            ),
            (
                proc(
                    r"C:\Windows\System32\bcdedit.exe",
                    &["bcdedit", "/set", "{default}", "recoveryenabled", "No"],
                ),
                "rule:recovery_disabled",
            ),
            (
                proc(
                    r"C:\Windows\System32\certutil.exe",
                    &["certutil", "-urlcache", "-f", "http://x/a.exe"],
                ),
                "rule:certutil_download",
            ),
            (
                proc("/usr/bin/csrutil", &["csrutil", "disable"]),
                "rule:macos_sip_disabled",
            ),
            (
                proc("/usr/sbin/spctl", &["spctl", "--master-disable"]),
                "rule:macos_gatekeeper_disabled",
            ),
        ] {
            assert_eq!(keys(&e, &k), [want], "{k:?}");
        }
        // Ordinary use of the same tools.
        for k in [
            proc(
                ps,
                &["powershell", "-ExecutionPolicy", "Bypass", "-File", "x.ps1"],
            ),
            proc(ps, &["powershell", "Get-Process"]),
            proc(
                r"C:\Windows\System32\vssadmin.exe",
                &["vssadmin", "list", "shadows"],
            ),
            proc(
                r"C:\Windows\System32\wevtutil.exe",
                &["wevtutil", "qe", "System"],
            ),
            proc(r"C:\Windows\System32\bcdedit.exe", &["bcdedit", "/enum"]),
            proc(
                r"C:\Windows\System32\certutil.exe",
                &["certutil", "-hashfile", "a.exe"],
            ),
            proc("/usr/bin/csrutil", &["csrutil", "status"]),
            proc(
                "/usr/sbin/spctl",
                &["spctl", "--assess", "/Applications/X.app"],
            ),
            proc("/bin/echo", &["echo", "vssadmin delete shadows"]),
        ] {
            assert_eq!(keys(&e, &k), Vec::<String>::new(), "{k:?}");
        }
    }

    #[test]
    fn disabled_builtins_and_own_rules() {
        let policy = DetectionPolicy {
            disabled_builtin: vec!["macos_sip_disabled".into()],
            rules: vec![rule(serde_json::json!({
                "id": "mimikatz", "title": "Mimikatz", "severity": "critical",
                "process": {"command_line": ["*sekurlsa::*"], "user": ["alice"]}
            }))],
            ..Default::default()
        };
        policy.validate().unwrap();
        let e = Engine::new(&policy);
        assert!(keys(&e, &proc("/usr/bin/csrutil", &["csrutil", "disable"])).is_empty());
        assert_eq!(
            keys(
                &e,
                &proc("C:\\x\\m.exe", &["m.exe", "SEKURLSA::logonpasswords"])
            ),
            ["rule:mimikatz"]
        );
        let hits = e.evaluate(&proc("C:\\x\\m.exe", &["m.exe", "sekurlsa::x"]));
        assert_eq!(hits[0].severity, "critical");
        assert_eq!(hits[0].kind, "detection");
        assert_eq!(
            hits[0].detail,
            "C:\\x\\m.exe (pid 42, user alice): m.exe sekurlsa::x"
        );
    }

    #[test]
    fn every_condition_must_hold() {
        let policy = DetectionPolicy {
            rules: vec![rule(serde_json::json!({
                "id": "r", "title": "R", "severity": "low",
                "process": {"executable": ["*\\a.exe"], "command_line": ["* -x*"],
                            "sha256": ["AA".repeat(32)]}
            }))],
            ..Default::default()
        };
        let e = Engine::new(&policy);
        let with = |exe: &str, argv: &[&str], sha: &str| {
            let mut k = proc(exe, argv);
            if let event::Kind::ProcessStart(p) = &mut k {
                p.process.as_mut().unwrap().sha256 = sha.into();
            }
            keys(&e, &k).len()
        };
        let sha = "aa".repeat(32);
        assert_eq!(with("C:\\A.EXE", &["a", "-x"], &sha), 1);
        assert_eq!(with("C:\\b.exe", &["a", "-x"], &sha), 0);
        assert_eq!(with("C:\\a.exe", &["a", "-y"], &sha), 0);
        assert_eq!(with("C:\\a.exe", &["a", "-x"], &"bb".repeat(32)), 0);
        assert_eq!(with("C:\\a.exe", &["a", "-x"], ""), 0);
    }

    #[test]
    fn patterns_anchor_as_written() {
        for (pat, text, want) in [
            ("abc", "abc", true),
            ("abc", "xabc", false),
            ("abc", "ABC", true),
            ("abc*", "abcd", true),
            ("abc*", "xabc", false),
            ("*abc", "xabc", true),
            ("*abc", "abcx", false),
            ("*abc*", "xabcx", true),
            ("*abc*", "xabx", false),
        ] {
            assert_eq!(
                Pat::new(pat).matches(&text.to_ascii_lowercase()),
                want,
                "{pat} {text}"
            );
        }
    }

    #[test]
    fn file_rules() {
        let policy = DetectionPolicy {
            rules: vec![rule(serde_json::json!({
                "id": "ssh-keys", "title": "SSH key touched", "severity": "medium",
                "file": {"path": ["*/.ssh/id_*"], "operation": ["write", "rename"]}
            }))],
            ..Default::default()
        };
        policy.validate().unwrap();
        let e = Engine::new(&policy);
        let f = |op: file_activity::Operation, path: &str, target: &str| {
            keys(
                &e,
                &event::Kind::FileActivity(FileActivity {
                    operation: op as i32,
                    path: path.into(),
                    target_path: target.into(),
                    process: None,
                }),
            )
            .len()
        };
        use file_activity::Operation as O;
        assert_eq!(f(O::Write, "/home/a/.ssh/id_ed25519", ""), 1);
        assert_eq!(f(O::Rename, "/tmp/x", "/home/a/.ssh/id_rsa"), 1);
        assert_eq!(f(O::Delete, "/home/a/.ssh/id_rsa", ""), 0);
        assert_eq!(f(O::Write, "/home/a/.ssh/known_hosts", ""), 0);
        assert_eq!(f(O::Unspecified, "/home/a/.ssh/id_rsa", ""), 0);
        // Process rules never match file events and vice versa.
        assert!(keys(&e, &proc("/home/a/.ssh/id_rsa", &[])).is_empty());
    }

    #[test]
    fn dlp_findings_keep_no_samples() {
        let e = Engine::new(&DetectionPolicy::default());
        let hits = e.evaluate(&event::Kind::DlpViolation(DlpViolation {
            channel: "usb".into(),
            resource: "E:\\cards.xlsx".into(),
            matches: vec![DlpMatch {
                rule_id: "pci".into(),
                detector: "credit_card".into(),
                count: 12,
                redacted_sample: "4111********1111".into(),
                samples: vec!["card ****-****-****-1111".into()],
                capped: false,
            }],
            ..Default::default()
        }));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].key, "dlp:pci");
        assert_eq!(hits[0].kind, "dlp_violation");
        assert_eq!(hits[0].detail, "E:\\cards.xlsx (credit_card x12) by ");
        assert!(!format!("{hits:?}").contains("4111") && !format!("{hits:?}").contains("****"));
        // A rule id outside the allowed charset can't shape the alert key.
        let hits = e.evaluate(&event::Kind::DlpViolation(DlpViolation {
            matches: vec![DlpMatch {
                rule_id: "a:b/../c".into(),
                ..Default::default()
            }],
            ..Default::default()
        }));
        assert_eq!(hits[0].key, "dlp:unknown");
        // A gap report alerts as a gap; with matches it is a finding.
        let gap = DlpViolation {
            channel: "usb".into(),
            resource: "E:\\".into(),
            unscanned: 12,
            ..Default::default()
        };
        let hits = e.evaluate(&event::Kind::DlpViolation(gap.clone()));
        assert_eq!(
            (hits[0].kind, hits[0].key.as_str(), hits[0].severity),
            ("dlp_violation", "dlp:unscanned", "medium")
        );
        assert_eq!(
            hits[0].title,
            "Files not scanned for sensitive data via usb"
        );
        assert!(
            hits[0].detail.starts_with("12 files written to E:\\ "),
            "{}",
            hits[0].detail
        );
        let hits = e.evaluate(&event::Kind::DlpViolation(DlpViolation {
            matches: vec![DlpMatch {
                rule_id: "pci".into(),
                detector: "credit_card".into(),
                count: 1,
                ..Default::default()
            }],
            ..gap
        }));
        assert_eq!(
            (hits[0].kind, hits[0].key.as_str()),
            ("dlp_violation", "dlp:pci")
        );
    }

    #[test]
    fn hostile_event_fields_are_bounded_and_cleaned() {
        let e = Engine::new(&DetectionPolicy::default());
        let long = "a".repeat(100_000);
        let k = proc(
            "/usr/bin/csrutil",
            &["csrutil", "disable", "\u{202E}evil\u{0007}", &long],
        );
        let hits = e.evaluate(&k);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].detail.chars().count() <= MAX_DETAIL);
        assert!(!hits[0].detail.contains('\u{202E}') && !hits[0].detail.contains('\u{0007}'));
    }

    #[test]
    fn invalid_policies_are_rejected() {
        let base = serde_json::json!({"id": "r", "title": "R", "severity": "low",
            "process": {"executable": ["x"]}});
        let with = |patch: serde_json::Value| {
            let mut r = base.clone();
            for (k, v) in patch.as_object().unwrap() {
                if v.is_null() {
                    r.as_object_mut().unwrap().remove(k);
                } else {
                    r[k] = v.clone();
                }
            }
            DetectionPolicy {
                rules: vec![rule(r)],
                ..Default::default()
            }
            .validate()
        };
        assert!(with(serde_json::json!({})).is_ok());
        for bad in [
            serde_json::json!({"id": "Bad Id"}),
            serde_json::json!({"id": ""}),
            serde_json::json!({"id": "encoded_powershell"}),
            serde_json::json!({"title": ""}),
            serde_json::json!({"title": "x".repeat(101)}),
            serde_json::json!({"title": "a\u{0007}"}),
            serde_json::json!({"process": null}),
            serde_json::json!({"process": {}}),
            serde_json::json!({"file": {"path": ["x"]}}),
            serde_json::json!({"process": {"executable": ["a*b"]}}),
            serde_json::json!({"process": {"executable": ["*"]}}),
            serde_json::json!({"process": {"executable": ["**"]}}),
            serde_json::json!({"process": {"executable": [""]}}),
            serde_json::json!({"process": {"executable": ["x".repeat(257)]}}),
            serde_json::json!({"process": {"executable": ["a\nb"]}}),
            serde_json::json!({"process": {"executable": vec!["x"; 33]}}),
            serde_json::json!({"process": {"sha256": ["abc"]}}),
            serde_json::json!({"process": {"sha256": ["g".repeat(64)]}}),
            serde_json::json!({"process": null, "file": {"path": []}}),
        ] {
            assert!(with(bad.clone()).is_err(), "{bad}");
        }
        // Unknown fields anywhere.
        assert!(
            serde_json::from_value::<DetectionPolicy>(serde_json::json!({"rulez": []})).is_err()
        );
        assert!(
            serde_json::from_value::<Rule>(serde_json::json!({"id": "r", "title": "R",
            "severity": "low", "process": {"exe": ["x"]}}))
            .is_err()
        );
        assert!(
            serde_json::from_value::<Rule>(serde_json::json!({"id": "r", "title": "R",
            "severity": "urgent", "process": {"executable": ["x"]}}))
            .is_err()
        );
        let dup = DetectionPolicy {
            rules: vec![rule(base.clone()), rule(base.clone())],
            ..Default::default()
        };
        assert!(dup.validate().unwrap_err().contains("duplicate"));
        let unknown = DetectionPolicy {
            disabled_builtin: vec!["nope".into()],
            ..Default::default()
        };
        assert!(unknown.validate().is_err());
        let many = DetectionPolicy {
            rules: (0..=MAX_RULES)
                .map(|i| {
                    let mut r = rule(base.clone());
                    r.id = format!("r{i}");
                    r
                })
                .collect(),
            ..Default::default()
        };
        assert!(many.validate().is_err());
    }

    fn sign_in(kind: signin::Kind, user: &str, method: &str, t: i64) -> SignIn {
        SignIn {
            kind,
            timestamp_ms: t,
            received_ms: t,
            user: user.into(),
            method: method.into(),
            source: "10.0.0.5".into(),
            detail: String::new(),
            session_id: String::new(),
        }
    }

    #[test]
    fn sign_in_rules_match_at_once() {
        use signin::Kind as K;
        let policy = DetectionPolicy {
            rules: vec![rule(
                serde_json::json!({"id": "root_ssh", "title": "Root over SSH",
                "severity": "high",
                "sign_in": {"kind": ["logon"], "user": ["root"], "method": ["ssh"]}}),
            )],
            ..Default::default()
        };
        policy.validate().unwrap();
        let e = Engine::new(&policy);
        let (hits, pending) = e.sign_in(&sign_in(K::Logon, "ROOT", "ssh", 1));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].key, "rule:root_ssh");
        assert!(hits[0].detail.contains("ROOT"), "{}", hits[0].detail);
        assert!(pending.is_empty());
        for s in [
            sign_in(K::Logon, "alice", "ssh", 1),
            sign_in(K::Logon, "root", "console", 1),
            sign_in(K::LogonFailed, "root", "ssh", 1),
        ] {
            assert!(e.sign_in(&s).0.is_empty(), "{s:?}");
        }
        // Process rules don't match sign-ins, nor sign-in rules processes.
        assert!(keys(&e, &proc("/usr/bin/ssh", &["ssh", "root@x"])).is_empty());
    }

    #[test]
    fn repeated_failures_need_enough_close_together() {
        use signin::Kind as K;
        let e = Engine::new(&DetectionPolicy::default());
        let rule = e
            .rules
            .iter()
            .position(|r| r.key == "rule:failed_sign_ins")
            .unwrap();
        let fail = |t: i64| sign_in(K::LogonFailed, "alice", "ssh", t);
        let (now, pending) = e.sign_in(&fail(0));
        assert!(now.is_empty());
        assert_eq!(pending, [rule]);
        // A sign-in that worked isn't counted.
        assert!(
            e.sign_in(&sign_in(K::Logon, "alice", "ssh", 0))
                .1
                .is_empty()
        );
        assert_eq!(e.window_ms(rule), Some(10 * 60_000));
        let min = 60_000;
        let rows = |ts: &[i64]| -> Vec<(i64, SignIn)> {
            ts.iter()
                .enumerate()
                .map(|(i, t)| (i as i64 + 1, fail(*t)))
                .collect()
        };
        // Five within ten minutes.
        let five = rows(&[0, 2 * min, 4 * min, 6 * min, 9 * min]);
        let h = e.threshold(rule, &five, 5).unwrap();
        assert_eq!(h.key, "rule:failed_sign_ins");
        assert_eq!(h.severity, "medium");
        assert!(
            h.detail
                .starts_with("5 in 10 minutes: alice via ssh from 10.0.0.5"),
            "{}",
            h.detail
        );
        // Four aren't enough; nor five spread over more than ten minutes.
        assert!(e.threshold(rule, &five[..4], 1).is_none());
        let spread = rows(&[0, 3 * min, 6 * min, 9 * min, 10 * min]);
        assert!(e.threshold(rule, &spread, 1).is_none());
        // An old burst doesn't fire again for an unrelated new failure.
        let mut later = five.clone();
        later.push((6, fail(60 * min)));
        assert!(e.threshold(rule, &later, 6).is_none());
        // ... but does when the new one is part of it, in any order.
        let mut late = rows(&[9 * min, 0, 4 * min, 2 * min]);
        late.push((9, fail(6 * min)));
        assert!(e.threshold(rule, &late, 9).is_some());
        // Other kinds in the window don't count.
        let mut mixed = five[..4].to_vec();
        mixed.push((5, sign_in(K::Logon, "alice", "ssh", 5 * min)));
        assert!(e.threshold(rule, &mixed, 1).is_none());
        // Failed elevation (sudo) counts.
        let mut sudo = five[..4].to_vec();
        sudo.push((5, sign_in(K::ElevationFailed, "bob", "sudo", 5 * min)));
        let h = e.threshold(rule, &sudo, 5).unwrap();
        assert!(
            h.detail.contains("alice, bob") && h.detail.contains("ssh, sudo"),
            "{}",
            h.detail
        );
        // Turned off, it's gone.
        let off = Engine::new(&DetectionPolicy {
            disabled_builtin: vec!["failed_sign_ins".into()],
            ..Default::default()
        });
        assert!(off.sign_in(&fail(0)).1.is_empty());
        // Not a threshold rule: nothing to count.
        assert!(e.threshold(0, &five, 1).is_none());
        assert!(e.window_ms(0).is_none());
        assert!(e.threshold(10_000, &five, 1).is_none());
    }

    #[test]
    fn sign_in_rules_are_validated() {
        let ok = serde_json::json!({"id": "r", "title": "R", "severity": "low",
            "sign_in": {"kind": ["logon_failed"], "at_least": 3, "within_minutes": 5}});
        rule(ok.clone()).validate().unwrap();
        let with = |k: &str, v: serde_json::Value| {
            let mut b = ok.clone();
            b["sign_in"][k] = v;
            b
        };
        for (bad, why) in [
            (with("at_least", serde_json::json!(1)), "at_least 1"),
            (
                with("at_least", serde_json::json!(MAX_AT_LEAST + 1)),
                "at_least too big",
            ),
            (with("within_minutes", serde_json::json!(0)), "zero window"),
            (
                with("within_minutes", serde_json::json!(MAX_WITHIN_MINUTES + 1)),
                "long window",
            ),
            (
                with("within_minutes", serde_json::Value::Null),
                "count without window",
            ),
            (with("user", serde_json::json!(["a*b"])), "bad pattern"),
            (
                serde_json::json!({"id": "r", "title": "R", "severity": "low", "sign_in": {}}),
                "empty",
            ),
            (
                serde_json::json!({"id": "r", "title": "R", "severity": "low",
                "sign_in": {"method": ["ssh"]}, "process": {"executable": ["x"]}}),
                "two matchers",
            ),
        ] {
            let r: Result<Rule, _> = serde_json::from_value(bad.clone());
            assert!(r.is_err() || r.unwrap().validate().is_err(), "{why}");
        }
        for bad in [
            with("kind", serde_json::json!(["login"])),
            with("extra", serde_json::json!(1)),
        ] {
            assert!(serde_json::from_value::<Rule>(bad).is_err());
        }
        // A window without a count is refused too.
        let mut w = ok.clone();
        w["sign_in"].as_object_mut().unwrap().remove("at_least");
        assert!(rule(w).validate().is_err());
    }
}
