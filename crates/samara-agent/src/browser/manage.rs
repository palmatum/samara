// SPDX-License-Identifier: AGPL-3.0-or-later
//! Browser management: the agent keeps the extension installed in Chrome
//! and Edge through the browsers' own policy, and closes the gaps the
//! extension can't cover.
//!
//! For each browser the organization manages, every minute the service:
//!
//! * force-installs the extension (`ExtensionInstallForcelist`), so a user
//!   can't remove or turn it off;
//! * registers `samara-browser-host` for every user (a machine-wide native
//!   messaging host);
//! * makes the browser ignore per-user hosts
//!   (`NativeMessagingUserLevelHosts`), so a user can't answer for the
//!   agent with a host of their own;
//! * turns off private windows (`IncognitoModeAvailability`, Edge
//!   `InPrivateModeAvailability`) and guest mode
//!   (`BrowserGuestModeEnabled`), where the extension doesn't run.
//!
//! It records what it wrote ([`Ours`]), so turning management off removes
//! only that. Anything it had to put back, or couldn't set, fails the
//! `browser_extension` posture check, which raises an alert ([`Health`]).
//!
//! The setting the service last received is kept ([`Managed`], with
//! [`Ours`] in a [`Record`] only administrators can write), so
//! a restart without the server never removes anything. Until a policy has
//! been received at least once, nothing is touched.
//!
//! The browsers' policy is written through a [`Backend`]: the registry on
//! Windows (`reg.exe`), files in `/Library/Managed Preferences` on macOS
//! (`plutil`). See docs/browser.md and boundary B6.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use samara_proto::v1::{CheckState, ManagedBrowser, Policy, PostureCheck, Severity};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, watch};
use tracing::{info, warn};

#[cfg(any(windows, target_os = "macos"))]
use crate::state::Store;

/// The native messaging host's name, as the extension asks for it.
pub const HOST_NAME: &str = "samara.browser_host";
/// The posture check this module reports.
pub const CHECK_ID: &str = "browser_extension";
const CHECK_TITLE: &str = "Browser extension";
/// How often the policy is checked and put back.
pub const INTERVAL: Duration = Duration::from_secs(60);
/// The server's limit (crates/samara-server/src/browser.rs).
const MAX_UPDATE_URL: usize = 512;
/// Most repairs kept for the next posture report.
const MAX_REPAIRS: usize = 20;
/// Largest policy or manifest file read.
#[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
const MAX_FILE: u64 = 1024 * 1024;
#[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
const TOOL_TIMEOUT: Duration = Duration::from_secs(30);

pub const CHROME_STORE: &str = "https://clients2.google.com/service/update2/crx";
pub const EDGE_STORE: &str = "https://edge.microsoft.com/extensionwebstorebase/v1/crx";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Browser {
    Chrome,
    Edge,
}

impl Browser {
    pub const ALL: [Browser; 2] = [Browser::Chrome, Browser::Edge];

    pub fn name(self) -> &'static str {
        match self {
            Browser::Chrome => "Chrome",
            Browser::Edge => "Edge",
        }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    fn slug(self) -> &'static str {
        match self {
            Browser::Chrome => "chrome",
            Browser::Edge => "edge",
        }
    }

    fn store(self) -> &'static str {
        match self {
            Browser::Chrome => CHROME_STORE,
            Browser::Edge => EDGE_STORE,
        }
    }

    /// The policy values the agent sets while it manages the browser.
    pub fn values(self) -> [(&'static str, Val); 3] {
        let private = match self {
            Browser::Chrome => "IncognitoModeAvailability",
            Browser::Edge => "InPrivateModeAvailability",
        };
        [
            // 1: private windows can't be opened.
            (private, Val::Int(1)),
            ("BrowserGuestModeEnabled", Val::Bool(false)),
            ("NativeMessagingUserLevelHosts", Val::Bool(false)),
        ]
    }

    fn wanted(self, name: &str) -> Option<Val> {
        self.values()
            .into_iter()
            .find_map(|(n, v)| (n == name).then_some(v))
    }
}

/// A policy value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Val {
    Int(u32),
    Bool(bool),
    /// A registry DWORD: Windows keeps booleans and integers alike.
    Dword(u32),
}

impl Val {
    pub fn as_u32(self) -> u32 {
        match self {
            Val::Int(n) | Val::Dword(n) => n,
            Val::Bool(b) => u32::from(b),
        }
    }

    /// Whether a value found in the policy is the one wanted. A plist
    /// keeps the type, so an integer where a boolean belongs doesn't count.
    pub fn matches(self, want: Val) -> bool {
        match self {
            Val::Dword(n) => n == want.as_u32(),
            v => v == want,
        }
    }
}

/// How the browser gets the extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    pub extension_id: String,
    pub update_url: String,
}

impl Target {
    /// Checked again on the agent: the entry goes into the browser's policy
    /// as `ID;URL`, so neither part may carry a separator.
    fn checked(b: Browser, m: &ManagedBrowser) -> Result<Self, String> {
        if !valid_extension_id(&m.extension_id) {
            return Err(format!(
                "{}: the extension ID from the server isn't 32 letters a-p",
                b.name()
            ));
        }
        let update_url = if m.update_url.is_empty() {
            b.store().to_string()
        } else if valid_update_url(&m.update_url) {
            m.update_url.clone()
        } else {
            return Err(format!(
                "{}: the update URL from the server isn't a plain https URL",
                b.name()
            ));
        };
        Ok(Self {
            extension_id: m.extension_id.clone(),
            update_url,
        })
    }

    /// The force-install entry.
    pub fn entry(&self) -> String {
        format!("{};{}", self.extension_id, self.update_url)
    }
}

pub fn valid_extension_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|c| (b'a'..=b'p').contains(&c))
}

fn valid_update_url(s: &str) -> bool {
    if s.len() > MAX_UPDATE_URL
        || s.chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ';' | '"' | '\\'))
    {
        return false;
    }
    url::Url::parse(s).is_ok_and(|u| {
        u.scheme() == "https"
            && u.username().is_empty()
            && u.password().is_none()
            && u.fragment().is_none()
            && u.host_str().is_some_and(|h| !h.is_empty())
    })
}

/// The browser management the service last received.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Managed {
    pub policy_version: u64,
    pub chrome: Option<Target>,
    pub edge: Option<Target>,
    /// Settings from the server the agent refused, reported as problems.
    /// A refused browser keeps its last good setting rather than being
    /// released ([`Manager::tick`]).
    #[serde(default)]
    pub refused: Vec<Refused>,
}

/// A browser's setting the agent refused, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refused {
    pub browser: Browser,
    pub why: String,
}

impl Managed {
    pub fn from_policy(p: &Policy) -> Self {
        let manage = p.browser.as_ref().and_then(|b| b.manage.as_ref());
        let mut refused = Vec::new();
        let mut pick = |b: Browser, m: Option<&ManagedBrowser>| {
            m.and_then(|m| {
                Target::checked(b, m)
                    .map_err(|why| refused.push(Refused { browser: b, why }))
                    .ok()
            })
        };
        let chrome = pick(Browser::Chrome, manage.and_then(|m| m.chrome.as_ref()));
        let edge = pick(Browser::Edge, manage.and_then(|m| m.edge.as_ref()));
        Self {
            policy_version: p.version,
            chrome,
            edge,
            refused,
        }
    }

    fn target_mut(&mut self, b: Browser) -> &mut Option<Target> {
        match b {
            Browser::Chrome => &mut self.chrome,
            Browser::Edge => &mut self.edge,
        }
    }

    /// This setting, with each refused browser keeping its setting from
    /// `before`: a setting the agent can't take mustn't uninstall the
    /// extension.
    fn keeping(mut self, before: Option<&Managed>) -> Self {
        for r in self.refused.clone() {
            *self.target_mut(r.browser) = before.and_then(|m| m.target(r.browser)).cloned();
        }
        self
    }

    pub fn target(&self, b: Browser) -> Option<&Target> {
        match b {
            Browser::Chrome => self.chrome.as_ref(),
            Browser::Edge => self.edge.as_ref(),
        }
    }

    pub fn is_on(&self) -> bool {
        self.chrome.is_some() || self.edge.is_some()
    }
}

/// What the agent wrote into one browser's policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wrote {
    #[serde(default)]
    pub values: BTreeSet<String>,
    #[serde(default)]
    pub force: BTreeSet<String>,
    /// The host manifest as the agent wrote it.
    #[serde(default)]
    pub host: Option<String>,
}

impl Wrote {
    fn is_empty(&self) -> bool {
        self.values.is_empty() && self.force.is_empty() && self.host.is_none()
    }
}

/// What the agent wrote, per browser.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ours {
    #[serde(default)]
    pub chrome: Wrote,
    #[serde(default)]
    pub edge: Wrote,
}

impl Ours {
    fn get_mut(&mut self, b: Browser) -> &mut Wrote {
        match b {
            Browser::Chrome => &mut self.chrome,
            Browser::Edge => &mut self.edge,
        }
    }
}

/// One browser's policy as found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    pub values: BTreeMap<String, Val>,
    /// The force-install entries, in order.
    pub force: Vec<String>,
    /// The machine-wide host manifest the browser would load, or a
    /// description of a registration that isn't the agent's.
    pub host: Option<String>,
}

/// A change to one browser's policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    Set(String, Val),
    Remove(String),
    AddForce(String),
    RemoveForce(String),
    WriteHost(String),
    RemoveHost,
}

/// The agent's own records: the setting last received, and what it wrote.
/// Kept where only administrators can write (the registry on Windows,
/// where users can create files in the data directory; the root-owned
/// data directory on macOS): a planted record could make the agent install
/// or delete policy that isn't its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Record {
    Managed,
    Ours,
}

impl Record {
    #[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
    fn name(self) -> &'static str {
        match self {
            Record::Managed => "browser-managed",
            Record::Ours => "browser-ours",
        }
    }
}

/// Where the browsers' policy lives.
pub trait Backend {
    fn read(&self, b: Browser) -> impl Future<Output = Result<Found>> + Send;
    fn apply(&self, b: Browser, op: &Op) -> impl Future<Output = Result<()>> + Send;
    /// A record's text, if there is one.
    fn load(&self, r: Record) -> impl Future<Output = Result<Option<String>>> + Send;
    fn save(&self, r: Record, text: &str) -> impl Future<Output = Result<()>> + Send;
}

/// What one round found and did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Some browser is managed.
    pub on: bool,
    /// What had to be put back: something removed or changed it.
    pub repairs: Vec<String>,
    /// What couldn't be read or set.
    pub problems: Vec<String>,
}

/// The host manifest for a browser: the agent's host binary, reachable
/// only from the managed extension.
pub fn host_manifest(binary: &Path, extension_id: &str) -> Result<String> {
    let path = binary
        .to_str()
        .context("the host's path isn't valid Unicode")?;
    let m = serde_json::json!({
        "name": HOST_NAME,
        "description": "Samara agent: URL rules and device compliance for the Samara extension",
        "path": path,
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{extension_id}/")],
    });
    Ok(serde_json::to_string_pretty(&m)? + "\n")
}

/// Bring every browser's policy in line with `managed`. `host` is the
/// host binary, if it's installed.
pub async fn reconcile<B: Backend>(
    backend: &B,
    managed: &Managed,
    host: Option<&Path>,
    ours: &mut Ours,
) -> Outcome {
    let mut out = Outcome {
        on: managed.is_on(),
        repairs: vec![],
        problems: managed.refused.iter().map(|r| r.why.clone()).collect(),
    };
    for b in Browser::ALL {
        let wrote = ours.get_mut(b);
        let target = managed.target(b);
        // Nothing to do and nothing of ours to remove: leave the browser
        // alone without even reading its policy.
        if target.is_none() && wrote.is_empty() {
            continue;
        }
        let found = match backend.read(b).await {
            Ok(f) => f,
            Err(e) => {
                out.problems
                    .push(format!("{}: its policy can't be read: {e:#}", b.name()));
                continue;
            }
        };
        match target {
            Some(t) => enforce(backend, b, t, host, &found, wrote, &mut out).await,
            None => release(backend, b, &found, wrote, &mut out).await,
        }
    }
    out
}

async fn enforce<B: Backend>(
    backend: &B,
    b: Browser,
    t: &Target,
    host: Option<&Path>,
    found: &Found,
    wrote: &mut Wrote,
    out: &mut Outcome,
) {
    let name = b.name();
    for (key, want) in b.values() {
        let have = found.values.get(key);
        if have.is_some_and(|v| v.matches(want)) {
            continue;
        }
        if wrote.values.contains(key) {
            let how = if have.is_some() { "changed" } else { "removed" };
            out.repairs.push(format!("{name}: {key} was {how}"));
        }
        match backend.apply(b, &Op::Set(key.into(), want)).await {
            Ok(()) => {
                wrote.values.insert(key.into());
            }
            Err(e) => out
                .problems
                .push(format!("{name}: {key} can't be set: {e:#}")),
        }
    }

    let entry = t.entry();
    // An entry of ours from an earlier setting (another ID or URL).
    for old in wrote.force.clone() {
        if old == entry {
            continue;
        }
        if found.force.contains(&old)
            && let Err(e) = backend.apply(b, &Op::RemoveForce(old.clone())).await
        {
            out.problems.push(format!(
                "{name}: the earlier extension entry can't be removed: {e:#}"
            ));
            continue;
        }
        wrote.force.remove(&old);
    }
    if !found.force.contains(&entry) {
        if wrote.force.contains(&entry) {
            out.repairs.push(format!(
                "{name}: the extension's install policy was removed"
            ));
        }
        match backend.apply(b, &Op::AddForce(entry.clone())).await {
            Ok(()) => {
                wrote.force.insert(entry);
            }
            Err(e) => out.problems.push(format!(
                "{name}: the extension's install policy can't be set: {e:#}"
            )),
        }
    }

    let Some(binary) = host else {
        out.problems.push(format!(
            "{name}: samara-browser-host isn't installed next to the agent"
        ));
        return;
    };
    let manifest = match host_manifest(binary, &t.extension_id) {
        Ok(m) => m,
        Err(e) => {
            out.problems
                .push(format!("{name}: the host can't be registered: {e:#}"));
            return;
        }
    };
    if found.host.as_deref() != Some(manifest.as_str()) {
        // Not as the agent left it (an earlier manifest of its own, for
        // another extension, is just updated).
        if wrote.host.is_some() && found.host != wrote.host {
            let how = if found.host.is_some() {
                "changed"
            } else {
                "removed"
            };
            out.repairs
                .push(format!("{name}: the agent's host registration was {how}"));
        }
        match backend.apply(b, &Op::WriteHost(manifest.clone())).await {
            Ok(()) => wrote.host = Some(manifest),
            Err(e) => out
                .problems
                .push(format!("{name}: the host can't be registered: {e:#}")),
        }
    }
}

/// Management is off for `b`: remove what the agent wrote and is still
/// as it left it. What someone else changed since is theirs.
async fn release<B: Backend>(
    backend: &B,
    b: Browser,
    found: &Found,
    wrote: &mut Wrote,
    out: &mut Outcome,
) {
    let name = b.name();
    for key in wrote.values.clone() {
        let still_ours = found
            .values
            .get(&key)
            .is_some_and(|v| b.wanted(&key).is_some_and(|w| v.matches(w)));
        if still_ours && let Err(e) = backend.apply(b, &Op::Remove(key.clone())).await {
            out.problems
                .push(format!("{name}: {key} can't be removed: {e:#}"));
            continue;
        }
        wrote.values.remove(&key);
    }
    for entry in wrote.force.clone() {
        if found.force.contains(&entry)
            && let Err(e) = backend.apply(b, &Op::RemoveForce(entry.clone())).await
        {
            out.problems.push(format!(
                "{name}: the extension's install policy can't be removed: {e:#}"
            ));
            continue;
        }
        wrote.force.remove(&entry);
    }
    if wrote.host.is_some() {
        if found.host == wrote.host
            && let Err(e) = backend.apply(b, &Op::RemoveHost).await
        {
            out.problems.push(format!(
                "{name}: the host registration can't be removed: {e:#}"
            ));
            return;
        }
        wrote.host = None;
    }
}

/// The posture check's view of management, shared with the posture
/// scheduler.
#[derive(Clone, Default)]
pub struct Health {
    inner: Arc<Mutex<HealthState>>,
    wake: Arc<Notify>,
}

#[derive(Default)]
struct HealthState {
    on: bool,
    problems: Vec<String>,
    /// Repairs since the last posture report.
    repairs: Vec<String>,
}

impl HealthState {
    fn key(&self) -> (bool, Vec<String>, bool) {
        (self.on, self.problems.clone(), !self.repairs.is_empty())
    }
}

impl Health {
    /// Record a round. Wakes the posture scheduler when the check would
    /// read differently, so a repair is reported (and alerted) at once.
    pub fn update(&self, out: Outcome) {
        let mut s = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let before = s.key();
        s.on = out.on;
        s.problems = out.problems;
        let room = MAX_REPAIRS.saturating_sub(s.repairs.len());
        s.repairs.extend(out.repairs.into_iter().take(room));
        let changed = s.key() != before;
        drop(s);
        if changed {
            self.wake.notify_one();
        }
    }

    /// Resolves when the check has changed since it was last read.
    pub async fn changed(&self) {
        self.wake.notified().await;
    }

    /// The posture check. Repairs are reported once: the next report
    /// passes again unless something else had to be put back.
    pub fn check(&self) -> PostureCheck {
        let mut s = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let repairs = std::mem::take(&mut s.repairs);
        let (state, detail) = if !s.problems.is_empty() {
            (CheckState::Fail, s.problems.join("; "))
        } else if !repairs.is_empty() {
            (
                CheckState::Fail,
                format!("Put back: {}", repairs.join("; ")),
            )
        } else if s.on {
            (
                CheckState::Pass,
                "The extension's install policy, host and private-window settings are in place"
                    .into(),
            )
        } else {
            (
                CheckState::NotApplicable,
                "The organization doesn't manage browsers".into(),
            )
        };
        crate::posture::check(CHECK_ID, CHECK_TITLE, Severity::High, state, &detail)
    }
}

/// The service's side: the setting it has and what it wrote.
pub struct Manager<B> {
    backend: B,
    /// None until a policy has been received, here or before a restart.
    managed: Option<Managed>,
    /// The setting as last received, before refused browsers kept theirs.
    received: Option<Managed>,
    ours: Ours,
    saved_ours: Ours,
}

async fn load_record<B: Backend, T: serde::de::DeserializeOwned>(
    backend: &B,
    r: Record,
) -> Option<T> {
    let text = backend
        .load(r)
        .await
        .map_err(|e| warn!("the {} record can't be read: {e:#}", r.name()))
        .ok()??;
    toml::from_str(&text)
        .map_err(|e| warn!("the {} record can't be parsed: {e}", r.name()))
        .ok()
}

impl<B: Backend> Manager<B> {
    /// Start from the records. One that can't be read counts as missing:
    /// no setting means nothing is touched until a policy arrives; no
    /// record of what was written means nothing is removed.
    pub async fn load(backend: B) -> Self {
        let managed = load_record(&backend, Record::Managed).await;
        let ours: Ours = load_record(&backend, Record::Ours)
            .await
            .unwrap_or_default();
        Self {
            backend,
            managed,
            received: None,
            saved_ours: ours.clone(),
            ours,
        }
    }

    /// One round. `received` is the setting from the last policy, if one
    /// has been received since the service started. Returns None while
    /// there's nothing to go on.
    pub async fn tick(
        &mut self,
        received: Option<Managed>,
        host: Option<&Path>,
    ) -> Option<Outcome> {
        if let Some(m) = received
            && self.received.as_ref() != Some(&m)
        {
            self.received = Some(m.clone());
            let m = m.keeping(self.managed.as_ref());
            if self.managed.as_ref() != Some(&m) {
                match toml::to_string(&m) {
                    Ok(text) => {
                        if let Err(e) = self.backend.save(Record::Managed, &text).await {
                            warn!("could not write the browser management setting: {e:#}");
                        }
                    }
                    Err(e) => warn!("could not write the browser management setting: {e}"),
                }
                self.managed = Some(m);
            }
        }
        let managed = self.managed.as_ref()?;
        let mut out = reconcile(&self.backend, managed, host, &mut self.ours).await;
        if self.ours != self.saved_ours {
            let saved = match toml::to_string(&self.ours) {
                Ok(text) => self.backend.save(Record::Ours, &text).await,
                Err(e) => Err(e.into()),
            };
            match saved {
                Ok(()) => self.saved_ours = self.ours.clone(),
                Err(e) => out.problems.push(format!(
                    "the record of what the agent set can't be written: {e:#}"
                )),
            }
        }
        Some(out)
    }
}

/// The host binary, installed next to the agent.
pub fn host_binary() -> Option<PathBuf> {
    let name = if cfg!(windows) {
        "samara-browser-host.exe"
    } else {
        "samara-browser-host"
    };
    let p = std::env::current_exe().ok()?.with_file_name(name);
    p.is_file().then_some(p)
}

/// The service task: a round every [`INTERVAL`] and whenever a new setting
/// arrives.
pub async fn run<B: Backend>(
    backend: B,
    mut received: watch::Receiver<Option<Managed>>,
    health: Health,
) {
    let mut manager = Manager::load(backend).await;
    let mut last: Option<Outcome> = None;
    loop {
        let incoming = received.borrow_and_update().clone();
        let host = host_binary();
        if let Some(out) = manager.tick(incoming, host.as_deref()).await {
            if last.as_ref() != Some(&out) {
                if !out.repairs.is_empty() || !out.problems.is_empty() {
                    warn!(repairs = ?out.repairs, problems = ?out.problems, "browser policy");
                } else if last.as_ref().is_none_or(|l| l.on != out.on) {
                    info!(on = out.on, "browser policy in place");
                }
                last = Some(out.clone());
            }
            health.update(out);
        }
        tokio::select! {
            _ = tokio::time::sleep(INTERVAL) => {}
            r = received.changed() => if r.is_err() { return },
        }
    }
}

// ---------------------------------------------------------------------
// Parsers, platform-independent so they're tested everywhere.

/// Values from `reg.exe query KEY` output: (name, type, data). Subkey
/// lines are skipped.
pub fn parse_reg(text: &str) -> Vec<(String, String, String)> {
    text.lines()
        .filter(|l| l.starts_with("    "))
        .filter_map(|l| {
            let t = l.trim_start_matches(' ');
            let i = t.find("    REG_")?;
            let name = t[..i].to_string();
            let rest = &t[i + 4..];
            let (ty, data) = match rest.split_once("    ") {
                Some((ty, data)) => (ty, data),
                None => (rest.trim_end(), ""),
            };
            Some((
                name,
                ty.trim_end().to_string(),
                data.trim_end_matches('\r').to_string(),
            ))
        })
        .collect()
}

/// A browser's policy from its plist (as `plutil -convert xml1` prints
/// it): integer and boolean values at the top, and the force-install
/// entries.
pub fn parse_plist(xml: &str) -> Result<(BTreeMap<String, Val>, Vec<String>)> {
    let start = xml.find("<plist").context("not a property list")?;
    let opts = roxmltree::ParsingOptions {
        allow_dtd: false,
        nodes_limit: 100_000,
        ..Default::default()
    };
    let doc = roxmltree::Document::parse_with_options(&xml[start..], opts)
        .context("parsing the property list")?;
    let mut values = BTreeMap::new();
    let mut force = Vec::new();
    let Some(dict) = doc
        .root_element()
        .children()
        .find(|n| n.is_element())
        .filter(|n| n.has_tag_name("dict"))
    else {
        return Ok((values, force));
    };
    let mut items = dict.children().filter(|n| n.is_element());
    while let Some(k) = items.next() {
        if !k.has_tag_name("key") {
            continue;
        }
        let Some(v) = items.next() else { break };
        let key = k.text().unwrap_or_default().to_string();
        match v.tag_name().name() {
            "integer" => {
                if let Some(n) = v.text().and_then(|t| t.trim().parse::<u32>().ok()) {
                    values.insert(key, Val::Int(n));
                }
            }
            "true" => {
                values.insert(key, Val::Bool(true));
            }
            "false" => {
                values.insert(key, Val::Bool(false));
            }
            "array" if key == "ExtensionInstallForcelist" => {
                force = v
                    .children()
                    .filter(|n| n.has_tag_name("string"))
                    .map(|n| n.text().unwrap_or_default().to_string())
                    .collect();
            }
            _ => {}
        }
    }
    Ok((values, force))
}

#[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
fn read_capped(path: &Path) -> Result<Option<String>> {
    use std::io::Read;
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let mut s = String::new();
    f.take(MAX_FILE + 1)
        .read_to_string(&mut s)
        .with_context(|| format!("reading {}", path.display()))?;
    anyhow::ensure!(
        s.len() as u64 <= MAX_FILE,
        "{} is too large",
        path.display()
    );
    Ok(Some(s))
}

// ---------------------------------------------------------------------
// Windows: the registry, through reg.exe.

/// The browsers' policy in the registry. `root` is `HKLM\SOFTWARE` in
/// service; tests use a scratch key under HKCU.
#[cfg(windows)]
pub struct Registry {
    pub root: String,
    pub store: Store,
}

/// A registry view. Chrome looks for native hosts in the 32-bit view
/// first, so the host is registered in both.
#[cfg(windows)]
#[derive(Clone, Copy)]
enum View {
    Bit64,
    Bit32,
}

#[cfg(windows)]
impl Registry {
    pub fn system(store: Store) -> Self {
        Self {
            root: r"HKLM\SOFTWARE".into(),
            store,
        }
    }

    fn vendor(b: Browser) -> &'static str {
        match b {
            Browser::Chrome => r"Google\Chrome",
            Browser::Edge => r"Microsoft\Edge",
        }
    }

    fn policy_key(&self, b: Browser) -> String {
        format!(r"{}\Policies\{}", self.root, Self::vendor(b))
    }

    fn force_key(&self, b: Browser) -> String {
        format!(r"{}\ExtensionInstallForcelist", self.policy_key(b))
    }

    fn host_key(&self, b: Browser) -> String {
        format!(
            r"{}\{}\NativeMessagingHosts\{HOST_NAME}",
            self.root,
            Self::vendor(b)
        )
    }

    /// The agent's records: under HKLM only administrators can write
    /// them, unlike files in the data directory.
    fn record_key(&self) -> String {
        format!(r"{}\Samara\Browser", self.root)
    }

    fn manifest_name(b: Browser) -> String {
        format!("{}-host.json", b.slug())
    }

    async fn reg_in(&self, view: View, args: &[&str]) -> Result<crate::posture::exec::Output> {
        let exe = crate::posture::exec::windows_root().join(r"System32\reg.exe");
        let mut all = args.to_vec();
        all.push(match view {
            View::Bit64 => "/reg:64",
            View::Bit32 => "/reg:32",
        });
        crate::posture::exec::run(&exe, &all, TOOL_TIMEOUT).await
    }

    async fn reg(&self, args: &[&str]) -> Result<crate::posture::exec::Output> {
        self.reg_in(View::Bit64, args).await
    }

    async fn reg_ok_in(&self, view: View, args: &[&str]) -> Result<()> {
        let o = self.reg_in(view, args).await?;
        anyhow::ensure!(
            o.success,
            "reg.exe {} failed: {}",
            args.first().copied().unwrap_or_default(),
            samara_common::display_safe(o.stderr.trim(), 200)
        );
        Ok(())
    }

    async fn reg_ok(&self, args: &[&str]) -> Result<()> {
        self.reg_ok_in(View::Bit64, args).await
    }

    /// A key's values. A key that can't be queried counts as empty: a
    /// write to it then fails and is reported, and nothing is removed on
    /// the strength of it (only forgotten, which leaves policy in place).
    async fn values(&self, key: &str) -> Result<Vec<(String, String, String)>> {
        let o = self.reg(&["query", key]).await?;
        Ok(if o.success {
            parse_reg(&o.stdout)
        } else {
            vec![]
        })
    }

    async fn force_entries(&self, b: Browser) -> Result<Vec<(String, String)>> {
        let mut v: Vec<(String, String)> = self
            .values(&self.force_key(b))
            .await?
            .into_iter()
            .filter(|(_, ty, _)| ty == "REG_SZ")
            .map(|(n, _, d)| (n, d))
            .collect();
        v.sort_by_key(|(n, _)| n.parse::<u64>().unwrap_or(u64::MAX));
        Ok(v)
    }

    /// Where a view's host key points, if anywhere.
    async fn host_path(&self, view: View, b: Browser) -> Result<Option<String>> {
        let o = self
            .reg_in(view, &["query", &self.host_key(b), "/ve"])
            .await?;
        Ok(if o.success {
            parse_reg(&o.stdout).into_iter().next().map(|(_, _, p)| p)
        } else {
            None
        })
    }
}

#[cfg(windows)]
impl Backend for Registry {
    async fn read(&self, b: Browser) -> Result<Found> {
        let mut found = Found::default();
        for (name, ty, data) in self.values(&self.policy_key(b)).await? {
            if ty == "REG_DWORD"
                && let Ok(n) = u32::from_str_radix(data.trim().trim_start_matches("0x"), 16)
            {
                found.values.insert(name, Val::Dword(n));
            }
        }
        found.force = self
            .force_entries(b)
            .await?
            .into_iter()
            .map(|(_, d)| d)
            .collect();
        // The agent's manifest only if both views point at it; otherwise
        // what's there instead, which differs from the manifest and is
        // put back.
        let ours = self.store.path(&Self::manifest_name(b));
        let p64 = self.host_path(View::Bit64, b).await?;
        let p32 = self.host_path(View::Bit32, b).await?;
        found.host = match (p64, p32) {
            (None, None) => None,
            (Some(a), Some(c)) if Path::new(&a) == ours && Path::new(&c) == ours => {
                read_capped(&ours)?
            }
            (a, c) => Some(format!(
                "registered at {} (64-bit) and {} (32-bit)",
                a.as_deref().unwrap_or("nothing"),
                c.as_deref().unwrap_or("nothing")
            )),
        };
        Ok(found)
    }

    async fn apply(&self, b: Browser, op: &Op) -> Result<()> {
        match op {
            Op::Set(name, v) => {
                let n = v.as_u32().to_string();
                self.reg_ok(&[
                    "add",
                    &self.policy_key(b),
                    "/v",
                    name,
                    "/t",
                    "REG_DWORD",
                    "/d",
                    &n,
                    "/f",
                ])
                .await
            }
            Op::Remove(name) => {
                let key = self.policy_key(b);
                if self
                    .reg_ok(&["delete", &key, "/v", name, "/f"])
                    .await
                    .is_err()
                {
                    // Already gone is fine.
                    let left = self.values(&key).await?;
                    anyhow::ensure!(
                        !left.iter().any(|(n, _, _)| n == name),
                        "{name} can't be deleted"
                    );
                }
                Ok(())
            }
            Op::AddForce(entry) => {
                // Every name is taken, whatever its type.
                let taken: BTreeSet<String> = self
                    .values(&self.force_key(b))
                    .await?
                    .into_iter()
                    .map(|(n, _, _)| n)
                    .collect();
                let free = (1u32..)
                    .map(|i| i.to_string())
                    .find(|n| !taken.contains(n))
                    .expect("a free number");
                // No /f: if the value exists after all (the query failed),
                // reg.exe refuses rather than overwrite it.
                self.reg_ok(&[
                    "add",
                    &self.force_key(b),
                    "/v",
                    &free,
                    "/t",
                    "REG_SZ",
                    "/d",
                    entry,
                ])
                .await
            }
            Op::RemoveForce(entry) => {
                let key = self.force_key(b);
                for (name, data) in self.force_entries(b).await? {
                    if data == *entry {
                        self.reg_ok(&["delete", &key, "/v", &name, "/f"]).await?;
                    }
                }
                Ok(())
            }
            Op::WriteHost(manifest) => {
                let name = Self::manifest_name(b);
                self.store.write_file(&name, manifest)?;
                let path = self.store.path(&name);
                let path = path.to_str().context("data directory path")?;
                for view in [View::Bit64, View::Bit32] {
                    self.reg_ok_in(
                        view,
                        &[
                            "add",
                            &self.host_key(b),
                            "/ve",
                            "/t",
                            "REG_SZ",
                            "/d",
                            path,
                            "/f",
                        ],
                    )
                    .await?;
                }
                Ok(())
            }
            Op::RemoveHost => {
                let key = self.host_key(b);
                for view in [View::Bit64, View::Bit32] {
                    if self.reg_ok_in(view, &["delete", &key, "/f"]).await.is_err() {
                        let o = self.reg_in(view, &["query", &key]).await?;
                        anyhow::ensure!(!o.success, "the host's key can't be deleted");
                    }
                }
                let file = self.store.path(&Self::manifest_name(b));
                match std::fs::remove_file(&file) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e).with_context(|| format!("removing {}", file.display())),
                }
            }
        }
    }

    async fn load(&self, r: Record) -> Result<Option<String>> {
        let o = self
            .reg(&["query", &self.record_key(), "/v", r.name()])
            .await?;
        if !o.success {
            return Ok(None);
        }
        let Some((_, _, data)) = parse_reg(&o.stdout).into_iter().next() else {
            return Ok(None);
        };
        let bytes = hex::decode(data.trim()).context("the record isn't hex")?;
        Ok(Some(
            String::from_utf8(bytes).context("the record isn't text")?,
        ))
    }

    async fn save(&self, r: Record, text: &str) -> Result<()> {
        // Hex: one line, no characters the command line could mangle.
        let data = hex::encode(text);
        self.reg_ok(&[
            "add",
            &self.record_key(),
            "/v",
            r.name(),
            "/t",
            "REG_SZ",
            "/d",
            &data,
            "/f",
        ])
        .await
    }
}

// ---------------------------------------------------------------------
// macOS: managed preferences, written as files.
//
// `defaults write` to /Library/Managed Preferences doesn't take (cfprefsd
// keeps it out of the managed domain), but a root-owned plist written
// there is read as managed. Files are edited with plutil, which keeps
// whatever else is in them.

/// The browsers' managed preferences and host manifests. In service,
/// `prefs` is `/Library/Managed Preferences` and `library` is `/Library`;
/// tests use a scratch directory.
#[cfg(target_os = "macos")]
pub struct ManagedPrefs {
    pub prefs: PathBuf,
    pub library: PathBuf,
    /// The agent's records, in its root-owned data directory.
    pub store: Store,
}

#[cfg(target_os = "macos")]
impl ManagedPrefs {
    pub fn system(store: Store) -> Self {
        Self {
            prefs: "/Library/Managed Preferences".into(),
            library: "/Library".into(),
            store,
        }
    }

    /// The plist's path, once it and the directories down to it are safe
    /// to write as root.
    fn plist_checked(&self, b: Browser) -> Result<PathBuf> {
        let p = self.plist(b);
        safe_path(&self.prefs, &p)?;
        Ok(p)
    }

    fn plist(&self, b: Browser) -> PathBuf {
        self.prefs.join(match b {
            Browser::Chrome => "com.google.Chrome.plist",
            Browser::Edge => "com.microsoft.Edge.plist",
        })
    }

    fn manifest(&self, b: Browser) -> PathBuf {
        self.library
            .join(match b {
                Browser::Chrome => "Google/Chrome/NativeMessagingHosts",
                Browser::Edge => "Microsoft/Edge/NativeMessagingHosts",
            })
            .join(format!("{HOST_NAME}.json"))
    }

    async fn plutil(&self, args: &[&str]) -> Result<()> {
        let o = crate::posture::exec::run(Path::new("/usr/bin/plutil"), args, TOOL_TIMEOUT).await?;
        anyhow::ensure!(
            o.success,
            "plutil {} failed: {}",
            args.first().copied().unwrap_or_default(),
            samara_common::display_safe(o.stdout.trim(), 200)
        );
        Ok(())
    }

    /// The plist, created empty if it isn't there. Kept root-owned and
    /// 0644: the browser reads it as every user.
    fn ensure_plist(&self, b: Browser) -> Result<PathBuf> {
        let p = self.plist_checked(b)?;
        if std::fs::symlink_metadata(&p).is_err() {
            make_dir(&self.prefs)?;
            safe_path(&self.prefs, &p)?;
            crate::state::write_public(
                &p,
                br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict/>
</plist>
"#,
            )?;
        }
        Ok(p)
    }

    async fn read_plist(&self, b: Browser) -> Result<(BTreeMap<String, Val>, Vec<String>)> {
        let p = self.plist_checked(b)?;
        if std::fs::symlink_metadata(&p).is_err() {
            return Ok(Default::default());
        }
        let path = p.to_str().context("policy path")?;
        let o = crate::posture::exec::run(
            Path::new("/usr/bin/plutil"),
            &["-convert", "xml1", "-o", "-", path],
            TOOL_TIMEOUT,
        )
        .await?;
        anyhow::ensure!(o.success, "plutil can't read {path}");
        parse_plist(&o.stdout)
    }

    async fn set_force(&self, b: Browser, list: &[String]) -> Result<()> {
        let p = self.ensure_plist(b)?;
        let path = p.to_str().context("policy path")?;
        if list.is_empty() {
            self.plutil(&["-remove", "ExtensionInstallForcelist", path])
                .await?;
        } else {
            let json = serde_json::to_string(list)?;
            self.plutil(&[
                "-replace",
                "ExtensionInstallForcelist",
                "-json",
                &json,
                path,
            ])
            .await?;
        }
        fix_mode(&p)
    }
}

/// Refuse to write `path` as root unless `base`, every directory below it
/// on the way, and the file itself (if there) are real (not symlinks), are
/// owned by root or `base`'s owner, and aren't world-writable (or
/// group-writable, except by wheel or admin). Otherwise a
/// user who could create `/Library/Google` (say) could point the agent's
/// writes at a file of their choosing.
#[cfg(target_os = "macos")]
fn safe_path(base: &Path, path: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let rel = path
        .strip_prefix(base)
        .with_context(|| format!("{} isn't under {}", path.display(), base.display()))?;
    let owner = match std::fs::symlink_metadata(base) {
        Ok(m) => m.uid(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("checking {}", base.display())),
    };
    let mut cur = base.to_path_buf();
    let mut parts = rel.components();
    loop {
        let m = match std::fs::symlink_metadata(&cur) {
            Ok(m) => m,
            // Nothing below is there either; it's created by the agent.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e).with_context(|| format!("checking {}", cur.display())),
        };
        anyhow::ensure!(
            !m.file_type().is_symlink(),
            "{} is a symlink",
            cur.display()
        );
        anyhow::ensure!(
            m.uid() == 0 || m.uid() == owner,
            "{} isn't owned by root",
            cur.display()
        );
        anyhow::ensure!(
            m.permissions().mode() & 0o002 == 0,
            "{} is writable by everyone",
            cur.display()
        );
        // Group-writable only for wheel or admin, who are root already.
        anyhow::ensure!(
            m.permissions().mode() & 0o020 == 0 || matches!(m.gid(), 0 | 80),
            "{} is writable by its group",
            cur.display()
        );
        match parts.next() {
            Some(c) => cur.push(c),
            None => return Ok(()),
        }
    }
}

#[cfg(target_os = "macos")]
fn make_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if !dir.exists() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn fix_mode(p: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644))
        .with_context(|| format!("setting the mode of {}", p.display()))
}

#[cfg(target_os = "macos")]
impl Backend for ManagedPrefs {
    async fn read(&self, b: Browser) -> Result<Found> {
        let (values, force) = self.read_plist(b).await?;
        Ok(Found {
            values,
            force,
            host: read_capped(&self.manifest(b))?,
        })
    }

    async fn apply(&self, b: Browser, op: &Op) -> Result<()> {
        match op {
            Op::Set(name, v) => {
                let p = self.ensure_plist(b)?;
                let path = p.to_str().context("policy path")?;
                let n;
                let (ty, val) = match v {
                    Val::Bool(true) => ("-bool", "YES"),
                    Val::Bool(false) => ("-bool", "NO"),
                    Val::Int(i) | Val::Dword(i) => {
                        n = i.to_string();
                        ("-integer", n.as_str())
                    }
                };
                self.plutil(&["-replace", name, ty, val, path]).await?;
                fix_mode(&p)
            }
            Op::Remove(name) => {
                let p = self.plist_checked(b)?;
                let path = p.to_str().context("policy path")?;
                if self.plutil(&["-remove", name, path]).await.is_err() {
                    let (values, _) = self.read_plist(b).await?;
                    anyhow::ensure!(!values.contains_key(name), "{name} can't be removed");
                }
                Ok(())
            }
            Op::AddForce(entry) => {
                let (_, mut list) = self.read_plist(b).await?;
                if !list.contains(entry) {
                    list.push(entry.clone());
                }
                self.set_force(b, &list).await
            }
            Op::RemoveForce(entry) => {
                let (_, mut list) = self.read_plist(b).await?;
                list.retain(|e| e != entry);
                self.set_force(b, &list).await
            }
            Op::WriteHost(manifest) => {
                let p = self.manifest(b);
                safe_path(&self.library, &p)?;
                if let Some(dir) = p.parent() {
                    make_dir(dir)?;
                }
                safe_path(&self.library, &p)?;
                crate::state::write_public(&p, manifest.as_bytes())
            }
            Op::RemoveHost => {
                let p = self.manifest(b);
                safe_path(&self.library, &p)?;
                match std::fs::remove_file(&p) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e).with_context(|| format!("removing {}", p.display())),
                }
            }
        }
    }

    async fn load(&self, r: Record) -> Result<Option<String>> {
        read_capped(&self.store.path(&format!("{}.toml", r.name())))
    }

    async fn save(&self, r: Record, text: &str) -> Result<()> {
        self.store.write_file(&format!("{}.toml", r.name()), text)
    }
}

#[cfg(test)]
mod tests;
