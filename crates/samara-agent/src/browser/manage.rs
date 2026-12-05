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
//! The setting the service last received is kept on disk ([`Managed`]), so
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
    #[serde(default)]
    pub invalid: Vec<String>,
}

impl Managed {
    pub fn from_policy(p: &Policy) -> Self {
        let manage = p.browser.as_ref().and_then(|b| b.manage.as_ref());
        let mut invalid = Vec::new();
        let mut pick = |b: Browser, m: Option<&ManagedBrowser>| {
            m.and_then(|m| Target::checked(b, m).map_err(|e| invalid.push(e)).ok())
        };
        let chrome = pick(Browser::Chrome, manage.and_then(|m| m.chrome.as_ref()));
        let edge = pick(Browser::Edge, manage.and_then(|m| m.edge.as_ref()));
        Self {
            policy_version: p.version,
            chrome,
            edge,
            invalid,
        }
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

/// Where the browsers' policy lives.
pub trait Backend {
    fn read(&self, b: Browser) -> impl Future<Output = Result<Found>> + Send;
    fn apply(&self, b: Browser, op: &Op) -> impl Future<Output = Result<()>> + Send;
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
        problems: managed.invalid.clone(),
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
    store: Store,
    /// None until a policy has been received, here or before a restart.
    managed: Option<Managed>,
    ours: Ours,
    saved_ours: Ours,
}

impl<B: Backend> Manager<B> {
    pub fn new(backend: B, store: Store) -> Self {
        let managed = store.browser_managed().unwrap_or_else(|e| {
            warn!("the browser management setting can't be read: {e:#}");
            None
        });
        let ours = store.browser_ours().unwrap_or_else(|e| {
            warn!("the record of the agent's browser policy can't be read: {e:#}");
            None
        });
        let ours = ours.unwrap_or_default();
        Self {
            backend,
            store,
            managed,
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
            && self.managed.as_ref() != Some(&m)
        {
            if let Err(e) = self.store.save_browser_managed(&m) {
                warn!("could not write the browser management setting: {e:#}");
            }
            self.managed = Some(m);
        }
        let managed = self.managed.as_ref()?;
        let mut out = reconcile(&self.backend, managed, host, &mut self.ours).await;
        if self.ours != self.saved_ours {
            match self.store.save_browser_ours(&self.ours) {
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
    store: Store,
    mut received: watch::Receiver<Option<Managed>>,
    health: Health,
) {
    let mut manager = Manager::new(backend, store);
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

    fn manifest_name(b: Browser) -> String {
        format!("{}-host.json", b.slug())
    }

    async fn reg(&self, args: &[&str]) -> Result<crate::posture::exec::Output> {
        let exe = crate::posture::exec::windows_root().join(r"System32\reg.exe");
        let mut all = args.to_vec();
        all.push("/reg:64");
        crate::posture::exec::run(&exe, &all, TOOL_TIMEOUT).await
    }

    async fn reg_ok(&self, args: &[&str]) -> Result<()> {
        let o = self.reg(args).await?;
        anyhow::ensure!(
            o.success,
            "reg.exe {} failed: {}",
            args.first().copied().unwrap_or_default(),
            samara_common::display_safe(o.stderr.trim(), 200)
        );
        Ok(())
    }

    /// A key's values. A key that can't be queried counts as empty: a
    /// write to it then fails and is reported.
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
        let o = self.reg(&["query", &self.host_key(b), "/ve"]).await?;
        if o.success
            && let Some((_, _, path)) = parse_reg(&o.stdout).into_iter().next()
        {
            let ours = self.store.path(&Self::manifest_name(b));
            found.host = if Path::new(&path) == ours {
                read_capped(&ours)?
            } else {
                Some(format!("registered at {path}"))
            };
        }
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
                let taken: BTreeSet<String> = self
                    .force_entries(b)
                    .await?
                    .into_iter()
                    .map(|(n, _)| n)
                    .collect();
                let free = (1u32..)
                    .map(|i| i.to_string())
                    .find(|n| !taken.contains(n))
                    .expect("a free number");
                self.reg_ok(&[
                    "add",
                    &self.force_key(b),
                    "/v",
                    &free,
                    "/t",
                    "REG_SZ",
                    "/d",
                    entry,
                    "/f",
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
                self.reg_ok(&[
                    "add",
                    &self.host_key(b),
                    "/ve",
                    "/t",
                    "REG_SZ",
                    "/d",
                    path,
                    "/f",
                ])
                .await
            }
            Op::RemoveHost => {
                let key = self.host_key(b);
                if self.reg_ok(&["delete", &key, "/f"]).await.is_err() {
                    let o = self.reg(&["query", &key]).await?;
                    anyhow::ensure!(!o.success, "the host's key can't be deleted");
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
}

#[cfg(target_os = "macos")]
impl ManagedPrefs {
    pub fn system() -> Self {
        Self {
            prefs: "/Library/Managed Preferences".into(),
            library: "/Library".into(),
        }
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
        let p = self.plist(b);
        if !p.exists() {
            make_dir(&self.prefs)?;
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
        let p = self.plist(b);
        if !p.exists() {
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
                let p = self.plist(b);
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
                if let Some(dir) = p.parent() {
                    make_dir(dir)?;
                }
                crate::state::write_public(&p, manifest.as_bytes())
            }
            Op::RemoveHost => {
                let p = self.manifest(b);
                match std::fs::remove_file(&p) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e).with_context(|| format!("removing {}", p.display())),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
