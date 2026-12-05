// SPDX-License-Identifier: AGPL-3.0-or-later
//! What the browser extension learns from the agent: the organization's URL
//! rules and whether the device is compliant.
//!
//! The service writes the rules to a state file next to the status files
//! ([`BrowserRules`]). The extension asks `samara-browser-host`, which the
//! browser starts as the signed-in user through native messaging, and
//! which answers from those files ([`serve`]). The page never takes part.
//!
//! Compliance fails closed: the device counts as compliant only when the
//! files come from the service, the server's last verdict was compliant,
//! and the agent is in sync. Anything else (not enrolled, files that
//! aren't the service's, an old verdict, a check that couldn't run) blocks
//! the rules that apply while the device isn't compliant. See
//! docs/browser.md and boundary B6 in docs/security/boundaries.md.

pub mod inbox;
pub mod manage;

use std::io::{Read, Write};

use anyhow::{Context, Result};
use samara_common::display_safe;
use samara_proto::v1::Policy;
use samara_proto::v1::url_rule::{Match, When};
use serde::{Deserialize, Serialize};

use crate::state::Store;

/// The server's limits (crates/samara-server/src/browser.rs). The agent
/// checks again: what it passes on is read by every user's browser.
pub const MAX_URL_RULES: usize = 500;
pub const MAX_PATTERN: usize = 1000;
pub const MAX_MESSAGE: usize = 500;
const MAX_NAME: usize = 100;
const MAX_ID: usize = 64;

/// Largest request the host reads: an upload or paste of up to
/// [`inbox::MAX_DATA`] bytes, in base64, and its details.
pub const MAX_REQUEST: u32 = (inbox::MAX_DATA as u32 / 3 + 1) * 4 + 16 * 1024;
/// Largest reply the host writes. The browser refuses more than 1 MiB from
/// a host; rules are sent in pages under this.
pub const MAX_REPLY: usize = 512 * 1024;
/// Most failing checks listed on the block page.
const MAX_FAILING: usize = 32;

/// The organization's URL rules, as the service last received them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserRules {
    pub policy_version: u64,
    #[serde(default)]
    pub url_rules: Vec<UrlRule>,
    /// The browser DLP channels a rule looks at ([`inbox::CHANNELS`]): the
    /// extension sends content only for these.
    #[serde(default)]
    pub dlp_channels: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlRule {
    pub id: String,
    pub name: String,
    /// domain, prefix or regex
    #[serde(rename = "match")]
    pub kind: String,
    pub pattern: String,
    /// always or not_compliant
    pub when: String,
    #[serde(default)]
    pub message: String,
}

impl BrowserRules {
    /// The rules in a policy. A rule whose match kind the agent doesn't
    /// know, or whose pattern is over the limit, is left out rather than
    /// guessed at; one with an unknown condition always blocks. Names and
    /// messages are made safe to show.
    pub fn from_policy(p: &Policy) -> Self {
        let rules = p.browser.as_ref().map_or(&[][..], |b| &b.url_rules[..]);
        let url_rules = rules
            .iter()
            .filter_map(|r| {
                let kind = match r.r#match() {
                    Match::Domain => "domain",
                    Match::Prefix => "prefix",
                    Match::Regex => "regex",
                    // A kind from a newer server: what it would match
                    // can't be guessed.
                    Match::Unspecified => {
                        tracing::warn!(rule = %display_safe(&r.id, MAX_ID), "URL rule of an unknown kind left out");
                        return None;
                    }
                };
                // A condition from a newer server blocks always: failing
                // closed.
                let when = match r.when() {
                    When::NotCompliant => "not_compliant",
                    When::Always | When::Unspecified => "always",
                };
                if r.pattern.is_empty()
                    || r.pattern.len() > MAX_PATTERN
                    || r.pattern.chars().any(char::is_control)
                {
                    return None;
                }
                Some(UrlRule {
                    id: display_safe(&r.id, MAX_ID),
                    name: display_safe(&r.name, MAX_NAME),
                    kind: kind.into(),
                    pattern: r.pattern.clone(),
                    when: when.into(),
                    message: display_safe(&r.message, MAX_MESSAGE),
                })
            })
            .take(MAX_URL_RULES)
            .collect();
        let covered = crate::dlp::Scanner::new(p);
        let dlp_channels = inbox::CHANNELS
            .iter()
            .filter(|c| covered.covers(c))
            .map(|c| c.to_string())
            .collect();
        Self {
            policy_version: p.version,
            url_rules,
            dlp_channels,
        }
    }
}

/// A request from the extension.
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    /// Whether the device is compliant, and if not, why.
    State {},
    /// Rules from index `from`, as many as fit in one reply.
    Rules {
        #[serde(default)]
        from: usize,
    },
    /// Content uploaded or pasted, for the service to scan.
    Scan {
        channel: String,
        url: String,
        #[serde(default)]
        name: String,
        /// Size of the whole; `data` may be the first part.
        size: u64,
        /// Base64.
        data: String,
    },
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Reply {
    State(DeviceState),
    Rules {
        policy_version: u64,
        from: usize,
        url_rules: Vec<UrlRule>,
        /// Where the next page starts, if there is one.
        next: Option<usize>,
    },
    /// Whether the service took it: `taken`, `not_covered` or
    /// `unavailable`. Never whether anything matched.
    Scan {
        scan: &'static str,
    },
    Error {
        error: String,
    },
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct DeviceState {
    /// True only when the agent is enrolled, in sync, and the server's
    /// verdict is compliant.
    pub compliant: bool,
    /// Why not, in a sentence for the block page.
    pub reason: Option<String>,
    /// The checks the server counts against the device: title and how to
    /// fix it.
    pub failing: Vec<FailingCheck>,
    /// The policy the rules file is from, so the extension knows when to
    /// fetch the rules again.
    pub policy_version: u64,
    /// The DLP channels to send content for.
    pub dlp_channels: Vec<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct FailingCheck {
    pub title: String,
    pub detail: String,
}

/// The device's state as the extension sees it. Fails closed.
pub fn device_state(store: &Store, owner: u32, now: i64) -> DeviceState {
    let not = |reason: String| DeviceState {
        compliant: false,
        reason: Some(reason),
        failing: vec![],
        policy_version: 0,
        dlp_channels: vec![],
    };
    match store.check_display_source(owner) {
        Ok(true) => {}
        Ok(false) => return not("The Samara agent isn't installed on this device.".into()),
        Err(e) => {
            return not(display_safe(
                &format!("The Samara agent's state can't be trusted: {e:#}"),
                300,
            ));
        }
    }
    let read = || -> Result<_> {
        Ok((
            store.enrollment()?,
            store.status()?,
            crate::status::readout(store, now)?,
            store.browser_rules()?.unwrap_or_default(),
        ))
    };
    let (enrollment, status, readout, rules) = match read() {
        Ok(r) => r,
        Err(e) => {
            return not(display_safe(
                &format!("The Samara agent's state can't be read: {e:#}"),
                300,
            ));
        }
    };
    if enrollment.is_none() {
        return not("This device isn't enrolled with Samara.".into());
    }
    let failing = readout
        .checks
        .into_iter()
        .filter(|c| c.state == "FAIL")
        .take(MAX_FAILING)
        .map(|c| FailingCheck {
            title: c.title,
            detail: c.detail,
        })
        .collect();
    let verdict = status.compliance.as_ref().map(|c| c.state.as_str());
    let reason = if crate::status::sync_state(&status, now) != "In sync" {
        Some("The Samara agent hasn't been in touch with its server recently, so this device's compliance isn't known.".to_string())
    } else {
        match verdict {
            Some("compliant") => None,
            Some("noncompliant") => {
                Some("This device doesn't meet the organization's requirements.".into())
            }
            Some("unknown") => Some("Some of this device's checks couldn't be completed.".into()),
            Some("stale") => Some("The server hasn't had a recent report from this device.".into()),
            _ => Some("This device's compliance hasn't been evaluated yet.".into()),
        }
    };
    DeviceState {
        compliant: reason.is_none(),
        reason,
        failing,
        policy_version: rules.policy_version,
        dlp_channels: rules
            .dlp_channels
            .into_iter()
            .filter(|c| inbox::CHANNELS.contains(&c.as_str()))
            .collect(),
    }
}

/// Rules from `from`, as many as fit in [`MAX_REPLY`].
fn rules_page(store: &Store, owner: u32, from: usize) -> Reply {
    let rules = match store.check_display_source(owner) {
        Ok(true) => store.browser_rules(),
        Ok(false) => Ok(None),
        Err(e) => Err(e),
    };
    let rules = match rules {
        Ok(r) => r.unwrap_or_default(),
        Err(e) => {
            return Reply::Error {
                error: display_safe(&format!("The URL rules can't be read: {e:#}"), 300),
            };
        }
    };
    let mut page = Vec::new();
    // Room for the reply's other fields.
    let mut size: usize = 200;
    let mut next = None;
    for (i, r) in rules.url_rules.iter().enumerate().skip(from) {
        let len = serde_json::to_vec(r).map_or(usize::MAX, |v| v.len() + 1);
        if size.saturating_add(len) > MAX_REPLY {
            next = Some(i);
            break;
        }
        size += len;
        page.push(r.clone());
    }
    Reply::Rules {
        policy_version: rules.policy_version,
        from,
        url_rules: page,
        next,
    }
}

/// Hand content to the service, if its files are its own.
#[allow(clippy::too_many_arguments)]
fn scan(
    store: &Store,
    owner: u32,
    submit: &impl Fn(&[u8]) -> Result<inbox::Answer>,
    channel: String,
    url: String,
    name: String,
    size: u64,
    data: &str,
) -> Reply {
    use base64::Engine as _;
    let refused = |why: &str| Reply::Error { error: why.into() };
    let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(data) else {
        return refused("data isn't base64");
    };
    let len = bytes.len() as u64;
    let h = inbox::Header {
        channel,
        url,
        name,
        size: size.max(len),
        len,
    };
    if let Err(why) = inbox::check(&h) {
        return refused(&why);
    }
    let Ok(msg) = inbox::encode(&h, &bytes) else {
        return refused("over the size limit");
    };
    if !matches!(store.check_display_source(owner), Ok(true)) {
        return Reply::Scan {
            scan: "unavailable",
        };
    }
    Reply::Scan {
        scan: match submit(&msg) {
            Ok(inbox::Answer::Taken) => "taken",
            Ok(inbox::Answer::NotCovered) => "not_covered",
            Ok(inbox::Answer::Refused) | Err(_) => "unavailable",
        },
    }
}

/// Answer the extension's requests until the browser closes the pipe.
///
/// Native messaging: each message is a 32-bit length in the machine's byte
/// order, then that many bytes of JSON. A malformed request gets an error
/// reply; a length over [`MAX_REQUEST`] or a cut-off message ends the
/// session, since the stream can't be trusted after it.
pub fn serve(
    store: &Store,
    owner: u32,
    now: impl Fn() -> i64,
    submit: impl Fn(&[u8]) -> Result<inbox::Answer>,
    mut input: impl Read,
    mut output: impl Write,
) -> Result<()> {
    loop {
        let mut len = [0u8; 4];
        match input.read_exact(&mut len) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e).context("reading a request"),
        }
        let len = u32::from_ne_bytes(len);
        if len > MAX_REQUEST {
            anyhow::bail!("request of {len} bytes is over the {MAX_REQUEST}-byte limit");
        }
        let mut body = vec![0u8; len as usize];
        input
            .read_exact(&mut body)
            .context("reading a request body")?;
        let reply = match serde_json::from_slice::<Request>(&body) {
            Ok(Request::State {}) => Reply::State(device_state(store, owner, now())),
            Ok(Request::Rules { from }) => rules_page(store, owner, from),
            Ok(Request::Scan {
                channel,
                url,
                name,
                size,
                data,
            }) => scan(store, owner, &submit, channel, url, name, size, &data),
            Err(_) => Reply::Error {
                error: "unknown request".into(),
            },
        };
        let bytes = serde_json::to_vec(&reply)?;
        anyhow::ensure!(bytes.len() <= MAX_REPLY, "reply over the size limit");
        let n = u32::try_from(bytes.len())?;
        output.write_all(&n.to_ne_bytes())?;
        output.write_all(&bytes)?;
        output.flush()?;
    }
}

#[cfg(test)]
mod tests;
