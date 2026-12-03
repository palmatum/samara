// SPDX-License-Identifier: AGPL-3.0-or-later
//! Alert notifications (boundary B11): every alert that opens or resolves
//! is posted to the destinations in the server's config (`[[notify]]`).
//!
//! Destinations are defined only in the config file, by the server's
//! operator. The admin API can't add or change them, so an organization
//! admin can't point the server at an internal address (no SSRF through
//! the API), and webhook secrets stay in files, out of the database.
//!
//! Delivery reads the alert journal that the store writes in the same
//! transaction as each alert change. Each destination has its own worker
//! and its own cursor (persisted), so it gets every change in order, at
//! least once, across restarts; a slow or dead destination delays only
//! itself. Failures are retried with backoff for up to a day; a destination
//! that rejects a notification outright (4xx other than 408/429) skips it.
//! A new destination starts from the present, not from history.
//!
//! What is sent is endpoint-reported data (hostnames, check titles, process
//! command lines): it is JSON-encoded, and Slack's markup characters are
//! escaped, so it can't inject formatting, mentions or links there.

use std::collections::HashSet;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use hyper::body::Bytes;
use ring::hmac;
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::{error, info, warn};
use url::Url;

use crate::detect::Level;
use crate::http::HttpClient;
use crate::store::{JournalEntry, Store};

const SEND_TIMEOUT: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_secs(1);
const BATCH: usize = 100;
const FIRST_RETRY: Duration = Duration::from_secs(2);
const MAX_RETRY: Duration = Duration::from_secs(300);
/// A notification still failing this long after the alert change is
/// dropped (and logged), so one bad entry can't stall a destination forever.
const GIVE_UP_AFTER_MS: i64 = 24 * 3_600_000;
const MAX_DESTINATIONS: usize = 32;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    /// The alert as JSON, signed with HMAC-SHA256 if a secret is set.
    #[default]
    Json,
    /// A Slack (or compatible) incoming webhook message.
    Slack,
    /// A Splunk HTTP Event Collector event.
    Splunk,
}

/// `[[notify]]` in samara-server.toml.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationConfig {
    /// Lowercase letters, digits, `_` and `-`; unique. Keys the delivery
    /// cursor, so renaming a destination starts it afresh.
    pub name: String,
    /// `https://` (`http://` only to localhost).
    pub url: Option<String>,
    /// The URL from a file (mode 0600 on Unix), for URLs that are
    /// themselves credentials, like Slack's. Exactly one of `url` and
    /// `url_file`.
    pub url_file: Option<PathBuf>,
    #[serde(default)]
    pub format: Format,
    /// HMAC-SHA256 key for the `x-samara-signature` header (json format).
    /// Mode 0600 on Unix.
    pub secret_file: Option<PathBuf>,
    /// Value for the `Authorization` header, e.g. `Splunk <token>`. Mode
    /// 0600 on Unix.
    pub authorization_file: Option<PathBuf>,
    /// Trust only this CA (PEM) for the destination, instead of the public
    /// roots.
    pub ca_file: Option<PathBuf>,
    /// Only alerts at or above this severity.
    #[serde(default = "default_min_severity")]
    pub min_severity: Level,
    /// Only these organizations' alerts (all if absent).
    pub orgs: Option<Vec<String>>,
    /// Also notify when alerts resolve.
    #[serde(default = "default_true")]
    pub resolved: bool,
}

fn default_min_severity() -> Level {
    Level::Medium
}

fn default_true() -> bool {
    true
}

/// A validated destination. `Debug` leaves out the secrets.
pub struct Destination {
    pub name: String,
    url: Url,
    format: Format,
    secret: Option<hmac::Key>,
    authorization: Option<String>,
    client: HttpClient,
    min_severity: Level,
    orgs: Option<HashSet<String>>,
    resolved: bool,
}

impl fmt::Debug for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Destination")
            .field("name", &self.name)
            .field("url", &self.url.origin().ascii_serialization())
            .field("format", &self.format)
            .field("signed", &self.secret.is_some())
            .field(
                "authorization",
                &self.authorization.as_ref().map(|_| "<redacted>"),
            )
            .finish_non_exhaustive()
    }
}

fn valid_name(n: &str) -> bool {
    (1..=64).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// A secret from a file only its owner can read; surrounding whitespace
/// is trimmed.
fn read_secret(path: &std::path::Path, what: &str) -> Result<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(path).with_context(|| format!("{what} {}", path.display()))?;
        ensure!(
            m.mode() & 0o077 == 0,
            "{what} {} must not be accessible by group or others (chmod 600)",
            path.display()
        );
    }
    let s = std::fs::read_to_string(path).with_context(|| format!("{what} {}", path.display()))?;
    let s = s.trim().to_string();
    ensure!(!s.is_empty(), "{what} {} is empty", path.display());
    Ok(s)
}

impl Destination {
    pub fn from_config(c: &DestinationConfig) -> Result<Self> {
        let what = format!("notify {:?}", c.name);
        ensure!(
            valid_name(&c.name),
            "notify name {:?}: 1-64 of a-z, 0-9, _ and -",
            c.name
        );
        let raw = match (&c.url, &c.url_file) {
            (Some(u), None) => u.clone(),
            (None, Some(p)) => read_secret(p, &format!("{what} url_file"))?,
            _ => bail!("{what}: set exactly one of url and url_file"),
        };
        let url = Url::parse(&raw).with_context(|| format!("{what}: url is not a URL"))?;
        ensure!(
            crate::http::allowed_url(&url),
            "{what}: url must be https:// (http:// only to localhost), with no credentials or fragment"
        );
        let secret = c
            .secret_file
            .as_ref()
            .map(|p| read_secret(p, &format!("{what} secret_file")))
            .transpose()?;
        if let Some(s) = &secret {
            ensure!(
                s.len() >= 16,
                "{what}: secret_file must hold at least 16 characters"
            );
        }
        if secret.is_some() && c.format != Format::Json {
            bail!("{what}: secret_file only applies to format = \"json\"");
        }
        let authorization = c
            .authorization_file
            .as_ref()
            .map(|p| read_secret(p, &format!("{what} authorization_file")))
            .transpose()?;
        if let Some(a) = &authorization {
            // A header value: visible ASCII and spaces only, so it can't
            // smuggle another header.
            ensure!(
                a.bytes().all(|b| b == b' ' || b.is_ascii_graphic()),
                "{what}: authorization_file must be one line of printable ASCII"
            );
        }
        let client = match &c.ca_file {
            Some(p) => HttpClient::with_ca_file(p).with_context(|| format!("{what}: ca_file"))?,
            None => HttpClient::new(),
        };
        Ok(Self {
            name: c.name.clone(),
            url,
            format: c.format,
            secret: secret.map(|s| hmac::Key::new(hmac::HMAC_SHA256, s.as_bytes())),
            authorization,
            client,
            min_severity: c.min_severity,
            orgs: c.orgs.as_ref().map(|o| o.iter().cloned().collect()),
            resolved: c.resolved,
        })
    }

    /// Whether this destination wants the entry.
    fn wants(&self, e: &JournalEntry) -> bool {
        let level = Level::from_label(&e.severity).unwrap_or(Level::Info);
        level >= self.min_severity
            && (e.event == "opened" || (e.event == "resolved" && self.resolved))
            && self.orgs.as_ref().is_none_or(|o| o.contains(&e.org_id))
    }
}

/// Validate every `[[notify]]` entry (at startup: a bad one stops the
/// server rather than silently dropping alerts).
pub fn destinations(cfgs: &[DestinationConfig]) -> Result<Vec<Destination>> {
    ensure!(
        cfgs.len() <= MAX_DESTINATIONS,
        "at most {MAX_DESTINATIONS} notify destinations"
    );
    let mut seen = HashSet::new();
    cfgs.iter()
        .map(|c| {
            ensure!(seen.insert(&c.name), "duplicate notify name {:?}", c.name);
            Destination::from_config(c)
        })
        .collect()
}

/// Escape Slack's markup characters (`<`, `>`, `&`), so endpoint text
/// can't form links, mentions (`<!channel>`) or user references.
pub fn slack_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// What one delivery sends: content type, body, and extra headers.
pub fn render(
    d: &Destination,
    e: &JournalEntry,
    org_name: Option<&str>,
    now_ms: i64,
) -> (&'static str, Vec<u8>, Vec<(&'static str, String)>) {
    let kind = format!("alert.{}", e.event);
    let doc = json!({
        "type": kind,
        "delivery": format!("{}-{}", d.name, e.seq),
        "at_ms": e.at_ms,
        "org": {"id": e.org_id, "name": org_name},
        "alert": e.alert,
    });
    let mut headers = vec![("x-samara-event", kind.clone())];
    if let Some(a) = &d.authorization {
        headers.push(("authorization", a.clone()));
    }
    let body = match d.format {
        Format::Json => {
            let body = doc.to_string().into_bytes();
            if let Some(key) = &d.secret {
                // Over "<timestamp>.<body>", so a captured request can't be
                // replayed later with a fresh timestamp.
                let mut msg = now_ms.to_string().into_bytes();
                msg.push(b'.');
                msg.extend_from_slice(&body);
                let tag = hmac::sign(key, &msg);
                headers.push((
                    "x-samara-signature",
                    format!("t={now_ms},v1={}", hex::encode(tag.as_ref())),
                ));
            }
            body
        }
        Format::Slack => {
            let a = &e.alert;
            let s = |k: &str| a.get(k).and_then(Value::as_str).unwrap_or("");
            let state = if e.event == "resolved" {
                "Resolved"
            } else {
                "Alert"
            };
            let text = format!(
                "*{state} [{}]* {} on {}\n{}\n_{}_",
                slack_escape(&s("severity").to_ascii_uppercase()),
                slack_escape(s("title")),
                slack_escape(s("hostname")),
                slack_escape(s("detail")),
                slack_escape(org_name.unwrap_or(&e.org_id)),
            );
            json!({ "text": text, "unfurl_links": false, "unfurl_media": false })
                .to_string()
                .into_bytes()
        }
        Format::Splunk => json!({
            "time": e.at_ms as f64 / 1000.0,
            "source": "samara",
            "sourcetype": "samara:alert",
            "event": doc,
        })
        .to_string()
        .into_bytes(),
    };
    ("application/json", body, headers)
}

enum Outcome {
    Delivered,
    /// Refused outright: don't retry.
    Rejected(String),
    Retry(String),
}

async fn deliver(d: &Destination, e: &JournalEntry, org_name: Option<&str>) -> Outcome {
    let (ct, body, headers) = render(d, e, org_name, samara_common::now_ms());
    let headers: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
    match d
        .client
        .send(
            hyper::Method::POST,
            &d.url,
            &headers,
            Some((ct, Bytes::from(body))),
            SEND_TIMEOUT,
        )
        .await
    {
        Ok((s, _)) if s.is_success() => Outcome::Delivered,
        Ok((s, _)) if s.is_client_error() && s.as_u16() != 408 && s.as_u16() != 429 => {
            Outcome::Rejected(format!("HTTP {s}"))
        }
        Ok((s, _)) => Outcome::Retry(format!("HTTP {s}")),
        Err(err) => Outcome::Retry(format!("{err:#}")),
    }
}

/// Start one worker per destination. The workers stop when the returned
/// guard is dropped.
pub fn spawn(store: Arc<Store>, dests: Arc<Vec<Destination>>) -> Workers {
    Workers(
        (0..dests.len())
            .map(|i| {
                let (store, dests) = (store.clone(), dests.clone());
                tokio::spawn(async move { run(&store, &dests[i]).await })
            })
            .collect(),
    )
}

pub struct Workers(Vec<tokio::task::JoinHandle<()>>);

impl Drop for Workers {
    fn drop(&mut self) {
        for h in &self.0 {
            h.abort();
        }
    }
}

async fn run(store: &Store, d: &Destination) {
    // Start from the persisted cursor, or (a new destination) from now.
    let mut cursor = loop {
        let start = match store.notify_cursor(&d.name) {
            Ok(Some(c)) => Ok(c),
            Ok(None) => store
                .journal_head()
                .and_then(|h| store.set_notify_cursor(&d.name, h).map(|()| h)),
            Err(e) => Err(e),
        };
        match start {
            Ok(c) => break c,
            Err(err) => {
                error!(destination = %d.name, error = %err, "notify: store unavailable");
                tokio::time::sleep(MAX_RETRY).await;
            }
        }
    };
    info!(destination = %d.name, url = %d.url.origin().ascii_serialization(), cursor, "notify: started");
    loop {
        let batch = match store.journal_after(cursor, BATCH) {
            Ok(b) => b,
            Err(err) => {
                error!(destination = %d.name, error = %err, "notify: store unavailable");
                tokio::time::sleep(MAX_RETRY).await;
                continue;
            }
        };
        if batch.is_empty() {
            tokio::time::sleep(POLL).await;
            continue;
        }
        if batch[0].seq > cursor + 1 {
            warn!(destination = %d.name, missed = batch[0].seq - cursor - 1,
                "notify: journal entries were trimmed before delivery");
        }
        for e in batch {
            if d.wants(&e) {
                send_with_retry(store, d, &e).await;
            }
            cursor = e.seq;
            if let Err(err) = store.set_notify_cursor(&d.name, cursor) {
                error!(destination = %d.name, error = %err, "notify: can't save cursor");
            }
        }
    }
}

async fn send_with_retry(store: &Store, d: &Destination, e: &JournalEntry) {
    let org_name = store
        .orgs()
        .ok()
        .and_then(|o| o.into_iter().find(|o| o.id == e.org_id).map(|o| o.name));
    let mut wait = FIRST_RETRY;
    loop {
        match deliver(d, e, org_name.as_deref()).await {
            Outcome::Delivered => {
                info!(destination = %d.name, seq = e.seq, event = %e.event, "notify: delivered");
                return;
            }
            Outcome::Rejected(why) => {
                error!(destination = %d.name, seq = e.seq, why, "notify: rejected by destination; skipped");
                return;
            }
            Outcome::Retry(why) => {
                if samara_common::now_ms() - e.at_ms > GIVE_UP_AFTER_MS {
                    error!(destination = %d.name, seq = e.seq, why, "notify: giving up after a day");
                    return;
                }
                warn!(destination = %d.name, seq = e.seq, why, retry_in = ?wait, "notify: delivery failed");
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(MAX_RETRY);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(name: &str) -> DestinationConfig {
        DestinationConfig {
            name: name.into(),
            url: Some("https://hooks.example.com/x".into()),
            url_file: None,
            format: Format::Json,
            secret_file: None,
            authorization_file: None,
            ca_file: None,
            min_severity: Level::Medium,
            orgs: None,
            resolved: true,
        }
    }

    fn secret(dir: &tempfile::TempDir, name: &str, body: &str, mode: u32) -> PathBuf {
        let p = dir.path().join(name);
        std::fs::write(&p, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = mode;
        p
    }

    fn entry(severity: &str, event: &str, org: &str) -> JournalEntry {
        JournalEntry {
            seq: 7,
            at_ms: 1_000,
            org_id: org.into(),
            severity: severity.into(),
            event: event.into(),
            alert: json!({
                "title": "<!channel> *bold* <http://evil|click>",
                "hostname": "host & <b>",
                "detail": "a\u{0}b",
                "severity": severity,
            }),
        }
    }

    #[test]
    fn config_is_validated() {
        let dir = tempfile::tempdir().unwrap();
        assert!(destinations(&[cfg("a")]).is_ok());
        for bad in [
            DestinationConfig {
                name: "Bad Name".into(),
                ..cfg("a")
            },
            DestinationConfig {
                url: Some("http://hooks.example.com/".into()),
                ..cfg("a")
            },
            DestinationConfig {
                url: Some("https://u:p@hooks.example.com/".into()),
                ..cfg("a")
            },
            DestinationConfig {
                url: Some("ftp://hooks.example.com/".into()),
                ..cfg("a")
            },
            DestinationConfig {
                url: Some("not a url".into()),
                ..cfg("a")
            },
            DestinationConfig {
                url: None,
                ..cfg("a")
            },
            DestinationConfig {
                url_file: Some(secret(&dir, "both", "https://hooks.example.com/", 0o600)),
                ..cfg("a")
            },
            DestinationConfig {
                url: None,
                url_file: Some(secret(
                    &dir,
                    "remote-http",
                    "http://hooks.example.com/",
                    0o600,
                )),
                ..cfg("a")
            },
            DestinationConfig {
                secret_file: Some(secret(&dir, "short", "too-short", 0o600)),
                ..cfg("a")
            },
            DestinationConfig {
                format: Format::Slack,
                secret_file: Some(secret(&dir, "s1", "0123456789abcdef", 0o600)),
                ..cfg("a")
            },
            DestinationConfig {
                authorization_file: Some(secret(&dir, "crlf", "Splunk x\r\nX-Evil: 1", 0o600)),
                ..cfg("a")
            },
            DestinationConfig {
                ca_file: Some(secret(&dir, "notpem", "nope", 0o600)),
                ..cfg("a")
            },
        ] {
            assert!(Destination::from_config(&bad).is_err(), "{bad:?}");
        }
        #[cfg(unix)]
        assert!(
            Destination::from_config(&DestinationConfig {
                secret_file: Some(secret(&dir, "open", "0123456789abcdef", 0o644)),
                ..cfg("a")
            })
            .unwrap_err()
            .to_string()
            .contains("chmod 600")
        );
        assert!(destinations(&[cfg("a"), cfg("a")]).is_err());
        assert!(destinations(&vec![cfg("a"); MAX_DESTINATIONS + 1]).is_err());
        // http only to loopback.
        assert!(
            Destination::from_config(&DestinationConfig {
                url: Some("http://127.0.0.1:9/x".into()),
                ..cfg("a")
            })
            .is_ok()
        );
        // The URL from a file (trimmed), which must be private.
        let d = Destination::from_config(&DestinationConfig {
            url: None,
            url_file: Some(secret(
                &dir,
                "slack",
                "https://hooks.example.com/T/B/s3cr3t\n",
                0o600,
            )),
            ..cfg("a")
        })
        .unwrap();
        assert_eq!(d.url.as_str(), "https://hooks.example.com/T/B/s3cr3t");
        assert!(!format!("{d:?}").contains("s3cr3t"));
        #[cfg(unix)]
        assert!(
            Destination::from_config(&DestinationConfig {
                url: None,
                url_file: Some(secret(
                    &dir,
                    "slack-open",
                    "https://hooks.example.com/",
                    0o644
                )),
                ..cfg("a")
            })
            .is_err()
        );
        // Debug never shows secrets.
        let d = Destination::from_config(&DestinationConfig {
            secret_file: Some(secret(&dir, "s2", "supersecretvalue1234", 0o600)),
            authorization_file: Some(secret(&dir, "auth", "Splunk tok-abc-123", 0o600)),
            url: Some("https://hooks.example.com/path/with-token-in-it".into()),
            ..cfg("a")
        })
        .unwrap();
        let dbg = format!("{d:?}");
        for s in ["supersecretvalue1234", "tok-abc-123", "with-token-in-it"] {
            assert!(!dbg.contains(s), "{dbg}");
        }
    }

    /// The `[[notify]]` examples in samara-server.example.toml parse.
    #[test]
    fn example_config_parses() {
        #[derive(Deserialize)]
        struct Only {
            notify: Vec<DestinationConfig>,
        }
        let example = include_str!("../../../samara-server.example.toml");
        let start = example.find("# [[notify]]").unwrap();
        let toml_text: String = example[start..]
            .lines()
            .filter_map(|l| l.strip_prefix("# "))
            .filter(|l| !l.starts_with("# ") && !l.starts_with("A ") && !l.starts_with("x-"))
            .collect::<Vec<_>>()
            .join("\n");
        let only: Only = toml::from_str(&toml_text).unwrap();
        assert_eq!(only.notify.len(), 3);
        assert_eq!(only.notify[0].min_severity, Level::High);
        assert_eq!(only.notify[1].format, Format::Slack);
        assert!(only.notify[1].url_file.is_some() && !only.notify[1].resolved);
        assert_eq!(only.notify[2].format, Format::Splunk);
    }

    #[test]
    fn filters() {
        let d = Destination::from_config(&DestinationConfig {
            orgs: Some(vec!["o1".into()]),
            resolved: false,
            min_severity: Level::High,
            ..cfg("a")
        })
        .unwrap();
        assert!(d.wants(&entry("high", "opened", "o1")));
        assert!(d.wants(&entry("critical", "opened", "o1")));
        assert!(!d.wants(&entry("medium", "opened", "o1")));
        assert!(!d.wants(&entry("unspecified", "opened", "o1")));
        assert!(!d.wants(&entry("high", "opened", "o2")));
        assert!(!d.wants(&entry("high", "resolved", "o1")));
        assert!(!d.wants(&entry("high", "bogus", "o1")));
    }

    #[test]
    fn json_is_signed_over_timestamp_and_body() {
        let dir = tempfile::tempdir().unwrap();
        let d = Destination::from_config(&DestinationConfig {
            secret_file: Some(secret(&dir, "s", "0123456789abcdef\n", 0o600)),
            ..cfg("soc")
        })
        .unwrap();
        let (ct, body, headers) = render(&d, &entry("high", "opened", "o1"), Some("Acme"), 5_000);
        assert_eq!(ct, "application/json");
        let doc: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(doc["type"], "alert.opened");
        assert_eq!(doc["delivery"], "soc-7");
        assert_eq!(doc["org"]["name"], "Acme");
        let sig = headers
            .iter()
            .find(|(k, _)| *k == "x-samara-signature")
            .unwrap()
            .1
            .clone();
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"0123456789abcdef");
        let mut msg = b"5000.".to_vec();
        msg.extend_from_slice(&body);
        let want = hex::encode(hmac::sign(&key, &msg).as_ref());
        assert_eq!(sig, format!("t=5000,v1={want}"));
        // Without a secret: no signature header.
        let d = Destination::from_config(&cfg("plain")).unwrap();
        let (_, _, headers) = render(&d, &entry("high", "opened", "o1"), None, 5_000);
        assert!(headers.iter().all(|(k, _)| *k != "x-samara-signature"));
    }

    #[test]
    fn slack_text_cannot_inject_markup() {
        let d = Destination::from_config(&DestinationConfig {
            format: Format::Slack,
            ..cfg("chat")
        })
        .unwrap();
        let (_, body, _) = render(&d, &entry("high", "opened", "o1"), Some("<!here>"), 0);
        let doc: Value = serde_json::from_slice(&body).unwrap();
        let text = doc["text"].as_str().unwrap();
        assert!(!text.contains('<') && !text.contains('>'), "{text}");
        assert!(text.contains("&lt;!channel&gt;"));
        assert!(text.contains("host &amp; &lt;b&gt;"));
        assert_eq!(doc["unfurl_links"], false);
    }

    #[test]
    fn splunk_wraps_the_event() {
        let dir = tempfile::tempdir().unwrap();
        let d = Destination::from_config(&DestinationConfig {
            format: Format::Splunk,
            authorization_file: Some(secret(&dir, "a", "Splunk 1234-abcd\n", 0o600)),
            ..cfg("siem")
        })
        .unwrap();
        let (_, body, headers) = render(&d, &entry("high", "resolved", "o1"), None, 0);
        let doc: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(doc["sourcetype"], "samara:alert");
        assert_eq!(doc["event"]["type"], "alert.resolved");
        assert_eq!(doc["time"], 1.0);
        assert!(headers.contains(&("authorization", "Splunk 1234-abcd".to_string())));
    }
}
