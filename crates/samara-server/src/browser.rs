// SPDX-License-Identifier: AGPL-3.0-or-later
//! The browser extension's policy: pages it doesn't open, always or while
//! the device isn't compliant (docs/browser.md).
//!
//! Rules are checked and normalized here, before agents get them: the
//! extension turns each into a browser blocking rule
//! (`declarativeNetRequest`), whose URL filters give `*`, `^` and `|` a
//! meaning and whose regular expressions are RE2. A pattern that would
//! mean something else there is refused, not passed on.

use samara_proto::v1::url_rule::{Match, When};
use samara_proto::v1::{BrowserManagement, BrowserPolicy, ManagedBrowser, UrlRule};
use serde::{Deserialize, Serialize};

use crate::dlp::{check_name, valid_id};

/// URL rules in one policy.
pub const MAX_URL_RULES: usize = 500;
/// Of which regular expressions (each costs the browser more to match).
pub const MAX_REGEX_RULES: usize = 50;
/// Longest URL prefix or regular expression, in bytes.
pub const MAX_PATTERN: usize = 1000;
/// Longest block-page message, in characters.
pub const MAX_MESSAGE: usize = 500;
/// Longest update URL, in bytes.
pub const MAX_UPDATE_URL: usize = 512;
/// Where each browser gets extensions from its own store.
pub const CHROME_STORE: &str = "https://clients2.google.com/service/update2/crx";
pub const EDGE_STORE: &str = "https://edge.microsoft.com/extensionwebstorebase/v1/crx";

/// A URL rule as admins write it, with the match kind and condition by
/// name.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UrlRuleDoc {
    pub id: String,
    pub name: String,
    /// domain | prefix | regex
    #[serde(rename = "match")]
    pub kind: String,
    pub pattern: String,
    /// always | not_compliant
    #[serde(default = "always")]
    pub when: String,
    #[serde(default)]
    pub message: String,
}

fn always() -> String {
    "always".into()
}

/// The browser section of a policy, as admins write it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserDoc {
    #[serde(default)]
    pub url_rules: Vec<UrlRuleDoc>,
    /// The browsers agents manage. Left out when saving, they stay as
    /// they are; `{}` manages none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manage: Option<ManageDoc>,
}

/// The browsers agents manage: for each one set, they install the
/// extension through the browser's policy and keep it installed, and turn
/// off private windows and guest mode (docs/browser.md).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ManageDoc {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chrome: Option<ManagedDoc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge: Option<ManagedDoc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ManagedDoc {
    /// 32 letters a-p.
    pub extension_id: String,
    /// An https URL; left empty, the browser's store.
    #[serde(default)]
    pub update_url: String,
}

impl ManageDoc {
    fn from_policy(m: Option<BrowserManagement>) -> Self {
        let m = m.unwrap_or_default();
        let doc = |b: Option<ManagedBrowser>| {
            b.map(|b| ManagedDoc {
                extension_id: b.extension_id,
                update_url: b.update_url,
            })
        };
        Self {
            chrome: doc(m.chrome),
            edge: doc(m.edge),
        }
    }

    /// Checked, with each update URL in full; or why not.
    pub fn into_policy(self) -> Result<BrowserManagement, String> {
        let one = |b: Option<ManagedDoc>, name: &str, store: &str| {
            b.map(|b| {
                let ctx = |e: String| format!("{name}: {e}");
                if b.extension_id.len() != 32
                    || !b.extension_id.bytes().all(|c| (b'a'..=b'p').contains(&c))
                {
                    return Err(ctx("an extension ID is 32 letters a-p".into()));
                }
                let update_url = if b.update_url.is_empty() {
                    store.to_string()
                } else {
                    update_url(&b.update_url).map_err(ctx)?
                };
                Ok(ManagedBrowser {
                    extension_id: b.extension_id,
                    update_url,
                })
            })
            .transpose()
        };
        Ok(BrowserManagement {
            chrome: one(self.chrome, "Chrome", CHROME_STORE)?,
            edge: one(self.edge, "Edge", EDGE_STORE)?,
        })
    }
}

/// Where a browser gets the extension: an https URL. The browser's policy
/// puts it after the ID with a `;`, so it can't hold one.
fn update_url(p: &str) -> Result<String, String> {
    if p.len() > MAX_UPDATE_URL {
        return Err(format!(
            "the update URL is longer than {MAX_UPDATE_URL} bytes"
        ));
    }
    if p.chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ';' | '"' | '\\'))
    {
        return Err(
            "the update URL can't hold ;, quotes, backslashes, spaces or control characters".into(),
        );
    }
    let u = url::Url::parse(p).map_err(|e| format!("the update URL is not a URL: {e}"))?;
    if u.scheme() != "https" {
        return Err("the update URL starts with https://".into());
    }
    if !u.username().is_empty() || u.password().is_some() || u.fragment().is_some() {
        return Err("the update URL can't hold a user name, password or #fragment".into());
    }
    match u.host() {
        Some(url::Host::Domain(d)) => {
            domain(d)?;
        }
        Some(url::Host::Ipv4(_)) => {}
        _ => return Err("the update URL needs a host name".into()),
    }
    let s = u.to_string();
    if s.len() > MAX_UPDATE_URL || s.contains([';', '"', '\\']) {
        return Err(
            "the update URL is too long, or holds ;, quotes or backslashes once normalized".into(),
        );
    }
    Ok(s)
}

impl BrowserDoc {
    pub fn from_policy(p: Option<BrowserPolicy>) -> Self {
        let p = p.unwrap_or_default();
        Self {
            manage: Some(ManageDoc::from_policy(p.manage)),
            url_rules: p
                .url_rules
                .into_iter()
                .map(|r| UrlRuleDoc {
                    kind: match r.r#match() {
                        Match::Domain => "domain",
                        Match::Prefix => "prefix",
                        Match::Regex => "regex",
                        Match::Unspecified => "unspecified",
                    }
                    .into(),
                    when: match r.when() {
                        When::NotCompliant => "not_compliant",
                        _ => "always",
                    }
                    .into(),
                    id: r.id,
                    name: r.name,
                    pattern: r.pattern,
                    message: r.message,
                })
                .collect(),
        }
    }

    /// Checked, ready to go over the current policy; or why not.
    pub fn check(self) -> Result<Checked, String> {
        let manage = self
            .manage
            .clone()
            .map(ManageDoc::into_policy)
            .transpose()?;
        Ok(Checked {
            policy: self.into_policy()?,
            manage,
        })
    }

    /// The URL rules, checked and with each pattern in the form the
    /// browser matches; or why not. Managed browsers aren't in it (see
    /// [`Self::check`]).
    pub fn into_policy(self) -> Result<BrowserPolicy, String> {
        if self.url_rules.len() > MAX_URL_RULES {
            return Err(format!("at most {MAX_URL_RULES} URL rules"));
        }
        let mut ids = std::collections::HashSet::new();
        let mut regexes = 0;
        let mut out = Vec::with_capacity(self.url_rules.len());
        for r in self.url_rules {
            if !valid_id(&r.id) {
                return Err(format!(
                    "URL rule {}: id must be 1-64 of a-z, 0-9 and _",
                    samara_common::display_safe(&r.id, 64)
                ));
            }
            let id = r.id.clone();
            let ctx = |what: String| format!("URL rule {id}: {what}");
            if !ids.insert(r.id.clone()) {
                return Err(ctx("duplicate id".into()));
            }
            check_name(&r.name).map_err(ctx)?;
            check_message(&r.message).map_err(ctx)?;
            let when = match r.when.as_str() {
                "always" => When::Always,
                "not_compliant" => When::NotCompliant,
                _ => return Err(ctx("when must be always or not_compliant".into())),
            };
            let (kind, pattern) = match r.kind.as_str() {
                "domain" => (Match::Domain, domain(&r.pattern).map_err(ctx)?),
                "prefix" => (Match::Prefix, prefix(&r.pattern).map_err(ctx)?),
                "regex" => {
                    regexes += 1;
                    if regexes > MAX_REGEX_RULES {
                        return Err(format!(
                            "at most {MAX_REGEX_RULES} regular-expression URL rules"
                        ));
                    }
                    (Match::Regex, regex(&r.pattern).map_err(ctx)?)
                }
                _ => return Err(ctx("match must be domain, prefix or regex".into())),
            };
            out.push(UrlRule {
                id: r.id,
                name: r.name,
                r#match: kind as i32,
                pattern,
                when: when as i32,
                message: r.message,
            });
        }
        Ok(BrowserPolicy {
            url_rules: out,
            manage: None,
        })
    }
}

/// A checked browser section.
#[derive(Debug, Clone)]
pub struct Checked {
    policy: BrowserPolicy,
    manage: Option<BrowserManagement>,
}

impl Checked {
    /// The new browser section: the rules, and the managed browsers if
    /// they were given, otherwise those of `current`.
    pub fn over(self, current: Option<BrowserPolicy>) -> BrowserPolicy {
        BrowserPolicy {
            manage: self.manage.or_else(|| current.and_then(|c| c.manage)),
            ..self.policy
        }
    }

    pub fn url_rules(&self) -> usize {
        self.policy.url_rules.len()
    }

    /// Whether managed browsers were given.
    pub fn sets_managed(&self) -> bool {
        self.manage.is_some()
    }
}

/// The managed browsers for the audit log: each browser's extension ID and
/// update URL. Whoever can save the setting chooses what the agent
/// force-installs, so the log records exactly what it was.
pub fn managed_audit(m: Option<&BrowserManagement>) -> serde_json::Value {
    let one = |b: &Option<samara_proto::v1::ManagedBrowser>| {
        b.as_ref().map(
            |b| serde_json::json!({"extension_id": b.extension_id, "update_url": b.update_url}),
        )
    };
    let mut v = serde_json::Map::new();
    if let Some(m) = m {
        for (name, b) in [("chrome", &m.chrome), ("edge", &m.edge)] {
            if let Some(b) = one(b) {
                v.insert(name.into(), b);
            }
        }
    }
    serde_json::Value::Object(v)
}

fn check_message(m: &str) -> Result<(), String> {
    if m.chars().count() > MAX_MESSAGE {
        return Err(format!("message is longer than {MAX_MESSAGE} characters"));
    }
    if samara_common::display_safe(m, MAX_MESSAGE) != m {
        return Err("message has control or invisible characters".into());
    }
    Ok(())
}

/// A host name in the form browsers match it: lower case, international
/// names in punycode. IP addresses (v4) are allowed; wildcards aren't (a
/// domain already covers every name under it).
fn domain(p: &str) -> Result<String, String> {
    let p = p.strip_suffix('.').unwrap_or(p);
    let err = || {
        format!(
            "{} is not a host name (no scheme, port, path or wildcard)",
            samara_common::display_safe(p, 64)
        )
    };
    if p.is_empty() || p.len() > 253 || p.contains(['*', '/', ':', '@', '[']) {
        return Err(err());
    }
    let host = match url::Host::parse(p).map_err(|_| err())? {
        url::Host::Domain(d) => d,
        url::Host::Ipv4(a) => return Ok(a.to_string()),
        url::Host::Ipv6(_) => return Err(err()),
    };
    let label_ok = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if host.len() > 253 || !host.split('.').all(label_ok) {
        return Err(err());
    }
    Ok(host)
}

/// An http(s) URL prefix, normalized as the browser shows URLs (lower-case
/// scheme and host, punycode, percent-encoding).
fn prefix(p: &str) -> Result<String, String> {
    if p.len() > MAX_PATTERN {
        return Err(format!("pattern is longer than {MAX_PATTERN} bytes"));
    }
    // Filter syntax in the browser's URL filters, and no way to escape it.
    if p.contains(['*', '^', '|']) || p.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("a URL prefix can't hold *, ^, |, spaces or control characters".into());
    }
    let u = url::Url::parse(p).map_err(|e| format!("not a URL: {e}"))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err("a URL prefix starts with http:// or https://".into());
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("a URL prefix can't hold a user name or password".into());
    }
    if u.fragment().is_some() {
        return Err("a URL prefix can't hold a #fragment (browsers don't send it)".into());
    }
    match u.host() {
        Some(url::Host::Domain(d)) => {
            domain(d)?;
        }
        Some(url::Host::Ipv4(_)) => {}
        _ => return Err("a URL prefix needs a host name".into()),
    }
    let s = u.to_string();
    // Normalizing can lengthen it (percent-encoding) or bring back
    // characters the filter syntax uses.
    if s.len() > MAX_PATTERN || s.contains(['*', '^', '|']) {
        return Err("pattern is too long or holds *, ^ or | once normalized".into());
    }
    Ok(s)
}

/// An RE2 regular expression matched against the whole URL. Rust's regex
/// syntax is RE2's, less a few rarely used forms, so what compiles here
/// is checked again by the browser when the extension adds it.
fn regex(p: &str) -> Result<String, String> {
    if p.is_empty() || p.len() > MAX_PATTERN {
        return Err(format!("pattern must be 1-{MAX_PATTERN} bytes"));
    }
    if p.chars().any(|c| c.is_control()) {
        return Err("pattern has control characters".into());
    }
    // The browser refuses them, and they could never match: URLs reach it
    // in punycode and percent-encoded.
    if !p.is_ascii() {
        return Err("pattern must be ASCII: write names in punycode (xn--...) and other characters percent-encoded".into());
    }
    let ast = regex_syntax::ast::parse::Parser::new()
        .parse(p)
        .map_err(|e| format!("not a regular expression: {e}"))?;
    regex_syntax::ast::visit(&ast, Re2)?;
    regex::RegexBuilder::new(p)
        .size_limit(1 << 16)
        .build()
        .map_err(|e| match e {
            regex::Error::CompiledTooBig(_) => "pattern is too complex".to_string(),
            e => format!("not a regular expression: {e}"),
        })?;
    Ok(p.to_string())
}

/// Refuses what Rust's regex syntax has and RE2 doesn't, where RE2 would
/// read the pattern as something else (a nested class or set operation is
/// literal text to RE2) or the browser would refuse it.
struct Re2;

impl regex_syntax::ast::Visitor for Re2 {
    type Output = ();
    type Err = String;

    fn finish(self) -> Result<(), String> {
        Ok(())
    }

    fn visit_pre(&mut self, ast: &regex_syntax::ast::Ast) -> Result<(), String> {
        use regex_syntax::ast::{AssertionKind as A, Ast, Flag, FlagsItemKind, GroupKind};
        let flags = match ast {
            Ast::Flags(f) => Some(&f.flags),
            Ast::Group(g) => match &g.kind {
                GroupKind::NonCapturing(f) => Some(f),
                _ => None,
            },
            Ast::Assertion(a) => {
                return match a.kind {
                    A::StartLine
                    | A::EndLine
                    | A::StartText
                    | A::EndText
                    | A::WordBoundary
                    | A::NotWordBoundary => Ok(()),
                    _ => Err("RE2 has only ^, $, \\A, \\z, \\b and \\B as assertions".into()),
                };
            }
            _ => None,
        };
        for item in flags.map(|f| f.items.as_slice()).unwrap_or_default() {
            if let FlagsItemKind::Flag(Flag::IgnoreWhitespace | Flag::CRLF | Flag::Unicode) =
                item.kind
            {
                return Err("RE2 has only the i, m, s and U flags".into());
            }
        }
        Ok(())
    }

    fn visit_class_set_item_pre(
        &mut self,
        item: &regex_syntax::ast::ClassSetItem,
    ) -> Result<(), String> {
        match item {
            regex_syntax::ast::ClassSetItem::Bracketed(_) => {
                Err("RE2 has no classes inside classes ([a[b]])".into())
            }
            _ => Ok(()),
        }
    }

    fn visit_class_set_binary_op_pre(
        &mut self,
        _: &regex_syntax::ast::ClassSetBinaryOp,
    ) -> Result<(), String> {
        Err("RE2 has no class set operations (&&, --, ~~)".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(kind: &str, pattern: &str) -> UrlRuleDoc {
        UrlRuleDoc {
            id: "r".into(),
            name: "R".into(),
            kind: kind.into(),
            pattern: pattern.into(),
            when: "always".into(),
            message: String::new(),
        }
    }

    fn one(r: UrlRuleDoc) -> Result<UrlRule, String> {
        BrowserDoc {
            manage: None,
            url_rules: vec![r],
        }
        .into_policy()
        .map(|p| p.url_rules.into_iter().next().unwrap())
    }

    #[test]
    fn domains_are_host_names_in_the_browser_s_form() {
        let ok = |p: &str| one(rule("domain", p)).unwrap().pattern;
        assert_eq!(ok("EMR.Example.com"), "emr.example.com");
        assert_eq!(ok("example.com."), "example.com");
        assert_eq!(ok("bücher.example"), "xn--bcher-kva.example");
        assert_eq!(ok("10.0.0.1"), "10.0.0.1");
        for bad in [
            "",
            "*.example.com",
            "example.com/path",
            "https://example.com",
            "example.com:443",
            "user@example.com",
            "[::1]",
            "-bad.example",
            "a..b",
            "exa mple.com",
            "under_score.example",
        ] {
            assert!(one(rule("domain", bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn prefixes_are_http_urls_without_filter_syntax() {
        let ok = |p: &str| one(rule("prefix", p)).unwrap().pattern;
        assert_eq!(ok("https://EMR.example.com"), "https://emr.example.com/");
        assert_eq!(
            ok("https://example.com/a b".replace(' ', "%20").as_str()),
            "https://example.com/a%20b"
        );
        assert_eq!(ok("http://example.com/x?y=1"), "http://example.com/x?y=1");
        for bad in [
            "example.com/path",
            "ftp://example.com/",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://*.example.com/",
            "https://example.com/a*b",
            "https://example.com/^",
            "|https://example.com/",
            "https://user:pw@example.com/",
            "https://example.com/#x",
            "https://example.com/a b",
            "https://[::1]/",
        ] {
            assert!(one(rule("prefix", bad)).is_err(), "{bad:?}");
        }
        let long = format!("https://example.com/{}", "a".repeat(MAX_PATTERN));
        assert!(one(rule("prefix", &long)).is_err());
        // Short enough as written, too long once percent-encoded.
        let grows = format!("https://example.com/{}", "é".repeat(MAX_PATTERN / 2 - 15));
        assert!(grows.len() <= MAX_PATTERN);
        assert!(one(rule("prefix", &grows)).is_err());
    }

    #[test]
    fn regular_expressions_must_compile_and_stay_small() {
        let ok = |p: &str| one(rule("regex", p)).unwrap().pattern;
        assert_eq!(
            ok(r"^https://[a-z]+\.example\.com/admin"),
            r"^https://[a-z]+\.example\.com/admin"
        );
        // What RE2 reads differently or the browser refuses.
        assert_eq!(
            ok(r"(?i)^https://(?:www\.)?[^/]+\.example\b"),
            r"(?i)^https://(?:www\.)?[^/]+\.example\b"
        );
        let err = one(rule("regex", r"^https://bücher\.example/")).unwrap_err();
        assert!(err.contains("ASCII"), "{err}");
        assert_eq!(
            ok(r"^https://xn--bcher-kva\.example/%C3%A9"),
            r"^https://xn--bcher-kva\.example/%C3%A9"
        );
        for re2 in [
            r"[a-z&&[^x]]",
            r"[a-z--x]",
            r"[a~~b]",
            r"[a[bc]]",
            r"(?x) a",
            r"(?R)^a$",
            r"(?u:\w)",
            r"\<word\>",
            r"\b{start}x",
        ] {
            let e = one(rule("regex", re2)).unwrap_err();
            assert!(e.contains("RE2"), "{re2:?}: {e}");
        }
        for bad in ["", "(", r"(?=x)", r"(a)\1", "\u{7}", r"\w{1000}"] {
            assert!(one(rule("regex", bad)).is_err(), "{bad:?}");
        }
        assert!(one(rule("regex", &"a".repeat(MAX_PATTERN + 1))).is_err());
        let many = BrowserDoc {
            manage: None,
            url_rules: (0..=MAX_REGEX_RULES)
                .map(|i| UrlRuleDoc {
                    id: format!("r{i}"),
                    ..rule("regex", "x")
                })
                .collect(),
        };
        assert!(
            many.into_policy()
                .unwrap_err()
                .contains("regular-expression")
        );
    }

    #[test]
    fn rules_are_checked_as_dlp_rules_are() {
        let with = |f: &dyn Fn(&mut UrlRuleDoc)| {
            let mut r = rule("domain", "example.com");
            f(&mut r);
            one(r)
        };
        assert!(with(&|_| {}).is_ok());
        assert!(with(&|r| r.id = "Bad Id".into()).is_err());
        assert!(with(&|r| r.name = String::new()).is_err());
        assert!(with(&|r| r.name = "a\u{202e}b".into()).is_err());
        assert!(with(&|r| r.message = "Use the VPN\u{202e}".into()).is_err());
        assert!(with(&|r| r.message = "x".repeat(MAX_MESSAGE + 1)).is_err());
        assert!(with(&|r| r.kind = "glob".into()).is_err());
        assert!(with(&|r| r.when = "sometimes".into()).is_err());
        let r = with(&|r| r.when = "not_compliant".into()).unwrap();
        assert_eq!(r.when(), When::NotCompliant);
        let dup = BrowserDoc {
            manage: None,
            url_rules: vec![rule("domain", "a.example"), rule("domain", "b.example")],
        };
        assert!(dup.into_policy().unwrap_err().contains("duplicate"));
        let many = BrowserDoc {
            manage: None,
            url_rules: (0..=MAX_URL_RULES)
                .map(|i| UrlRuleDoc {
                    id: format!("r{i}"),
                    ..rule("domain", "example.com")
                })
                .collect(),
        };
        assert!(many.into_policy().is_err());
    }

    #[test]
    fn rules_read_back_as_written() {
        let doc = BrowserDoc {
            manage: None,
            url_rules: vec![UrlRuleDoc {
                when: "not_compliant".into(),
                message: "Fix your device first.".into(),
                ..rule("prefix", "https://emr.example.com/")
            }],
        };
        let back = BrowserDoc::from_policy(Some(doc.clone().into_policy().unwrap()));
        assert_eq!(
            serde_json::to_value(&back).unwrap(),
            serde_json::to_value(BrowserDoc {
                manage: Some(ManageDoc::default()),
                ..doc
            })
            .unwrap()
        );
    }

    fn managed(id: &str, url: &str) -> ManagedDoc {
        ManagedDoc {
            extension_id: id.into(),
            update_url: url.into(),
        }
    }

    const ID: &str = "obefcpabjbpggpgcdomaniopjclhlppj";

    #[test]
    fn managed_browsers_are_an_extension_id_and_an_https_update_url() {
        let chrome = |id: &str, url: &str| {
            ManageDoc {
                chrome: Some(managed(id, url)),
                edge: None,
            }
            .into_policy()
            .map(|m| m.chrome.unwrap())
        };
        // Left empty, the browser's own store.
        assert_eq!(chrome(ID, "").unwrap().update_url, CHROME_STORE);
        let edge = ManageDoc {
            chrome: None,
            edge: Some(managed(ID, "")),
        }
        .into_policy()
        .unwrap();
        assert_eq!(edge.edge.unwrap().update_url, EDGE_STORE);
        assert!(edge.chrome.is_none());
        assert_eq!(
            chrome(ID, "https://Updates.Example.com/samara.xml")
                .unwrap()
                .update_url,
            "https://updates.example.com/samara.xml"
        );
        for bad in [
            "obefcpabjbpggpgcdomaniopjclhlpp",
            "obefcpabjbpggpgcdomaniopjclhlppjj",
            "obefcpabjbpggpgcdomaniopjclhlppq",
            "OBEFCPABJBPGGPGCDOMANIOPJCLHLPPJ",
            "obefcpabjbpggpgcdomaniopjclhlp;j",
            "",
        ] {
            assert!(chrome(bad, "").unwrap_err().contains("32 letters"), "{bad}");
        }
        for bad in [
            "http://updates.example.com/x.xml",
            "file:///etc/passwd",
            "https://updates.example.com/x.xml;evil",
            "https://updates.example.com/x%3B;y",
            "https://u:p@updates.example.com/x.xml",
            "https://updates.example.com/x.xml#f",
            "https://updates.example.com/a b",
            "https://updates.example.com/a\"b",
            "https://updates.example.com/a\\b",
            "https://updates.example.com/\n",
            "https://[::1]/x",
            "https://*.example.com/",
            "not a url",
        ] {
            assert!(chrome(ID, bad).is_err(), "{bad}");
        }
        let long = format!("https://updates.example.com/{}", "a".repeat(MAX_UPDATE_URL));
        assert!(chrome(ID, &long).is_err());
        // Normalizing can't bring a ; back.
        assert!(
            chrome(ID, "https://updates.example.com/%3B")
                .unwrap()
                .update_url
                .contains("%3B")
        );
    }

    #[test]
    fn managed_browsers_left_out_are_kept() {
        let current = BrowserPolicy {
            url_rules: vec![],
            manage: Some(BrowserManagement {
                chrome: Some(ManagedBrowser {
                    extension_id: ID.into(),
                    update_url: CHROME_STORE.into(),
                }),
                edge: None,
            }),
        };
        let rules_only = BrowserDoc {
            manage: None,
            url_rules: vec![rule("domain", "a.example")],
        }
        .check()
        .unwrap();
        assert!(!rules_only.sets_managed());
        let merged = rules_only.over(Some(current.clone()));
        assert_eq!(merged.manage, current.manage, "kept");
        assert_eq!(merged.url_rules.len(), 1);
        // `{}` manages none.
        let none = BrowserDoc {
            manage: Some(ManageDoc::default()),
            url_rules: vec![],
        }
        .check()
        .unwrap();
        assert!(none.sets_managed());
        let merged = none.over(Some(current.clone()));
        assert_eq!(merged.manage, Some(BrowserManagement::default()));
        // A bad one refuses the whole section.
        assert!(
            BrowserDoc {
                manage: Some(ManageDoc {
                    chrome: None,
                    edge: Some(managed("nope", "")),
                }),
                url_rules: vec![],
            }
            .check()
            .unwrap_err()
            .contains("Edge")
        );
        // And they read back.
        let doc = BrowserDoc::from_policy(Some(current));
        assert_eq!(
            doc.manage,
            Some(ManageDoc {
                chrome: Some(managed(ID, CHROME_STORE)),
                edge: None,
            })
        );
        assert_eq!(
            BrowserDoc::from_policy(None).manage,
            Some(ManageDoc::default())
        );
    }
}
