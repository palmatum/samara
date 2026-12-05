// SPDX-License-Identifier: AGPL-3.0-or-later
//! The browser host: compliance fails closed, rules are checked and paged,
//! and the message framing is bounded. See docs/browser.md.

use super::*;
use crate::posture::{Snapshot, SnapshotCheck};
use crate::state::{Compliance, Enrollment, Status};
use samara_proto::v1::{BrowserPolicy, UrlRule as ProtoRule};

const NOW: i64 = 1_800_000_000_000;

/// Our uid, the "service account" in these tests.
fn me() -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let probe = std::env::temp_dir().join(format!(
            "samara-bh-uid-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&probe, "").unwrap();
        let uid = std::fs::metadata(&probe).unwrap().uid();
        std::fs::remove_file(probe).unwrap();
        uid
    }
    #[cfg(not(unix))]
    0
}

struct Dir(std::path::PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn store(name: &str) -> (Dir, Store) {
    let dir = std::env::temp_dir().join(format!("samara-bh-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = Store::new(dir.clone());
    store.ensure_dir().unwrap();
    (Dir(dir), store)
}

fn enrolled(store: &Store, verdict: &str, failing: &[&str]) {
    store
        .save_enrollment(&Enrollment {
            agent_id: "a".into(),
            organization_id: "o".into(),
            organization_name: "Acme".into(),
            server_addr: "s:1".into(),
            server_name: "s".into(),
            enrolled_at_ms: 0,
        })
        .unwrap();
    store
        .save_status(&Status {
            last_sync_ms: Some(NOW - 10_000),
            heartbeat_secs: 60,
            compliance: Some(Compliance {
                state: verdict.into(),
                failing: failing.iter().map(|s| s.to_string()).collect(),
                ignored: vec![],
            }),
            ..Status::default()
        })
        .unwrap();
    store
        .save_posture(&Snapshot {
            checked_ms: NOW,
            checks: vec![
                SnapshotCheck {
                    id: "disk".into(),
                    title: "Disk encryption".into(),
                    state: "fail".into(),
                    detail: "Turn on FileVault".into(),
                },
                SnapshotCheck {
                    id: "fw".into(),
                    title: "Firewall".into(),
                    state: "pass".into(),
                    detail: "".into(),
                },
            ],
        })
        .unwrap();
}

fn rule(id: &str, m: Match, w: When, pattern: &str) -> ProtoRule {
    let mut r = ProtoRule {
        id: id.into(),
        name: format!("Rule {id}"),
        pattern: pattern.into(),
        message: "Ask IT".into(),
        ..ProtoRule::default()
    };
    r.set_match(m);
    r.set_when(w);
    r
}

fn policy(rules: Vec<ProtoRule>) -> Policy {
    Policy {
        version: 7,
        browser: Some(BrowserPolicy {
            url_rules: rules,
            manage: None,
        }),
        ..Policy::default()
    }
}

#[test]
fn compliant_only_when_enrolled_in_sync_and_the_server_says_so() {
    let (_d, s) = store("state");
    let st = device_state(&s, me(), NOW);
    assert!(!st.compliant, "not enrolled");
    assert!(st.reason.unwrap().contains("enrolled"));

    enrolled(&s, "compliant", &[]);
    s.save_browser_rules(&BrowserRules::from_policy(&policy(vec![])))
        .unwrap();
    let st = device_state(&s, me(), NOW);
    assert_eq!(
        st,
        DeviceState {
            compliant: true,
            reason: None,
            failing: vec![],
            policy_version: 7,
            dlp_channels: vec![],
        }
    );
    // The same verdict, but the agent hasn't synced for a while.
    let st = device_state(&s, me(), NOW + 3_600_000);
    assert!(!st.compliant, "out of sync is not compliant");
    // Or its last sync failed.
    let mut status = s.status().unwrap();
    status.last_error = Some("connection refused".into());
    s.save_status(&status).unwrap();
    assert!(!device_state(&s, me(), NOW).compliant);

    for verdict in [
        "noncompliant",
        "unknown",
        "stale",
        "not_evaluated",
        "Compliant",
        "",
    ] {
        enrolled(&s, verdict, &["disk"]);
        let st = device_state(&s, me(), NOW);
        assert!(!st.compliant, "{verdict}");
        assert!(st.reason.is_some(), "{verdict}");
    }
    // No verdict at all.
    let mut status = s.status().unwrap();
    status.compliance = None;
    s.save_status(&status).unwrap();
    assert!(!device_state(&s, me(), NOW).compliant);
}

#[test]
fn a_noncompliant_device_is_told_which_checks_fail() {
    let (_d, s) = store("failing");
    enrolled(&s, "noncompliant", &["disk"]);
    let st = device_state(&s, me(), NOW);
    assert_eq!(
        st.failing,
        vec![FailingCheck {
            title: "Disk encryption".into(),
            detail: "Turn on FileVault".into(),
        }],
        "only the checks the server counts, not the passing ones"
    );
}

#[cfg(unix)]
#[test]
fn files_the_service_didnt_write_are_not_believed() {
    use std::os::unix::fs::PermissionsExt;
    let (d, s) = store("untrusted");
    enrolled(&s, "compliant", &[]);
    s.save_browser_rules(&BrowserRules::from_policy(&policy(vec![rule(
        "a",
        Match::Domain,
        When::Always,
        "a.example",
    )])))
    .unwrap();
    assert!(device_state(&s, me(), NOW).compliant);
    // Someone else's files: a different service account.
    let st = device_state(&s, me().wrapping_add(1), NOW);
    assert!(!st.compliant);
    assert!(st.reason.unwrap().contains("trusted"));
    // A status file anyone could have rewritten.
    let status = d.0.join("status.toml");
    std::fs::set_permissions(&status, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(!device_state(&s, me(), NOW).compliant);
    std::fs::set_permissions(&status, std::fs::Permissions::from_mode(0o644)).unwrap();
    // A rules file anyone could have rewritten: not compliant, and no rules.
    let rules = d.0.join("browser.toml");
    std::fs::set_permissions(&rules, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(!device_state(&s, me(), NOW).compliant);
    assert!(matches!(rules_page(&s, me(), 0), Reply::Error { .. }));
    std::fs::set_permissions(&rules, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        matches!(rules_page(&s, me(), 0), Reply::Rules { ref url_rules, .. } if url_rules.len() == 1)
    );
    // A missing data directory: not installed, nothing to block by rule.
    let gone = Store::new(d.0.join("missing"));
    assert!(!device_state(&gone, me(), NOW).compliant);
    assert!(
        matches!(rules_page(&gone, me(), 0), Reply::Rules { ref url_rules, .. } if url_rules.is_empty())
    );
}

#[test]
fn rules_the_agent_doesnt_understand_are_left_out() {
    let mut odd = rule("odd", Match::Domain, When::Always, "a.example");
    odd.r#match = 99;
    let mut sometimes = rule("w", Match::Domain, When::Always, "a.example");
    sometimes.when = 99;
    let mut named = rule(
        "n",
        Match::Prefix,
        When::NotCompliant,
        "https://emr.example/",
    );
    named.name = "EMR\u{202e}evil".into();
    named.message = "a\u{0}b".into();
    let r = BrowserRules::from_policy(&policy(vec![
        rule("u", Match::Unspecified, When::Always, "a.example"),
        rule("v", Match::Domain, When::Unspecified, "a.example"),
        odd,
        sometimes,
        rule("e", Match::Domain, When::Always, ""),
        rule(
            "l",
            Match::Regex,
            When::Always,
            &"a".repeat(MAX_PATTERN + 1),
        ),
        rule("c", Match::Regex, When::Always, "a\nb"),
        rule("ok", Match::Regex, When::Always, &"a".repeat(MAX_PATTERN)),
        named,
    ]));
    assert_eq!(r.policy_version, 7);
    let ids: Vec<_> = r.url_rules.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, ["v", "w", "ok", "n"]);
    // A condition the agent doesn't know blocks always.
    assert_eq!(r.url_rules[0].when, "always");
    assert_eq!(r.url_rules[1].when, "always");
    let (ok, n) = (&r.url_rules[2], &r.url_rules[3]);
    assert_eq!(n.kind, "prefix");
    assert_eq!(n.when, "not_compliant");
    assert_eq!(n.name, "EMR\u{fffd}evil");
    assert_eq!(n.message, "a\u{fffd}b");
    assert_eq!(ok.kind, "regex");
    assert_eq!(ok.when, "always");

    let many = (0..MAX_URL_RULES + 5)
        .map(|i| rule(&i.to_string(), Match::Domain, When::Always, "a.example"))
        .collect();
    assert_eq!(
        BrowserRules::from_policy(&policy(many)).url_rules.len(),
        MAX_URL_RULES
    );
    assert_eq!(
        BrowserRules::from_policy(&Policy::default()),
        BrowserRules::default()
    );
}

#[test]
fn rules_come_in_pages_the_browser_accepts() {
    let (_d, s) = store("pages");
    enrolled(&s, "compliant", &[]);
    // As big as the server allows: every page must stay under the limit.
    let rules: Vec<_> = (0..MAX_URL_RULES)
        .map(|i| {
            let mut r = rule(
                &format!("r{i}"),
                Match::Regex,
                When::Always,
                &"a".repeat(MAX_PATTERN),
            );
            r.message = "é".repeat(MAX_MESSAGE);
            r.name = "名".repeat(MAX_NAME);
            r
        })
        .collect();
    let want = BrowserRules::from_policy(&policy(rules));
    s.save_browser_rules(&want).unwrap();
    let mut got = Vec::new();
    let mut from = 0;
    let mut pages = 0;
    loop {
        let reply = rules_page(&s, me(), from);
        assert!(serde_json::to_vec(&reply).unwrap().len() <= MAX_REPLY);
        let Reply::Rules {
            url_rules,
            next,
            policy_version,
            from: f,
        } = reply
        else {
            panic!("{reply:?}");
        };
        assert_eq!((policy_version, f), (7, from));
        assert!(!url_rules.is_empty());
        got.extend(url_rules);
        pages += 1;
        match next {
            Some(n) => from = n,
            None => break,
        }
    }
    assert!(pages > 1, "the rules don't fit in one reply");
    assert_eq!(got, want.url_rules);
    // The file is bounded when read.
    std::fs::write(
        _d.0.join("browser.toml"),
        // Valid but for its size.
        format!(
            "policy_version = 7\n#{}",
            "x".repeat(crate::state::MAX_BROWSER_FILE as usize)
        ),
    )
    .unwrap();
    assert!(matches!(rules_page(&s, me(), 0), Reply::Error { .. }));
    s.save_browser_rules(&want).unwrap();
    // Past the end: nothing, and no next page.
    assert_eq!(
        rules_page(&s, me(), usize::MAX),
        Reply::Rules {
            policy_version: 7,
            from: usize::MAX,
            url_rules: vec![],
            next: None
        }
    );
}

fn frame(body: &[u8]) -> Vec<u8> {
    let mut v = (body.len() as u32).to_ne_bytes().to_vec();
    v.extend_from_slice(body);
    v
}

fn replies(mut out: &[u8]) -> Vec<serde_json::Value> {
    let mut v = Vec::new();
    while !out.is_empty() {
        let n = u32::from_ne_bytes(out[..4].try_into().unwrap()) as usize;
        v.push(serde_json::from_slice(&out[4..4 + n]).unwrap());
        out = &out[4 + n..];
    }
    v
}

#[test]
fn the_host_speaks_native_messaging_and_stops_at_bad_framing() {
    let (_d, s) = store("frames");
    enrolled(&s, "compliant", &[]);
    s.save_browser_rules(&BrowserRules::from_policy(&policy(vec![rule(
        "a",
        Match::Domain,
        When::NotCompliant,
        "a.example",
    )])))
    .unwrap();
    let mut input = Vec::new();
    for body in [
        &br#"{"type":"state"}"#[..],
        br#"{"type":"rules"}"#,
        br#"{"type":"rules","from":1}"#,
        br#"{"type":"launch","path":"/bin/sh"}"#,
        br#"{"type":"state","extra":1}"#,
        b"not json",
    ] {
        input.extend(frame(body));
    }
    let mut out = Vec::new();
    serve(&s, me(), || NOW, no_submit, &input[..], &mut out).unwrap();
    let r = replies(&out);
    assert_eq!(r.len(), 6);
    assert_eq!(r[0]["type"], "state");
    assert_eq!(r[0]["compliant"], true);
    assert_eq!(r[1]["type"], "rules");
    assert_eq!(r[1]["url_rules"][0]["pattern"], "a.example");
    assert_eq!(r[1]["url_rules"][0]["when"], "not_compliant");
    assert_eq!(r[1]["next"], serde_json::Value::Null);
    assert_eq!(r[2]["url_rules"], serde_json::json!([]));
    for e in &r[3..] {
        assert_eq!(e["type"], "error", "{e}");
    }

    // A length over the limit ends the session without reading it.
    let mut input = frame(br#"{"type":"state"}"#);
    input.extend((MAX_REQUEST + 1).to_ne_bytes());
    input.extend(vec![b' '; MAX_REQUEST as usize + 1]);
    let mut out = Vec::new();
    assert!(serve(&s, me(), || NOW, no_submit, &input[..], &mut out).is_err());
    assert_eq!(replies(&out).len(), 1);
    // The largest allowed request is read.
    let mut big = br#"{"type":"state"}"#.to_vec();
    big.resize(MAX_REQUEST as usize, b' ');
    let mut out = Vec::new();
    serve(&s, me(), || NOW, no_submit, &frame(&big)[..], &mut out).unwrap();
    assert_eq!(replies(&out)[0]["type"], "state");
    // A message cut off part way.
    let mut cut = frame(br#"{"type":"state"}"#);
    cut.truncate(cut.len() - 2);
    assert!(serve(&s, me(), || NOW, no_submit, &cut[..], &mut Vec::new()).is_err());
    // A closed pipe before anything: a clean end.
    serve(&s, me(), || NOW, no_submit, &[][..], &mut Vec::new()).unwrap();
}

fn no_submit(_: &[u8]) -> Result<inbox::Answer> {
    anyhow::bail!("no service")
}

#[test]
fn the_host_hands_content_to_the_service_and_says_only_whether_it_was_taken() {
    use base64::Engine as _;
    let (dir, s) = store("scan");
    enrolled(&s, "compliant", &[]);
    let b64 = |d: &[u8]| base64::engine::general_purpose::STANDARD.encode(d);
    let req = |channel: &str, name: &str, size: u64, data: &str| {
        frame(
            serde_json::json!({"type": "scan", "channel": channel, "url": "https://x.example/p?q",
                               "name": name, "size": size, "data": data})
            .to_string()
            .as_bytes(),
        )
    };
    let sent = std::cell::RefCell::new(Vec::new());
    let submit = |m: &[u8]| {
        sent.borrow_mut().push(m.to_vec());
        Ok(inbox::Answer::Taken)
    };
    let mut input = req(inbox::PASTE, "", 0, &b64(b"hello"));
    input.extend(req(inbox::UPLOAD, "a.csv", 1 << 30, &b64(b"x,y")));
    // Refused before anything is sent.
    input.extend(req("usb", "", 0, &b64(b"x")));
    input.extend(req(inbox::PASTE, "", 0, "not base64!"));
    input.extend(req(inbox::PASTE, "named", 0, &b64(b"x")));
    let mut out = Vec::new();
    serve(&s, me(), || NOW, submit, &input[..], &mut out).unwrap();
    let r = replies(&out);
    assert_eq!(r[0], serde_json::json!({"type": "scan", "scan": "taken"}));
    assert_eq!(r[1]["scan"], "taken");
    for e in &r[2..] {
        assert_eq!(e["type"], "error", "{e}");
    }
    let sent = sent.into_inner();
    assert_eq!(sent.len(), 2);
    // What reaches the service is a well-formed message, with the size
    // never below what was sent.
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let (h, d) = rt
        .block_on(inbox::read_message(&mut &sent[0][..]))
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        (h.channel.as_str(), h.size, d.as_slice()),
        (inbox::PASTE, 5, &b"hello"[..])
    );
    let (h, _) = rt
        .block_on(inbox::read_message(&mut &sent[1][..]))
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!((h.name.as_str(), h.size, h.len), ("a.csv", 1 << 30, 3));

    // The service's answers pass through; failures say only "unavailable".
    for (answer, said) in [
        (Ok(inbox::Answer::NotCovered), "not_covered"),
        (Ok(inbox::Answer::Refused), "unavailable"),
        (Err(()), "unavailable"),
    ] {
        let submit = |_: &[u8]| answer.map_err(|()| anyhow::anyhow!("down"));
        let mut out = Vec::new();
        serve(
            &s,
            me(),
            || NOW,
            submit,
            &req(inbox::PASTE, "", 0, &b64(b"x"))[..],
            &mut out,
        )
        .unwrap();
        assert_eq!(replies(&out)[0]["scan"], said);
    }

    // Files that aren't the service's (on Unix, owned by someone else),
    // or no service at all: nothing is sent.
    let gone = Store::new(dir.0.join("missing"));
    let mut cases = vec![(&gone, me())];
    if cfg!(unix) {
        cases.push((&s, me() + 1));
    }
    for (store, owner) in cases {
        let called = std::cell::Cell::new(false);
        let submit = |_: &[u8]| {
            called.set(true);
            Ok(inbox::Answer::Taken)
        };
        let mut out = Vec::new();
        serve(
            store,
            owner,
            || NOW,
            submit,
            &req(inbox::PASTE, "", 0, &b64(b"x"))[..],
            &mut out,
        )
        .unwrap();
        assert_eq!(replies(&out)[0]["scan"], "unavailable");
        assert!(!called.get());
    }
}

#[test]
fn the_extension_learns_which_dlp_channels_to_send() {
    use samara_proto::v1::DlpRule;
    let (_d, s) = store("channels");
    enrolled(&s, "compliant", &[]);
    let with = |channels: &[&str]| Policy {
        dlp_rules: vec![DlpRule {
            id: "r".into(),
            detectors: vec!["us_ssn".into()],
            channels: channels.iter().map(|c| c.to_string()).collect(),
            ..Default::default()
        }],
        ..policy(vec![])
    };
    let channels = |p: &Policy| {
        s.save_browser_rules(&BrowserRules::from_policy(p)).unwrap();
        device_state(&s, me(), NOW).dlp_channels
    };
    assert!(
        channels(&policy(vec![])).is_empty(),
        "no rule, nothing sent"
    );
    assert_eq!(channels(&with(&["usb"])), Vec::<String>::new());
    assert_eq!(channels(&with(&[inbox::PASTE])), vec![inbox::PASTE]);
    assert_eq!(
        channels(&with(&[])),
        vec![inbox::UPLOAD, inbox::PASTE],
        "a rule on every channel"
    );
    // A channel the extension doesn't know, from a tampered file, isn't
    // passed on.
    s.save_browser_rules(&BrowserRules {
        dlp_channels: vec!["keylogger".into(), inbox::UPLOAD.into()],
        ..BrowserRules::from_policy(&policy(vec![]))
    })
    .unwrap();
    assert_eq!(
        device_state(&s, me(), NOW).dlp_channels,
        vec![inbox::UPLOAD]
    );
}
