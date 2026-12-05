// SPDX-License-Identifier: AGPL-3.0-or-later
//! Fixture for the browser test of the web console (boundary B4):
//! `scripts/console-browser-test.mjs` drives headless Chrome against it.
//!
//! Every endpoint-controlled string (hostname, OS version, check title and
//! detail) is an XSS payload. Run with:
//!
//! ```sh
//! SAMARA_CONSOLE_FIXTURE=/tmp/fixture.json \
//!   cargo test -p samara-e2e --test console_browser -- --ignored &
//! node scripts/console-browser-test.mjs /tmp/fixture.json
//! ```

use samara_e2e::{ADMIN_TOKEN, Agent, Server};
use samara_proto::v1::{
    Action, BrowserPolicy, CheckState, DlpClassifier, DlpMatch, DlpRule, DlpViolation, Event,
    HeartbeatRequest, HostInfo, Platform, Policy, PostureCheck, PostureReport, ProcessInfo,
    ProcessStart, SessionEvent, Severity, UrlRule, event, session_event, url_rule,
};

/// Each payload sets `window.__xss` if it ever runs.
const PAYLOADS: [&str; 4] = [
    "<img src=x onerror=\"window.__xss=1\">",
    "<script>window.__xss=2</script>",
    "\"><svg onload=window.__xss=3>",
    "javascript:window.__xss=4",
];

#[tokio::test]
#[ignore = "fixture for scripts/console-browser-test.mjs"]
async fn console_browser_fixture() {
    let Ok(out) = std::env::var("SAMARA_CONSOLE_FIXTURE") else {
        panic!("set SAMARA_CONSOLE_FIXTURE to the path for the fixture description");
    };
    // Every payload goes into every field the console shows, so the browser
    // test can check each place on its own. Check titles are capped at 100
    // characters, so each check carries one payload instead.
    let all = PAYLOADS.join(" ");
    let server = Server::start().await;
    let (org, url) = server.org_with_token(&all, None);
    let agent = Agent::new();
    agent.enroll(&url).await.unwrap();
    let mut c = agent.connect(&server.target()).await.unwrap();
    c.heartbeat(HeartbeatRequest {
        host: Some(HostInfo {
            hostname: all.clone(),
            os_version: all.clone(),
            platform: Platform::Windows as i32,
            agent_version: all.clone(),
            ..Default::default()
        }),
        ..Default::default()
    })
    .await
    .unwrap();
    let checks = ["firewall", "disk_encryption", "screen_lock", "antivirus"]
        .iter()
        .zip(PAYLOADS)
        .map(|(id, p)| PostureCheck {
            id: (*id).into(),
            title: p.into(),
            state: CheckState::Fail as i32,
            detail: p.into(),
            severity: Severity::High as i32,
            value: String::new(),
        })
        .collect();
    // And a detection, whose detail carries the payloads in a command line.
    let shadow = event::Kind::ProcessStart(ProcessStart {
        process: Some(ProcessInfo {
            executable: r"C:\Windows\System32\vssadmin.exe".into(),
            argv: vec![
                "vssadmin".into(),
                "delete".into(),
                "shadows".into(),
                all.clone(),
            ],
            user: all.clone(),
            ..Default::default()
        }),
    });
    // A DLP policy whose names are payloads (set directly: the API would
    // accept them, as they have no control characters, but this keeps the
    // fixture independent of validation), with collectors that a save from
    // the DLP form must keep.
    server
        .app
        .store
        .set_policy(
            &org.id,
            Policy {
                collectors: vec!["process".into()],
                posture_interval_secs: 600,
                dlp_classifiers: vec![DlpClassifier {
                    id: "employee_id".into(),
                    name: PAYLOADS[1].into(),
                    pattern: PAYLOADS[2].into(),
                    secret: false,
                }],
                dlp_rules: vec![DlpRule {
                    id: "phi".into(),
                    name: PAYLOADS[0].into(),
                    detectors: vec!["us_ssn".into(), "employee_id".into()],
                    min_matches: 1,
                    action: Action::Audit as i32,
                    severity: Severity::High as i32,
                    channels: vec!["usb".into()],
                }],
                // Browser rules too: the DLP form's save must keep them.
                browser: Some(BrowserPolicy {
                    url_rules: vec![UrlRule {
                        id: "emr".into(),
                        name: PAYLOADS[3].into(),
                        r#match: url_rule::Match::Regex as i32,
                        pattern: PAYLOADS[1].into(),
                        when: url_rule::When::NotCompliant as i32,
                        message: PAYLOADS[0].into(),
                    }],
                    manage: None,
                }),
                ..Default::default()
            },
        )
        .unwrap();
    // A DLP finding: path, user and samples are payloads.
    let finding = event::Kind::DlpViolation(DlpViolation {
        channel: "usb".into(),
        resource: all.clone(),
        matches: vec![
            DlpMatch {
                rule_id: "phi".into(),
                detector: "us_ssn".into(),
                count: 3,
                samples: PAYLOADS[..2].iter().map(|p| (*p).into()).collect(),
                ..Default::default()
            },
            DlpMatch {
                rule_id: "phi".into(),
                detector: "employee_id".into(),
                count: 1,
                samples: PAYLOADS[2..].iter().map(|p| (*p).into()).collect(),
                ..Default::default()
            },
        ],
        process: Some(ProcessInfo {
            user: all.clone(),
            ..Default::default()
        }),
        truncated: true,
        ..Default::default()
    });
    c.report_events(tokio_stream::iter([
        Event {
            id: "dlp".into(),
            timestamp_ms: samara_common::now_ms(),
            severity: Severity::Info as i32,
            kind: Some(finding),
        },
        Event {
            id: "p".into(),
            timestamp_ms: samara_common::now_ms(),
            severity: Severity::Info as i32,
            kind: Some(event::Kind::PostureReport(PostureReport { checks })),
        },
        Event {
            id: "d".into(),
            timestamp_ms: samara_common::now_ms(),
            severity: Severity::Info as i32,
            kind: Some(shadow),
        },
        // A failed sign-in, every free-text field a payload.
        Event {
            id: "s".into(),
            timestamp_ms: samara_common::now_ms(),
            severity: Severity::Info as i32,
            kind: Some(event::Kind::Session(SessionEvent {
                kind: session_event::Kind::LogonFailed as i32,
                user: all.clone(),
                method: "ssh".into(),
                source: all.clone(),
                detail: all.clone(),
                session_id: all.clone(),
            })),
        },
    ]))
    .await
    .unwrap();
    std::fs::write(
        &out,
        serde_json::json!({
            "url": format!("http://{}/", server.admin_addr),
            "token": ADMIN_TOKEN,
            "org": org.id,
            "payloads": PAYLOADS,
        })
        .to_string(),
    )
    .unwrap();
    // Serve until the browser test is done (it deletes the file).
    while std::path::Path::new(&out).exists() {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}
