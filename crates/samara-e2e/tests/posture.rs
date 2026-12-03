// SPDX-License-Identifier: AGPL-3.0-or-later
//! Device posture reporting: B2 (only authenticated agents report, for
//! themselves), B4 (admin read access, org scoping) and B8 (reports are
//! untrusted input). See docs/security/boundaries.md and docs/posture.md.

use axum::http::StatusCode;
use samara_e2e::{ADMIN_TOKEN, Agent, Server, admin_call};
use samara_proto::v1::{CheckState, Event, PostureCheck, PostureReport, Severity, event};
use tonic::Code;

fn auth() -> String {
    format!("Bearer {ADMIN_TOKEN}")
}

fn posture_event(checks: Vec<PostureCheck>) -> Event {
    Event {
        id: "p".into(),
        timestamp_ms: samara_common::now_ms(),
        severity: Severity::High as i32,
        kind: Some(event::Kind::PostureReport(PostureReport { checks })),
    }
}

fn pc(id: &str, state: CheckState, detail: &str) -> PostureCheck {
    PostureCheck {
        id: id.into(),
        title: id.into(),
        state: state as i32,
        detail: detail.into(),
        severity: Severity::High as i32,
        ..Default::default()
    }
}

async fn posture(server: &Server, org: &str, agent: &str) -> (StatusCode, serde_json::Value) {
    let uri = format!("/api/v1/orgs/{org}/agents/{agent}/posture");
    admin_call(server, "GET", &uri, Some(&auth()), None).await
}

#[tokio::test]
async fn reported_posture_is_visible_to_admins() {
    let server = Server::start().await;
    let (org, url) = server.org_with_token("Acme", None);
    let agent = Agent::new();
    agent.enroll(&url).await.unwrap();
    let id = agent.agent_id();
    let mut c = agent.connect(&server.target()).await.unwrap();

    assert_eq!(
        posture(&server, &org.id, &id).await.0,
        StatusCode::NOT_FOUND
    );
    let report = posture_event(vec![
        pc(
            "firewall",
            CheckState::Pass,
            "Firewall is enabled. (State = 1)",
        ),
        pc("disk_encryption", CheckState::Fail, "FileVault is Off."),
        pc("sip", CheckState::Warn, "custom"),
    ]);
    c.report_events(tokio_stream::iter([report])).await.unwrap();

    let (status, body) = posture(&server, &org.id, &id).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["checks"][1]["id"], "disk_encryption");
    assert_eq!(body["checks"][1]["state"], "fail");
    assert_eq!(body["checks"][1]["detail"], "FileVault is Off.");
    assert!(body["received_ms"].as_i64().unwrap() > 0);

    let (_, agents) = admin_call(
        &server,
        "GET",
        &format!("/api/v1/orgs/{}/agents", org.id),
        Some(&auth()),
        None,
    )
    .await;
    let p = &agents[0]["posture"];
    assert_eq!(
        (p["pass"].as_u64(), p["fail"].as_u64(), p["warn"].as_u64()),
        (Some(1), Some(1), Some(1))
    );

    // The event log carries a bounded summary, not the raw report.
    let events = server.app.store.events(&org.id, 10).unwrap();
    assert_eq!(
        events[0].summary,
        "posture: 1 fail, 1 warn, 1 pass, 0 unknown"
    );
}

/// Whatever the real agent collects on this OS must pass server validation
/// (on Windows/macOS CI runners this exercises the live checks).
#[tokio::test]
async fn real_agent_checks_are_accepted() {
    let server = Server::start().await;
    let (org, url) = server.org_with_token("Acme", None);
    let agent = Agent::new();
    agent.enroll(&url).await.unwrap();
    let mut c = agent.connect(&server.target()).await.unwrap();
    let checks = samara_agent::posture::collect().await;
    let n = checks.len();
    // Catch parser drift on real OSes: checks that need no special
    // privileges must produce a real answer, not UNKNOWN.
    let must_resolve: &[&str] = if cfg!(target_os = "macos") {
        &[
            "firewall",
            "firewall_stealth",
            "sip",
            "gatekeeper",
            "os_version",
        ]
    } else if cfg!(windows) {
        &["firewall", "uac", "os_version"]
    } else {
        &[]
    };
    for id in must_resolve {
        let c = checks
            .iter()
            .find(|c| c.id == *id)
            .unwrap_or_else(|| panic!("missing {id}"));
        assert_ne!(c.state(), CheckState::Unknown, "{id}: {}", c.detail);
    }
    c.report_events(tokio_stream::iter([posture_event(checks)]))
        .await
        .unwrap();
    let (status, body) = posture(&server, &org.id, &agent.agent_id()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["checks"].as_array().unwrap().len(), n);
}

#[tokio::test]
async fn malformed_reports_are_dropped_alone_and_do_not_replace_good_posture() {
    let server = Server::start().await;
    let (org, url) = server.org_with_token("Acme", None);
    let agent = Agent::new();
    agent.enroll(&url).await.unwrap();
    let id = agent.agent_id();
    let mut c = agent.connect(&server.target()).await.unwrap();
    let good = posture_event(vec![pc("firewall", CheckState::Pass, "ok")]);
    c.report_events(tokio_stream::iter([good])).await.unwrap();

    let too_many: Vec<_> = (0..=samara_server::posture::MAX_CHECKS)
        .map(|i| pc(&format!("c{i}"), CheckState::Pass, ""))
        .collect();
    let bad_reports = [
        vec![],
        too_many,
        vec![pc("../../etc", CheckState::Fail, "")],
        vec![pc("Firewall", CheckState::Fail, "")],
        vec![
            pc("dup", CheckState::Pass, ""),
            pc("dup", CheckState::Fail, ""),
        ],
    ];
    let n_bad = bad_reports.len();
    for checks in bad_reports {
        // The bad report is dropped on its own; the rest of the stream (here
        // a DLP-style event) still lands.
        let other = Event {
            id: "other".into(),
            ..Default::default()
        };
        c.report_events(tokio_stream::iter([posture_event(checks), other]))
            .await
            .unwrap();
    }
    let events = server.app.store.events(&org.id, 100).unwrap();
    let rejected = events
        .iter()
        .filter(|e| e.summary.starts_with("invalid posture report"))
        .count();
    assert_eq!(rejected, n_bad);
    assert_eq!(events.iter().filter(|e| e.id == "other").count(), n_bad);
    let (_, body) = posture(&server, &org.id, &id).await;
    assert_eq!(body["checks"].as_array().unwrap().len(), 1);
    assert_eq!(body["checks"][0]["state"], "pass");
}

#[tokio::test]
async fn hostile_text_and_enums_are_neutralised() {
    let server = Server::start().await;
    let (org, url) = server.org_with_token("Acme", None);
    let agent = Agent::new();
    agent.enroll(&url).await.unwrap();
    let mut c = agent.connect(&server.target()).await.unwrap();
    let mut check = pc(
        "firewall",
        CheckState::Pass,
        &format!("\x1b[2J\x1b]0;owned\x07{}", "A".repeat(1 << 20)),
    );
    check.state = 77;
    check.title = "<script>\r\nInjected: log line".into();
    let mut ev = posture_event(vec![check]);
    ev.id = format!("\n{}", "x".repeat(10_000));
    c.report_events(tokio_stream::iter([ev])).await.unwrap();

    let (_, body) = posture(&server, &org.id, &agent.agent_id()).await;
    let ch = &body["checks"][0];
    assert_eq!(
        ch["state"], "unknown",
        "unknown enum values must not read as pass"
    );
    let text = format!(
        "{}{}",
        ch["title"].as_str().unwrap(),
        ch["detail"].as_str().unwrap()
    );
    assert!(!text.chars().any(char::is_control), "{text:?}");
    assert!(ch["detail"].as_str().unwrap().chars().count() <= 300);
    let stored = &server.app.store.events(&org.id, 1).unwrap()[0];
    assert!(stored.id.chars().count() <= 64 && !stored.id.contains('\n'));
}

#[tokio::test]
async fn posture_is_org_scoped_and_unauthenticated_reports_fail() {
    let server = Server::start().await;
    let (org_a, url_a) = server.org_with_token("Acme", None);
    let (org_b, _) = server.org_with_token("Other", None);
    let agent = Agent::new();
    agent.enroll(&url_a).await.unwrap();
    let id = agent.agent_id();
    let mut c = agent.connect(&server.target()).await.unwrap();
    let report = || posture_event(vec![pc("firewall", CheckState::Pass, "ok")]);
    c.report_events(tokio_stream::iter([report()]))
        .await
        .unwrap();

    assert_eq!(posture(&server, &org_a.id, &id).await.0, StatusCode::OK);
    // Same agent id under another org's path: indistinguishable from absent.
    assert_eq!(
        posture(&server, &org_b.id, &id).await.0,
        StatusCode::NOT_FOUND
    );

    // A connection without a client certificate cannot report posture.
    let (mut anon, _) = samara_agent::transport::connect_pinned(
        &server.target(),
        samara_agent::transport::CaPin::parse(server.pin()).unwrap(),
    )
    .await
    .unwrap();
    let err = anon
        .report_events(tokio_stream::iter([report()]))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);

    // A revoked agent can no longer update its posture, not even on a
    // stream it opened before revocation.
    assert!(server.app.store.revoke_agent(&org_a.id, &id).unwrap());
    assert!(
        server
            .app
            .store
            .set_posture(
                &id,
                samara_server::posture::validate(
                    PostureReport {
                        checks: vec![pc("firewall", CheckState::Fail, "")]
                    },
                    0,
                    0,
                )
                .unwrap()
            )
            .unwrap()
            .is_none()
    );
    let mut fail = report();
    if let Some(event::Kind::PostureReport(r)) = &mut fail.kind {
        r.checks[0].state = CheckState::Fail as i32;
    }
    assert!(c.report_events(tokio_stream::iter([fail])).await.is_err());
    let (_, body) = posture(&server, &org_a.id, &id).await;
    assert_eq!(body["checks"][0]["state"], "pass");
}

#[tokio::test]
async fn policy_carries_posture_interval() {
    let server = Server::start().await;
    let (org, url) = server.org_with_token("Acme", None);
    let uri = format!("/api/v1/orgs/{}/policy", org.id);
    let (s, _) = admin_call(
        &server,
        "PUT",
        &uri,
        Some(&auth()),
        Some(serde_json::json!({"posture_interval_secs": 3600})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, doc) = admin_call(&server, "GET", &uri, Some(&auth()), None).await;
    assert_eq!(doc["posture_interval_secs"], 3600);

    let agent = Agent::new();
    agent.enroll(&url).await.unwrap();
    let mut c = agent.connect(&server.target()).await.unwrap();
    let p = c
        .get_policy(samara_proto::v1::GetPolicyRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(p.posture_interval_secs, 3600);
}
