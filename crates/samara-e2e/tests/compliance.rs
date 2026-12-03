// SPDX-License-Identifier: AGPL-3.0-or-later
//! Compliance policy and posture alerts: B4 (admin control, org scoping),
//! B7 (tenant isolation) and B8 (agent input can't flood alerts). See
//! docs/security/boundaries.md and docs/posture.md.

use axum::http::StatusCode;
use samara_e2e::{ADMIN_TOKEN, Agent, Server, admin_call};
use samara_proto::v1::agent_service_client::AgentServiceClient;
use samara_proto::v1::{
    CheckState, ComplianceState, Event, HeartbeatRequest, PostureCheck, PostureReport, Severity,
    event,
};
use serde_json::{Value, json};
use tonic::transport::Channel;

fn auth() -> String {
    format!("Bearer {ADMIN_TOKEN}")
}

async fn get(server: &Server, uri: &str) -> (StatusCode, Value) {
    admin_call(server, "GET", uri, Some(&auth()), None).await
}

async fn put_compliance(server: &Server, org: &str, body: Value) -> (StatusCode, Value) {
    let uri = format!("/api/v1/orgs/{org}/compliance");
    admin_call(server, "PUT", &uri, Some(&auth()), Some(body)).await
}

fn pc(id: &str, state: CheckState, severity: Severity, value: &str) -> PostureCheck {
    PostureCheck {
        id: id.into(),
        title: id.into(),
        state: state as i32,
        detail: format!("{id} detail"),
        severity: severity as i32,
        value: value.into(),
    }
}

async fn report(
    c: &mut AgentServiceClient<Channel>,
    checks: Vec<PostureCheck>,
) -> Option<samara_proto::v1::ComplianceSummary> {
    let ev = Event {
        id: "p".into(),
        timestamp_ms: samara_common::now_ms(),
        severity: Severity::Info as i32,
        kind: Some(event::Kind::PostureReport(PostureReport { checks })),
    };
    c.report_events(tokio_stream::iter([ev]))
        .await
        .unwrap()
        .into_inner()
        .compliance
}

async fn alerts(server: &Server, org: &str, status: &str) -> Vec<Value> {
    let (s, body) = get(
        server,
        &format!("/api/v1/orgs/{org}/alerts?status={status}"),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    body.as_array().unwrap().clone()
}

async fn setup(server: &Server, name: &str) -> (String, String, AgentServiceClient<Channel>) {
    let (org, url) = server.org_with_token(name, None);
    let agent = Agent::new();
    agent.enroll(&url).await.unwrap();
    let c = agent.connect(&server.target()).await.unwrap();
    (org.id, agent.agent_id(), c)
}

#[tokio::test]
async fn failing_required_check_opens_alert_and_recovery_resolves_it() {
    let server = Server::start().await;
    let (org, id, mut c) = setup(&server, "Acme").await;

    let fail = || {
        vec![
            pc("disk_encryption", CheckState::Fail, Severity::High, ""),
            pc("firewall_stealth", CheckState::Fail, Severity::Low, ""), // advisory by default
        ]
    };
    report(&mut c, fail()).await;
    let open = alerts(&server, &org, "open").await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0]["check_id"], "disk_encryption");
    assert_eq!(open[0]["severity"], "high");
    assert_eq!(open[0]["agent_id"], id.as_str());

    // Repeated failing reports don't duplicate the open alert.
    report(&mut c, fail()).await;
    assert_eq!(alerts(&server, &org, "open").await.len(), 1);

    let (_, comp) = get(
        &server,
        &format!("/api/v1/orgs/{org}/agents/{id}/compliance"),
    )
    .await;
    assert_eq!(comp["state"], "noncompliant");
    assert_eq!(comp["failing"], json!(["disk_encryption"]));
    let hb = c
        .heartbeat(HeartbeatRequest::default())
        .await
        .unwrap()
        .into_inner();
    let summary = hb.compliance.unwrap();
    assert_eq!(summary.state(), ComplianceState::Noncompliant);
    assert_eq!(summary.failing_check_ids, vec!["disk_encryption"]);

    // Fixed on the device: alert resolves, device is compliant, and the
    // upload response already carries the new verdict.
    let after = report(
        &mut c,
        vec![pc("disk_encryption", CheckState::Pass, Severity::High, "")],
    )
    .await
    .expect("posture upload returns the verdict");
    assert_eq!(after.state(), ComplianceState::Compliant);
    // A stream without a posture report carries no verdict.
    let plain = c
        .report_events(tokio_stream::iter([Event {
            id: "e".into(),
            ..Default::default()
        }]))
        .await
        .unwrap()
        .into_inner();
    assert!(plain.compliance.is_none());
    assert!(alerts(&server, &org, "open").await.is_empty());
    let resolved = alerts(&server, &org, "resolved").await;
    assert!(resolved[0]["resolved_ms"].as_i64().is_some());
    let (_, list) = get(&server, &format!("/api/v1/orgs/{org}/agents")).await;
    assert_eq!(list[0]["compliance"], "compliant");

    // Acknowledge is audited and org-scoped.
    let alert_id = resolved[0]["id"].as_str().unwrap();
    let ack = format!("/api/v1/orgs/{org}/alerts/{alert_id}/acknowledge");
    let (s, _) = admin_call(&server, "POST", &ack, Some(&auth()), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(
        alerts(&server, &org, "all").await[0]["acknowledged_ms"]
            .as_i64()
            .is_some()
    );
}

#[tokio::test]
async fn ignoring_a_check_resolves_its_alerts_and_shows_on_the_agent() {
    let server = Server::start().await;
    let (org, _, mut c) = setup(&server, "Acme").await;
    report(
        &mut c,
        vec![pc("firewall", CheckState::Fail, Severity::High, "")],
    )
    .await;
    assert_eq!(alerts(&server, &org, "open").await.len(), 1);

    // A rule for another platform doesn't apply to this agent (which reports
    // the host OS: Linux, macOS or Windows in CI).
    let other = if cfg!(windows) { "macos" } else { "windows" };
    let (s, v) = put_compliance(
        &server,
        &org,
        json!({"rules": [{"check": "firewall", "platform": other, "mode": "ignore"}]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["version"], 1);
    assert_eq!(alerts(&server, &org, "open").await.len(), 1);

    // The org accepts it everywhere: re-evaluated immediately.
    let (s, _) = put_compliance(
        &server,
        &org,
        json!({"rules": [{"check": "firewall", "mode": "ignore"}]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(alerts(&server, &org, "open").await.is_empty());
    let hb = c
        .heartbeat(HeartbeatRequest::default())
        .await
        .unwrap()
        .into_inner();
    let summary = hb.compliance.unwrap();
    assert_eq!(summary.state(), ComplianceState::Compliant);
    assert_eq!(summary.ignored_check_ids, vec!["firewall"]);

    // Advisory: visible, but never an alert.
    put_compliance(
        &server,
        &org,
        json!({"rules": [{"check": "firewall", "mode": "advisory"}]}),
    )
    .await;
    report(
        &mut c,
        vec![pc("firewall", CheckState::Fail, Severity::High, "")],
    )
    .await;
    assert!(alerts(&server, &org, "open").await.is_empty());
}

#[tokio::test]
async fn org_thresholds_override_agent_judgement() {
    let server = Server::start().await;
    let (org, id, mut c) = setup(&server, "Acme").await;
    report(
        &mut c,
        vec![
            pc("os_version", CheckState::Pass, Severity::Medium, "27.0.1"),
            pc("screen_lock", CheckState::Pass, Severity::Medium, "600"),
        ],
    )
    .await;
    let uri = format!("/api/v1/orgs/{org}/agents/{id}/compliance");
    assert_eq!(get(&server, &uri).await.1["state"], "compliant");

    put_compliance(
        &server,
        &org,
        json!({
            "min_os_version": {"macos": "27.2.1", "windows": "27.2.1"},
            "max_screen_lock_secs": 300
        }),
    )
    .await;
    let e = get(&server, &uri).await.1;
    assert_eq!(e["state"], "noncompliant");
    // Minimum versions are per platform: they apply on the macOS/Windows CI
    // runners, not to a Linux test agent.
    let expected = if cfg!(any(target_os = "macos", windows)) {
        json!(["os_version", "screen_lock"])
    } else {
        json!(["screen_lock"])
    };
    assert_eq!(e["failing"], expected);
    let lock = &e["checks"][1];
    assert_eq!(
        (lock["reported"].as_str(), lock["outcome"].as_str()),
        (Some("pass"), Some("fail"))
    );
    assert!(lock["reason"].as_str().unwrap().contains("300"));
    let open = alerts(&server, &org, "open").await;
    let lock_alert = open
        .iter()
        .find(|a| a["check_id"] == "screen_lock")
        .unwrap();
    assert!(lock_alert["detail"].as_str().unwrap().contains("300"));
}

#[tokio::test]
async fn unknown_can_be_made_noncompliant() {
    let server = Server::start().await;
    let (org, id, mut c) = setup(&server, "Acme").await;
    report(
        &mut c,
        vec![pc(
            "disk_encryption",
            CheckState::Unknown,
            Severity::High,
            "",
        )],
    )
    .await;
    let uri = format!("/api/v1/orgs/{org}/agents/{id}/compliance");
    assert_eq!(get(&server, &uri).await.1["state"], "unknown");
    assert!(alerts(&server, &org, "open").await.is_empty());
    put_compliance(&server, &org, json!({"unknown_is_noncompliant": true})).await;
    assert_eq!(get(&server, &uri).await.1["state"], "noncompliant");
    assert_eq!(alerts(&server, &org, "open").await.len(), 1);
}

#[tokio::test]
async fn a_flapping_agent_cannot_flood_alerts() {
    let server = Server::start().await;
    let (org, _, mut c) = setup(&server, "Acme").await;
    let limit = samara_server::store::MAX_NEW_ALERTS_PER_AGENT_PER_HOUR;
    for _ in 0..limit + 10 {
        report(
            &mut c,
            vec![pc("firewall", CheckState::Fail, Severity::High, "")],
        )
        .await;
        report(
            &mut c,
            vec![pc("firewall", CheckState::Pass, Severity::High, "")],
        )
        .await;
    }
    assert_eq!(alerts(&server, &org, "all").await.len(), limit);
}

#[tokio::test]
async fn compliance_and_alerts_are_org_scoped() {
    let server = Server::start().await;
    let (org_a, id_a, mut c) = setup(&server, "Acme").await;
    let (org_b, _, _) = setup(&server, "Other").await;
    report(
        &mut c,
        vec![pc("firewall", CheckState::Fail, Severity::High, "")],
    )
    .await;
    let alert_id = alerts(&server, &org_a, "open").await[0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    assert!(alerts(&server, &org_b, "all").await.is_empty());
    let ack = format!("/api/v1/orgs/{org_b}/alerts/{alert_id}/acknowledge");
    let (s, _) = admin_call(&server, "POST", &ack, Some(&auth()), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = get(
        &server,
        &format!("/api/v1/orgs/{org_b}/agents/{id_a}/compliance"),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Org B ignoring firewall doesn't touch org A's alert.
    put_compliance(
        &server,
        &org_b,
        json!({"rules": [{"check": "firewall", "mode": "ignore"}]}),
    )
    .await;
    assert_eq!(alerts(&server, &org_a, "open").await.len(), 1);

    // Revoking the agent resolves its alerts.
    let revoke = format!("/api/v1/orgs/{org_a}/agents/{id_a}/revoke");
    let (s, _) = admin_call(&server, "POST", &revoke, Some(&auth()), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(alerts(&server, &org_a, "open").await.is_empty());
}

#[tokio::test]
async fn compliance_policy_input_is_validated() {
    let server = Server::start().await;
    let (org, _, _) = setup(&server, "Acme").await;
    let bad = [
        json!({"rules": [{"check": "Fire Wall", "mode": "ignore"}]}),
        json!({"rules": [{"check": "firewall", "mode": "disable"}]}),
        json!({"rules": [{"check": "firewall", "platform": "linux", "mode": "ignore"}]}),
        json!({"rules": [{"check": "firewall", "mode": "ignore"}, {"check": "firewall", "mode": "required"}]}),
        json!({"min_os_version": {"macos": "latest"}}),
        json!({"max_screen_lock_secs": 0}),
        json!({"stale_after_secs": 10}),
        json!({"unknwon_is_noncompliant": true}), // typo'd field must not be silently ignored
        json!({"version": 99, "rules": [], "extra": 1}),
    ];
    for b in bad {
        let (s, _) = put_compliance(&server, &org, b.clone()).await;
        assert!(s.is_client_error(), "{b} -> {s}");
    }
    let (_, cur) = get(&server, &format!("/api/v1/orgs/{org}/compliance")).await;
    assert_eq!(cur["version"], 0, "rejected policies must not be stored");
    let (s, _) = put_compliance(&server, "no-such-org", json!({})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = get(&server, &format!("/api/v1/orgs/{org}/alerts?status=bogus")).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
}

/// B8: one stream full of posture reports is applied once (the newest), so
/// an agent can't burn server time re-evaluating thousands of reports.
#[tokio::test]
async fn only_the_newest_posture_report_in_a_stream_is_applied() {
    let server = Server::start().await;
    let (org, id, mut c) = setup(&server, "Acme").await;
    let ev = |state: CheckState| Event {
        id: "p".into(),
        timestamp_ms: samara_common::now_ms(),
        severity: Severity::Info as i32,
        kind: Some(event::Kind::PostureReport(PostureReport {
            checks: vec![pc("disk_encryption", state, Severity::High, "")],
        })),
    };
    let mut evs: Vec<Event> = (0..500)
        .map(|i| {
            ev(if i % 2 == 0 {
                CheckState::Fail
            } else {
                CheckState::Pass
            })
        })
        .collect();
    evs.push(ev(CheckState::Fail));
    let resp = c
        .report_events(tokio_stream::iter(evs))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.accepted, 501);
    assert_eq!(
        resp.compliance.unwrap().state(),
        ComplianceState::Noncompliant
    );
    // One evaluation: one alert, never resolved and re-opened.
    assert_eq!(alerts(&server, &org, "all").await.len(), 1);
    let (_, p) = get(&server, &format!("/api/v1/orgs/{org}/agents/{id}/posture")).await;
    assert_eq!(p["checks"][0]["state"], "fail");
    let (_, events) = get(&server, &format!("/api/v1/orgs/{org}/events")).await;
    let posture_events = events
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| {
            e["summary"]
                .as_str()
                .is_some_and(|s| s.starts_with("posture:"))
        })
        .count();
    assert_eq!(posture_events, 1);
}

#[tokio::test]
async fn unknown_rule_ids_are_accepted_with_a_warning() {
    let server = Server::start().await;
    let (org, _, _) = setup(&server, "Acme").await;
    let (s, body) = put_compliance(
        &server,
        &org,
        json!({"rules": [{"check": "firewall_stelth", "mode": "required"}]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        body["warnings"][0]
            .as_str()
            .unwrap()
            .contains("firewall_stelth")
    );
    let (_, body) = put_compliance(&server, &org, json!({"rules": []})).await;
    assert_eq!(body["warnings"], json!([]));
}
