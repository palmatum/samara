// SPDX-License-Identifier: AGPL-3.0-or-later
//! Per-device check exceptions: B4 (admin control, validation, audit,
//! org scoping). A policy admin accepts a required check failing on one
//! device (e.g. Secure Boot on a VM); the device stops counting it, its
//! alert resolves, and revoking or expiry brings both back. See
//! docs/security/boundaries.md and docs/posture.md.

use axum::http::StatusCode;
use samara_e2e::{ADMIN_TOKEN, Agent, Server, admin_call};
use samara_proto::v1::agent_service_client::AgentServiceClient;
use samara_proto::v1::{
    CheckState, ComplianceState, Event, PostureCheck, PostureReport, Severity, event,
};
use serde_json::{Value, json};
use tonic::transport::Channel;

fn auth() -> String {
    format!("Bearer {ADMIN_TOKEN}")
}

async fn call(
    server: &Server,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    admin_call(server, method, uri, Some(&auth()), body).await
}

async fn report(c: &mut AgentServiceClient<Channel>) -> ComplianceState {
    let checks = vec![
        PostureCheck {
            id: "secure_boot".into(),
            title: "Secure Boot".into(),
            state: CheckState::Fail as i32,
            detail: "off".into(),
            severity: Severity::High as i32,
            value: String::new(),
        },
        PostureCheck {
            id: "firewall".into(),
            title: "Firewall".into(),
            state: CheckState::Pass as i32,
            detail: String::new(),
            severity: Severity::High as i32,
            value: String::new(),
        },
    ];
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
        .unwrap()
        .state()
}

async fn open_alerts(server: &Server, org: &str) -> Vec<String> {
    let (s, body) = call(server, "GET", &format!("/api/v1/orgs/{org}/alerts"), None).await;
    assert_eq!(s, StatusCode::OK);
    body.as_array()
        .unwrap()
        .iter()
        .map(|a| a["check_id"].as_str().unwrap().to_string())
        .collect()
}

async fn setup(server: &Server, name: &str) -> (String, String, AgentServiceClient<Channel>) {
    let (org, url) = server.org_with_token(name, None);
    let agent = Agent::new();
    agent.enroll(&url).await.unwrap();
    let c = agent.connect(&server.target()).await.unwrap();
    (org.id, agent.agent_id(), c)
}

#[tokio::test]
async fn an_accepted_failure_stops_counting_until_revoked() {
    let server = Server::start().await;
    let (org, id, mut c) = setup(&server, "Acme").await;
    assert_eq!(report(&mut c).await, ComplianceState::Noncompliant);
    assert_eq!(open_alerts(&server, &org).await, ["secure_boot"]);
    // A second device in the same org, failing the same check.
    let url2 = server.enrollment_url(&org, None);
    let agent2 = Agent::new();
    agent2.enroll(&url2).await.unwrap();
    let id2 = agent2.agent_id();
    let mut c2 = agent2.connect(&server.target()).await.unwrap();
    assert_eq!(report(&mut c2).await, ComplianceState::Noncompliant);
    assert_eq!(
        open_alerts(&server, &org).await,
        ["secure_boot", "secure_boot"]
    );

    let ex = format!("/api/v1/orgs/{org}/exceptions");
    let (s, e) = call(
        &server,
        "POST",
        &ex,
        Some(json!({"agent_id": id, "check": "secure_boot", "reason": "  VM: no Secure Boot  "})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    assert_eq!(e["reason"], "VM: no Secure Boot");
    assert!(e["created_by"].as_str().unwrap().starts_with("admin-token"));
    assert!(e["expires_ms"].is_null());
    let ex_id = e["id"].as_str().unwrap().to_string();

    // Applied at once: its alert resolves without waiting for a report
    // (the other device's stays open).
    assert_eq!(open_alerts(&server, &org).await, ["secure_boot"]);
    let (_, comp) = call(
        &server,
        "GET",
        &format!("/api/v1/orgs/{org}/agents/{id}/compliance"),
        None,
    )
    .await;
    assert_eq!(comp["state"], "compliant");
    assert_eq!(comp["excepted"], json!(["secure_boot"]));
    let sb = comp["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "secure_boot")
        .unwrap();
    assert_eq!(
        (sb["reported"].as_str(), sb["outcome"].as_str()),
        (Some("fail"), Some("excepted"))
    );
    assert!(
        sb["reason"]
            .as_str()
            .unwrap()
            .contains("VM: no Secure Boot")
    );
    let (_, list) = call(&server, "GET", &format!("/api/v1/orgs/{org}/agents"), None).await;
    let state = |list: &Value, id: &str| {
        list.as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"] == id)
            .unwrap()["compliance"]
            .clone()
    };
    assert_eq!(state(&list, &id), "compliant");
    // Only that device: another one failing the same check still counts.
    assert_eq!(state(&list, &id2), "noncompliant");
    // The device is told too, and further reports don't reopen the alert.
    assert_eq!(report(&mut c).await, ComplianceState::Compliant);
    assert_eq!(report(&mut c2).await, ComplianceState::Noncompliant);
    assert_eq!(open_alerts(&server, &org).await, ["secure_boot"]);

    // One in force per device and check.
    let (s, _) = call(
        &server,
        "POST",
        &ex,
        Some(json!({"agent_id": id, "check": "secure_boot", "reason": "again"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Listed, for this device or the org.
    let (_, all) = call(&server, "GET", &ex, None).await;
    assert_eq!(all[0]["state"], "active");
    let (_, mine) = call(&server, "GET", &format!("{ex}?agent={id}"), None).await;
    assert_eq!(mine.as_array().unwrap().len(), 1);
    let (_, none) = call(&server, "GET", &format!("{ex}?agent=other"), None).await;
    assert!(none.as_array().unwrap().is_empty());

    // Revoked: counts again, alert reopens at once, record kept.
    let rv = format!("{ex}/{ex_id}/revoke");
    let (s, _) = call(&server, "POST", &rv, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(
        open_alerts(&server, &org).await,
        ["secure_boot", "secure_boot"]
    );
    let (s, _) = call(&server, "POST", &rv, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, all) = call(&server, "GET", &ex, None).await;
    assert_eq!(all[0]["state"], "revoked");
    assert!(
        all[0]["revoked_by"]
            .as_str()
            .unwrap()
            .starts_with("admin-token")
    );
    assert_eq!(report(&mut c).await, ComplianceState::Noncompliant);

    // Both changes are audited, with who, what and why.
    let (_, audit) = call(&server, "GET", &format!("/api/v1/orgs/{org}/audit"), None).await;
    let entries = audit.as_array().unwrap();
    let created = entries
        .iter()
        .find(|a| a["action"] == "POST /orgs/{org}/exceptions" && a["status"] == 201)
        .expect("create audited");
    assert_eq!(created["detail"]["reason"], "VM: no Secure Boot");
    assert_eq!(created["detail"]["check"], "secure_boot");
    assert_eq!(created["detail"]["agent_id"], id.as_str());
    let revoked = entries
        .iter()
        .find(|a| a["action"] == "POST /orgs/{org}/exceptions/{id}/revoke" && a["status"] == 204)
        .expect("revoke audited");
    assert_eq!(revoked["detail"]["exception_id"], ex_id.as_str());
}

#[tokio::test]
async fn an_expired_exception_counts_again() {
    let server = Server::start().await;
    let (org, id, mut c) = setup(&server, "Acme").await;
    let now = samara_common::now_ms();
    server
        .app
        .store
        .create_exception(&org, &id, "secure_boot", "VM", "x", now - 10, Some(now))
        .unwrap()
        .unwrap();
    assert_eq!(report(&mut c).await, ComplianceState::Noncompliant);
    assert_eq!(open_alerts(&server, &org).await, ["secure_boot"]);
    let (_, all) = call(
        &server,
        "GET",
        &format!("/api/v1/orgs/{org}/exceptions"),
        None,
    )
    .await;
    assert_eq!(all[0]["state"], "expired");

    // With an expiry in days, it is in force until then.
    let (s, e) = call(
        &server,
        "POST",
        &format!("/api/v1/orgs/{org}/exceptions"),
        Some(
            json!({"agent_id": id, "check": "secure_boot", "reason": "VM", "expires_in_days": 30}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let left = e["expires_ms"].as_i64().unwrap() - samara_common::now_ms();
    assert!(
        (29 * 86_400_000..=30 * 86_400_000).contains(&left),
        "{left}"
    );
    assert!(open_alerts(&server, &org).await.is_empty());
}

#[tokio::test]
async fn exception_input_is_validated_and_org_scoped() {
    let server = Server::start().await;
    let (org, id, mut c) = setup(&server, "Acme").await;
    let (other, other_id, _) = setup(&server, "Other").await;
    report(&mut c).await;
    let ex = format!("/api/v1/orgs/{org}/exceptions");
    let ok = json!({"agent_id": id, "check": "secure_boot", "reason": "VM"});
    let with = |k: &str, v: Value| {
        let mut b = ok.clone();
        b[k] = v;
        b
    };
    for (body, why) in [
        (with("check", json!("Secure Boot")), "bad check id"),
        (with("check", json!("")), "empty check id"),
        (with("reason", json!("   ")), "blank reason"),
        (with("reason", json!("x".repeat(501))), "reason too long"),
        (with("reason", json!("a\nb")), "control character"),
        (with("expires_in_days", json!(0)), "zero days"),
        (with("expires_in_days", json!(366)), "over a year"),
        (with("expires_in_days", json!(-1)), "negative days"),
        (with("extra", json!(1)), "unknown field"),
    ] {
        let (s, _) = call(&server, "POST", &ex, Some(body)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{why}");
    }
    // 500 characters (not bytes) is fine.
    let (s, _) = call(
        &server,
        "POST",
        &ex,
        Some(with("reason", json!("é".repeat(500)))),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);

    // Another org's device can't be given one through this org, nor can
    // this org's exception be listed or revoked through the other.
    let (s, _) = call(
        &server,
        "POST",
        &ex,
        Some(with("agent_id", json!(other_id))),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(
        server
            .app
            .store
            .exceptions(&other, None, 10)
            .unwrap()
            .is_empty()
    );
    let mine = server.app.store.exceptions(&org, None, 10).unwrap();
    let (_, listed) = call(
        &server,
        "GET",
        &format!("/api/v1/orgs/{other}/exceptions"),
        None,
    )
    .await;
    assert!(listed.as_array().unwrap().is_empty());
    let rv = format!("/api/v1/orgs/{other}/exceptions/{}/revoke", mine[0].id);
    let (s, _) = call(&server, "POST", &rv, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(
        server.app.store.exceptions(&org, None, 10).unwrap()[0]
            .revoked_ms
            .is_none()
    );
    // Nor for an org that doesn't exist.
    let (s, _) = call(&server, "GET", "/api/v1/orgs/nope/exceptions", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}
