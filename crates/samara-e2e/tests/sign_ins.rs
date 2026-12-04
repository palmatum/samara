// SPDX-License-Identifier: AGPL-3.0-or-later
//! Device sign-in activity: B8 (agent-reported sign-ins are cleaned,
//! bounded and can't be future-dated), B4/B7 (read through the admin API,
//! org-scoped) and the threshold detection on repeated failures. See
//! docs/security/boundaries.md and docs/sign-ins.md.

use std::sync::atomic::{AtomicU64, Ordering};

use axum::http::StatusCode;
use samara_e2e::{ADMIN_TOKEN, Agent, Server, admin_call};
use samara_proto::v1::agent_service_client::AgentServiceClient;
use samara_proto::v1::{Event, SessionEvent, Severity, event, session_event::Kind};
use serde_json::{Value, json};
use tonic::transport::Channel;

async fn call(
    server: &Server,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    admin_call(
        server,
        method,
        uri,
        Some(&format!("Bearer {ADMIN_TOKEN}")),
        body,
    )
    .await
}

static NEXT: AtomicU64 = AtomicU64::new(0);

fn session(kind: Kind, user: &str, method: &str, at: i64) -> Event {
    Event {
        id: format!("s{}", NEXT.fetch_add(1, Ordering::Relaxed)),
        timestamp_ms: at,
        severity: Severity::Info as i32,
        kind: Some(event::Kind::Session(SessionEvent {
            kind: kind as i32,
            user: user.into(),
            method: method.into(),
            source: "203.0.113.7".into(),
            detail: "wrong password".into(),
            session_id: String::new(),
        })),
    }
}

async fn send(c: &mut AgentServiceClient<Channel>, events: Vec<Event>) {
    c.report_events(tokio_stream::iter(events)).await.unwrap();
}

async fn setup(server: &Server, name: &str) -> (String, String, AgentServiceClient<Channel>) {
    let (org, url) = server.org_with_token(name, None);
    let agent = Agent::new();
    agent.enroll(&url).await.unwrap();
    let c = agent.connect(&server.target()).await.unwrap();
    (org.id, agent.agent_id(), c)
}

/// Open detection alerts: (key, hits, detail).
async fn alerts(server: &Server, org: &str) -> Vec<(String, u64, String)> {
    let (s, body) = call(server, "GET", &format!("/api/v1/orgs/{org}/alerts"), None).await;
    assert_eq!(s, StatusCode::OK);
    body.as_array()
        .unwrap()
        .iter()
        .map(|a| {
            (
                a["check_id"].as_str().unwrap().to_string(),
                a["hits"].as_u64().unwrap(),
                a["detail"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[tokio::test]
async fn sign_ins_are_recorded_and_listed_per_device() {
    let server = Server::start().await;
    let (org, id, mut c) = setup(&server, "Acme").await;
    let now = samara_common::now_ms();
    send(
        &mut c,
        vec![
            session(Kind::Logon, "alice", "console", now - 2_000),
            session(Kind::Lock, "alice", "console", now - 1_000),
            session(Kind::Unlock, "alice", "console", now - 500),
            session(Kind::LogonFailed, "bob", "ssh", now),
        ],
    )
    .await;
    let (s, list) = call(
        &server,
        "GET",
        &format!("/api/v1/orgs/{org}/sign-ins?agent={id}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let kinds: Vec<&str> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["logon_failed", "unlock", "lock", "logon"]);
    let r = &list[0];
    assert_eq!(r["user"], "bob");
    assert_eq!(r["method"], "ssh");
    assert_eq!(r["source"], "203.0.113.7");
    assert_eq!(r["detail"], "wrong password");
    assert_eq!(r["agent_id"], id.as_str());
    // Also in the event log, as a readable line.
    let (_, events) = call(&server, "GET", &format!("/api/v1/orgs/{org}/events"), None).await;
    assert!(
        events.as_array().unwrap().iter().any(|e| e["summary"]
            == "sign-in: bob sign-in failed via ssh from 203.0.113.7 (wrong password)"),
        "{events}"
    );
    // One failure is no alert.
    assert!(alerts(&server, &org).await.is_empty());
    // Limits are bounded.
    let (s, one) = call(
        &server,
        "GET",
        &format!("/api/v1/orgs/{org}/sign-ins?limit=1"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(one.as_array().unwrap().len(), 1);
    let (s, _) = call(
        &server,
        "GET",
        &format!("/api/v1/orgs/{org}/sign-ins?limit=-1"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // However many are asked for, at most 1000 come back.
    send(
        &mut c,
        (0..1_100)
            .map(|i| session(Kind::Logon, "alice", "console", now - 10_000 + i))
            .collect(),
    )
    .await;
    let (s, many) = call(
        &server,
        "GET",
        &format!("/api/v1/orgs/{org}/sign-ins?limit=1000000"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(many.as_array().unwrap().len(), 1_000);
}

#[tokio::test]
async fn repeated_failures_raise_one_alert_across_streams() {
    let server = Server::start().await;
    let (org, _, mut c) = setup(&server, "Acme").await;
    let now = samara_common::now_ms();
    // Four failures, then a fifth in a later stream: counted together.
    send(
        &mut c,
        (0..4)
            .map(|i| session(Kind::LogonFailed, "admin", "ssh", now - 60_000 + i))
            .collect(),
    )
    .await;
    assert!(alerts(&server, &org).await.is_empty());
    send(
        &mut c,
        vec![session(Kind::ElevationFailed, "root", "sudo", now)],
    )
    .await;
    let open = alerts(&server, &org).await;
    assert_eq!(open.len(), 1, "{open:?}");
    let (key, hits, detail) = &open[0];
    assert_eq!(key, "rule:failed_sign_ins");
    assert_eq!(*hits, 1);
    assert!(
        detail.starts_with("5 in 10 minutes: admin, root via ssh, sudo"),
        "{detail}"
    );
    // More failures add to the open alert instead of opening others.
    send(
        &mut c,
        (0..3)
            .map(|i| session(Kind::LogonFailed, "admin", "ssh", now + i))
            .collect(),
    )
    .await;
    let open = alerts(&server, &org).await;
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].1, 2);
    // Successful sign-ins never count.
    let (org2, _, mut c2) = setup(&server, "Calm").await;
    send(
        &mut c2,
        (0..20)
            .map(|i| session(Kind::Logon, "alice", "console", now + i))
            .collect(),
    )
    .await;
    assert!(alerts(&server, &org2).await.is_empty());
}

#[tokio::test]
async fn the_failure_rule_can_be_turned_off_and_tuned() {
    let server = Server::start().await;
    let (org, _, mut c) = setup(&server, "Acme").await;
    let (s, _) = call(
        &server,
        "PUT",
        &format!("/api/v1/orgs/{org}/detections"),
        Some(json!({
            "disabled_builtin": ["failed_sign_ins"],
            "rules": [
                {"id": "rdp_any", "title": "Remote desktop sign-in", "severity": "low",
                 "sign_in": {"kind": ["logon"], "method": ["remote_desktop"]}},
                {"id": "two_fails", "title": "Two failures", "severity": "high",
                 "sign_in": {"kind": ["logon_failed"], "user": ["svc-*"],
                             "at_least": 2, "within_minutes": 1}}
            ]
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let now = samara_common::now_ms();
    // Five failures for other users: the built-in rule is off.
    send(
        &mut c,
        (0..5)
            .map(|i| session(Kind::LogonFailed, "alice", "ssh", now + i))
            .collect(),
    )
    .await;
    assert!(alerts(&server, &org).await.is_empty());
    // Two for a service account more than a minute apart: not yet.
    send(
        &mut c,
        vec![
            session(Kind::LogonFailed, "svc-backup", "network", now - 120_000),
            session(Kind::LogonFailed, "svc-backup", "network", now),
        ],
    )
    .await;
    assert!(alerts(&server, &org).await.is_empty());
    send(
        &mut c,
        vec![
            session(Kind::Logon, "carol", "remote_desktop", now),
            session(Kind::LogonFailed, "svc-backup", "network", now + 10),
        ],
    )
    .await;
    let mut keys: Vec<String> = alerts(&server, &org)
        .await
        .into_iter()
        .map(|a| a.0)
        .collect();
    keys.sort();
    assert_eq!(keys, ["rule:rdp_any", "rule:two_fails"]);
}

#[tokio::test]
async fn hostile_sign_ins_are_cleaned_and_cannot_be_future_dated() {
    let server = Server::start().await;
    let (org, id, mut c) = setup(&server, "Acme").await;
    let mut evil = session(
        Kind::LogonFailed,
        &format!("{}\u{1b}[2J\u{202e}", "u".repeat(10_000)),
        "<img src=x>",
        i64::MAX,
    );
    if let Some(event::Kind::Session(s)) = &mut evil.kind {
        s.detail = "line\nbreak".repeat(1_000);
    }
    let unknown = Event {
        kind: Some(event::Kind::Session(SessionEvent {
            kind: 99,
            ..Default::default()
        })),
        ..session(Kind::Logon, "x", "ssh", 0)
    };
    send(&mut c, vec![evil, unknown]).await;
    let before = samara_common::now_ms();
    let (_, list) = call(
        &server,
        "GET",
        &format!("/api/v1/orgs/{org}/sign-ins?agent={id}"),
        None,
    )
    .await;
    // The unknown kind was not stored.
    assert_eq!(list.as_array().unwrap().len(), 1, "{list}");
    let r = &list[0];
    let user = r["user"].as_str().unwrap();
    assert!(user.chars().count() <= samara_server::signin::MAX_NAME);
    assert!(!user.contains('\u{1b}') && !user.contains('\u{202e}'));
    assert_eq!(r["method"], "other");
    let detail = r["detail"].as_str().unwrap();
    assert!(detail.chars().count() <= samara_server::signin::MAX_DETAIL);
    assert!(!detail.contains('\n'));
    // Clamped to when it arrived, so it can't stay "recent" forever.
    assert!(r["timestamp_ms"].as_i64().unwrap() <= before);
    assert_eq!(r["timestamp_ms"], r["received_ms"]);
}

#[tokio::test]
async fn sign_ins_are_org_scoped() {
    let server = Server::start().await;
    let (org, id, mut c) = setup(&server, "Acme").await;
    let (other, _, _) = setup(&server, "Other").await;
    send(
        &mut c,
        vec![session(
            Kind::Logon,
            "alice",
            "console",
            samara_common::now_ms(),
        )],
    )
    .await;
    let (_, mine) = call(
        &server,
        "GET",
        &format!("/api/v1/orgs/{org}/sign-ins"),
        None,
    )
    .await;
    assert_eq!(mine.as_array().unwrap().len(), 1);
    // Not through another org, even naming the device.
    for uri in [
        format!("/api/v1/orgs/{other}/sign-ins"),
        format!("/api/v1/orgs/{other}/sign-ins?agent={id}"),
    ] {
        let (s, body) = call(&server, "GET", &uri, None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(body.as_array().unwrap().is_empty(), "{uri}");
    }
    let (s, _) = call(&server, "GET", "/api/v1/orgs/nope/sign-ins", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // Read-only.
    let (s, _) = call(
        &server,
        "POST",
        &format!("/api/v1/orgs/{org}/sign-ins"),
        Some(json!({})),
    )
    .await;
    assert_ne!(s, StatusCode::OK);
    assert_eq!(server.app.store.sign_ins(&org, None, 10).unwrap().len(), 1);
}
