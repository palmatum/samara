// SPDX-License-Identifier: AGPL-3.0-or-later
//! Boundary B4: the admin audit log. Every authenticated mutation, allowed
//! or refused, is recorded with who did it; nothing secret is; entries are
//! visible only within the reader's organizations; the chain verifies.

use axum::http::StatusCode;
use samara_e2e::idp::User;
use samara_e2e::{ADMIN_TOKEN, Browser, Options, Server};
use samara_server::auth::{AdminEntry, CSRF_HEADER, Role};
use samara_server::store::AuditCheck;
use serde_json::{Value, json};

fn admin(email: &str, role: Role, orgs: Option<Vec<String>>) -> AdminEntry {
    AdminEntry {
        email: email.into(),
        role,
        orgs,
    }
}

fn team() -> Vec<AdminEntry> {
    vec![
        admin("owner@example.com", Role::Owner, None),
        admin("viewer@example.com", Role::Viewer, None),
    ]
}

async fn signed_in(server: &Server, email: &str) -> (Browser, String) {
    server.idp.as_ref().unwrap().sign_in_as(User::new(email));
    let mut b = Browser::default();
    assert_eq!(b.sign_in(server).await.status, StatusCode::OK);
    let csrf = b.csrf(server).await;
    (b, csrf)
}

fn bearer() -> String {
    format!("Bearer {ADMIN_TOKEN}")
}

/// All entries, oldest first.
fn log(server: &Server) -> Vec<samara_server::store::AuditEntry> {
    let mut v = server.app.store.audit(None, None, 1000).unwrap();
    v.reverse();
    v
}

fn token_name() -> String {
    let h = hex::encode(samara_server::store::token_hash(ADMIN_TOKEN));
    format!("admin-token:{}", &h[..12])
}

#[tokio::test]
async fn every_mutation_is_recorded_without_secrets() {
    let server = Server::start().await;
    let auth = bearer();
    let h = [("authorization", auth.as_str())];
    let mut b = Browser::default();
    let org = b
        .send(
            &server,
            "POST",
            "/api/v1/orgs",
            &h,
            Some(json!({"name": "Acme"})),
        )
        .await
        .json();
    let o = org["id"].as_str().unwrap().to_string();
    let tok = b
        .send(
            &server,
            "POST",
            &format!("/api/v1/orgs/{o}/enrollment-tokens"),
            &h,
            Some(json!({"ttl_hours": 2, "max_uses": 3})),
        )
        .await
        .json();
    let url = tok["enrollment_url"].as_str().unwrap().to_string();
    let tid = tok["id"].as_str().unwrap().to_string();
    let agent = samara_e2e::Agent::new();
    agent.enroll(&url).await.unwrap();
    let aid = agent.agent_id();
    for (method, path, body) in [
        ("PUT", format!("/api/v1/orgs/{o}/policy"), Some(json!({}))),
        (
            "PUT",
            format!("/api/v1/orgs/{o}/compliance"),
            Some(json!({"rules": []})),
        ),
        (
            "POST",
            format!("/api/v1/orgs/{o}/enrollment-tokens/{tid}/revoke"),
            None,
        ),
        (
            "POST",
            format!("/api/v1/orgs/{o}/agents/{aid}/revoke"),
            None,
        ),
        (
            "POST",
            format!("/api/v1/orgs/{o}/alerts/nope/acknowledge"),
            None,
        ),
        (
            "PUT",
            format!("/api/v1/orgs/{o}/detections"),
            Some(json!({"rules": []})),
        ),
        (
            "POST",
            format!("/api/v1/orgs/{o}/alerts/nope/resolve"),
            None,
        ),
    ] {
        b.send(&server, method, &path, &h, body).await;
    }
    // Reads and unauthenticated requests are not recorded.
    b.send(&server, "GET", "/api/v1/orgs", &h, None).await;
    let anon = b
        .send(
            &server,
            "POST",
            "/api/v1/orgs",
            &[],
            Some(json!({"name": "X"})),
        )
        .await;
    assert_eq!(anon.status, StatusCode::UNAUTHORIZED);

    let entries = log(&server);
    let got: Vec<(&str, Option<&str>, Option<&str>, u16)> = entries
        .iter()
        .map(|e| {
            (
                e.action.as_str(),
                e.org_id.as_deref(),
                e.target.as_deref(),
                e.status,
            )
        })
        .collect();
    let (o, tid, aid) = (o.as_str(), tid.as_str(), aid.as_str());
    assert_eq!(
        got,
        [
            ("POST /orgs", Some(o), None, 201),
            ("POST /orgs/{org}/enrollment-tokens", Some(o), None, 201),
            ("PUT /orgs/{org}/policy", Some(o), None, 200),
            ("PUT /orgs/{org}/compliance", Some(o), None, 200),
            (
                "POST /orgs/{org}/enrollment-tokens/{id}/revoke",
                Some(o),
                Some(tid),
                204
            ),
            (
                "POST /orgs/{org}/agents/{id}/revoke",
                Some(o),
                Some(aid),
                204
            ),
            (
                "POST /orgs/{org}/alerts/{id}/acknowledge",
                Some(o),
                Some("nope"),
                404
            ),
            ("PUT /orgs/{org}/detections", Some(o), None, 200),
            (
                "POST /orgs/{org}/alerts/{id}/resolve",
                Some(o),
                Some("nope"),
                404
            ),
        ]
    );
    assert!(
        entries.iter().all(|e| e.actor == token_name()),
        "{entries:?}"
    );
    assert_eq!(entries[0].detail, json!({"name": "Acme"}));
    assert_eq!(
        entries[1].detail,
        json!({"token_id": tid, "ttl_hours": 2, "max_uses": 3})
    );
    assert_eq!(entries[2].detail["version"], 2);
    // The enrollment token (and so the URL) appears nowhere in the log.
    let secret = url
        .split("/enroll/")
        .nth(1)
        .unwrap()
        .split('?')
        .next()
        .unwrap();
    let all = serde_json::to_string(&entries).unwrap();
    assert!(!all.contains(secret), "enrollment token in the audit log");
    assert!(!all.contains(ADMIN_TOKEN), "admin token in the audit log");
    assert!(matches!(
        server.app.store.verify_audit().unwrap(),
        AuditCheck::Intact { entries: 9, .. }
    ));
}

#[tokio::test]
async fn refusals_and_sign_ins_are_recorded() {
    let server = Server::start_sso(team()).await;
    let (mut v, csrf) = signed_in(&server, "viewer@example.com").await;
    // Refused for role, for CSRF; neither changes anything but both count.
    let p = v
        .send(
            &server,
            "POST",
            "/api/v1/orgs",
            &[(CSRF_HEADER, &csrf)],
            Some(json!({"name": "A"})),
        )
        .await;
    assert_eq!(p.status, StatusCode::FORBIDDEN);
    let p = v
        .send(
            &server,
            "POST",
            "/api/v1/orgs",
            &[],
            Some(json!({"name": "A"})),
        )
        .await;
    assert_eq!(p.status, StatusCode::FORBIDDEN);
    // A verified domain account that isn't an admin.
    server
        .idp
        .as_ref()
        .unwrap()
        .sign_in_as(User::new("intern@example.com"));
    let mut i = Browser::default();
    assert_eq!(i.sign_in(&server).await.status, StatusCode::FORBIDDEN);
    // Forged sign-ins are anyone's to send: logged, not recorded.
    server
        .idp
        .as_ref()
        .unwrap()
        .tamper(samara_e2e::idp::Tamper::Modified);
    assert_eq!(
        Browser::default().sign_in(&server).await.status,
        StatusCode::FORBIDDEN
    );
    v.send(
        &server,
        "POST",
        "/auth/logout",
        &[(CSRF_HEADER, &csrf)],
        None,
    )
    .await;

    let got: Vec<(String, String, u16, Value)> = log(&server)
        .into_iter()
        .map(|e| (e.actor, e.action, e.status, e.detail))
        .collect();
    let viewer = "viewer@example.com".to_string();
    assert_eq!(
        got,
        [
            (
                viewer.clone(),
                "sign-in".into(),
                200,
                json!({"sub": "sub-viewer@example.com"})
            ),
            (
                viewer.clone(),
                "POST /orgs".into(),
                403,
                json!({"refused": "role"})
            ),
            (
                viewer.clone(),
                "POST /orgs".into(),
                403,
                json!({"refused": "csrf"})
            ),
            (
                "intern@example.com".into(),
                "sign-in refused: not an admin".into(),
                403,
                json!({"sub": "sub-intern@example.com"})
            ),
            (viewer, "sign-out".into(), 204, Value::Null),
        ]
    );
}

#[tokio::test]
async fn audit_entries_are_visible_only_within_the_readers_orgs() {
    let server = Server::start_with(Options {
        persistent: true,
        admins: team(),
        ..Default::default()
    })
    .await;
    let (a, _) = server.org_with_token("A", None);
    let (b_org, _) = server.org_with_token("B", None);
    let auth = bearer();
    let h = [("authorization", auth.as_str())];
    for org in [&a.id, &b_org.id] {
        Browser::default()
            .send(
                &server,
                "PUT",
                &format!("/api/v1/orgs/{org}/policy"),
                &h,
                Some(json!({})),
            )
            .await;
    }
    let mut admins = team();
    admins.push(admin(
        "scoped@example.com",
        Role::PolicyAdmin,
        Some(vec![a.id.clone()]),
    ));
    let server = server
        .restart_with(Options {
            persistent: true,
            admins,
            ..Default::default()
        })
        .await;
    // The log survived the restart.
    assert_eq!(log(&server).len(), 2);

    let (mut s, _) = signed_in(&server, "scoped@example.com").await;
    let mine = s
        .get(&server, &format!("/api/v1/orgs/{}/audit", a.id))
        .await;
    assert_eq!(mine.status, StatusCode::OK);
    let mine = mine.json();
    assert_eq!(mine.as_array().unwrap().len(), 1);
    assert_eq!(mine[0]["org_id"], json!(a.id));
    assert_eq!(mine[0]["action"], "PUT /orgs/{org}/policy");
    assert_eq!(
        s.get(&server, &format!("/api/v1/orgs/{}/audit", b_org.id))
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    // The global log (sign-ins, new organizations) is for owners.
    assert_eq!(
        s.get(&server, "/api/v1/audit").await.status,
        StatusCode::FORBIDDEN
    );
    let (mut v, _) = signed_in(&server, "viewer@example.com").await;
    assert_eq!(
        v.get(&server, "/api/v1/audit").await.status,
        StatusCode::FORBIDDEN
    );
    let (mut o, _) = signed_in(&server, "owner@example.com").await;
    let all = o.get(&server, "/api/v1/audit?limit=2").await.json();
    let actions: Vec<&str> = all
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions, ["sign-in", "sign-in"], "newest first");
    // Paging back from the oldest of those.
    let before = all[1]["seq"].as_i64().unwrap();
    let older = o
        .get(&server, &format!("/api/v1/audit?before={before}&limit=500"))
        .await
        .json();
    assert!(
        older
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["seq"].as_i64().unwrap() < before)
    );
    assert_eq!(
        o.get(&server, "/api/v1/audit?nope=1").await.status,
        StatusCode::BAD_REQUEST
    );
    assert!(matches!(
        server.app.store.verify_audit().unwrap(),
        AuditCheck::Intact { .. }
    ));
}
