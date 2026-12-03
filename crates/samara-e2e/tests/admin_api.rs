// SPDX-License-Identifier: AGPL-3.0-or-later
//! Boundary B4: admin API authentication. See docs/security/boundaries.md.

use axum::http::StatusCode;
use samara_e2e::{ADMIN_TOKEN, Agent, Server, admin_call as call};

fn bearer() -> String {
    format!("Bearer {ADMIN_TOKEN}")
}

#[tokio::test]
async fn every_api_route_requires_admin_token() {
    let server = Server::start().await;
    let org = server.app.store.create_org("Acme".into());
    let routes = [
        ("GET", "/api/v1/orgs".to_string()),
        ("POST", "/api/v1/orgs".to_string()),
        ("GET", format!("/api/v1/orgs/{}/enrollment-tokens", org.id)),
        ("POST", format!("/api/v1/orgs/{}/enrollment-tokens", org.id)),
        (
            "POST",
            format!("/api/v1/orgs/{}/enrollment-tokens/x/revoke", org.id),
        ),
        ("GET", format!("/api/v1/orgs/{}/agents", org.id)),
        ("POST", format!("/api/v1/orgs/{}/agents/x/revoke", org.id)),
        ("GET", format!("/api/v1/orgs/{}/agents/x/posture", org.id)),
        (
            "GET",
            format!("/api/v1/orgs/{}/agents/x/compliance", org.id),
        ),
        ("GET", format!("/api/v1/orgs/{}/compliance", org.id)),
        ("PUT", format!("/api/v1/orgs/{}/compliance", org.id)),
        ("GET", format!("/api/v1/orgs/{}/alerts", org.id)),
        (
            "POST",
            format!("/api/v1/orgs/{}/alerts/x/acknowledge", org.id),
        ),
        ("GET", format!("/api/v1/orgs/{}/policy", org.id)),
        ("PUT", format!("/api/v1/orgs/{}/policy", org.id)),
        ("GET", format!("/api/v1/orgs/{}/events", org.id)),
        // Unknown routes under /api must not leak existence either way.
        ("GET", "/api/v1/does-not-exist".to_string()),
    ];
    let bad_auth = [
        None,
        Some("Bearer wrong".to_string()),
        Some(format!("Basic {ADMIN_TOKEN}")),
        Some(format!("bearer {ADMIN_TOKEN}")),
        Some(format!("Bearer {ADMIN_TOKEN}x")),
        Some("Bearer ".to_string()),
    ];
    for (method, uri) in &routes {
        for auth in &bad_auth {
            let (status, _) = call(&server, method, uri, auth.as_deref(), None).await;
            assert!(
                status == StatusCode::UNAUTHORIZED
                    || (status == StatusCode::NOT_FOUND && uri.contains("does-not-exist")),
                "{method} {uri} with {auth:?} gave {status}"
            );
        }
    }
}

#[tokio::test]
async fn healthz_is_the_only_public_route() {
    let server = Server::start().await;
    let (status, _) = call(&server, "GET", "/healthz", None, None).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn admin_flow_issues_working_enrollment_url() {
    let server = Server::start().await;
    let auth = bearer();
    let (s, org) = call(
        &server,
        "POST",
        "/api/v1/orgs",
        Some(&auth),
        Some(serde_json::json!({"name": "Acme"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let org_id = org["id"].as_str().unwrap();

    let (s, tok) = call(
        &server,
        "POST",
        &format!("/api/v1/orgs/{org_id}/enrollment-tokens"),
        Some(&auth),
        Some(serde_json::json!({"max_uses": 5})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let url = tok["enrollment_url"].as_str().unwrap();
    assert!(url.contains(server.pin()), "URL must carry the root pin");

    let agent = Agent::new();
    agent.enroll(url).await.unwrap();
    let (_, agents) = call(
        &server,
        "GET",
        &format!("/api/v1/orgs/{org_id}/agents"),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(agents.as_array().unwrap().len(), 1);

    // Token listings never include the secret.
    let (_, tokens) = call(
        &server,
        "GET",
        &format!("/api/v1/orgs/{org_id}/enrollment-tokens"),
        Some(&auth),
        None,
    )
    .await;
    let token_secret = url
        .split("/enroll/")
        .nth(1)
        .unwrap()
        .split('?')
        .next()
        .unwrap();
    assert!(!tokens.to_string().contains(token_secret));
}

#[tokio::test]
async fn policy_validation_rejects_bad_input_and_versions_increase() {
    let server = Server::start().await;
    let auth = bearer();
    let org = server.app.store.create_org("Acme".into());
    let uri = format!("/api/v1/orgs/{}/policy", org.id);
    let rule = |action: &str| {
        serde_json::json!({"dlp_rules": [{
        "id": "r1", "name": "cards", "detectors": ["credit_card"],
        "action": action, "severity": "high", "channels": ["usb"]}]})
    };

    let (s, _) = call(&server, "PUT", &uri, Some(&auth), Some(rule("explode"))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _) = call(&server, "PUT", &uri, Some(&auth), Some(rule("unspecified"))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    let (s, v) = call(&server, "PUT", &uri, Some(&auth), Some(rule("block"))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["version"], 2);
    let (_, p) = call(&server, "GET", &uri, Some(&auth), None).await;
    assert_eq!(p["dlp_rules"][0]["action"], "block");
}

#[tokio::test]
async fn org_names_with_control_characters_are_rejected() {
    let server = Server::start().await;
    let auth = bearer();
    let long = "x".repeat(101);
    for bad in [
        "",
        "  ",
        "Acme\nINFO audit: forged",
        "\u{1b}[2J",
        long.as_str(),
    ] {
        let body = serde_json::json!({ "name": bad });
        let (s, _) = call(&server, "POST", "/api/v1/orgs", Some(&auth), Some(body)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad:?}");
    }
    assert!(server.app.store.orgs().is_empty());
}

#[test]
fn admin_listener_refuses_non_loopback() {
    assert!(samara_server::admin::check_bind(&"0.0.0.0:8080".parse().unwrap()).is_err());
    assert!(samara_server::admin::check_bind(&"10.0.0.5:8080".parse().unwrap()).is_err());
    assert!(samara_server::admin::check_bind(&"127.0.0.1:8080".parse().unwrap()).is_ok());
    assert!(samara_server::admin::check_bind(&"[::1]:8080".parse().unwrap()).is_ok());
}
