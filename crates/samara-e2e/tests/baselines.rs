// SPDX-License-Identifier: AGPL-3.0-or-later
//! Starter rulesets (B4): readable by any signed-in admin, never written,
//! never applied by being read, and each one deployable as-is through the
//! normal validated policy PUTs. See docs/baselines.md.

use axum::http::StatusCode;
use samara_e2e::{ADMIN_TOKEN, Server, admin_call};
use serde_json::json;

fn auth() -> String {
    format!("Bearer {ADMIN_TOKEN}")
}

#[tokio::test]
async fn baselines_need_sign_in_and_are_read_only() {
    let server = Server::start().await;
    let (s, _) = admin_call(&server, "GET", "/api/v1/baselines", None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = admin_call(
        &server,
        "GET",
        "/api/v1/baselines",
        Some("Bearer wrong"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    for m in ["POST", "PUT", "DELETE", "PATCH"] {
        let (s, _) = admin_call(
            &server,
            m,
            "/api/v1/baselines",
            Some(&auth()),
            Some(json!([])),
        )
        .await;
        assert!(!s.is_success(), "{m} /baselines: {s}");
    }
    let (s, body) = admin_call(&server, "GET", "/api/v1/baselines", Some(&auth()), None).await;
    assert_eq!(s, StatusCode::OK);
    let ids: Vec<&str> = body
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["soc2", "hipaa"]);
}

#[tokio::test]
async fn each_baseline_deploys_through_the_normal_puts() {
    let server = Server::start().await;
    let (_, body) = admin_call(&server, "GET", "/api/v1/baselines", Some(&auth()), None).await;
    for b in body.as_array().unwrap() {
        let id = b["id"].as_str().unwrap();
        let org = server.org_with_token(id, None).0.id;
        // Reading baselines changed nothing in the organization.
        let (_, before) = admin_call(
            &server,
            "GET",
            &format!("/api/v1/orgs/{org}/compliance"),
            Some(&auth()),
            None,
        )
        .await;
        assert_eq!(before["version"], 0, "{id}");
        for (path, policy) in [
            ("compliance", &b["compliance"]),
            ("detections", &b["detections"]),
        ] {
            // As the console does: `version` is assigned by the server.
            let mut policy = policy.clone();
            policy.as_object_mut().unwrap().remove("version");
            let (s, saved) = admin_call(
                &server,
                "PUT",
                &format!("/api/v1/orgs/{org}/{path}"),
                Some(&auth()),
                Some(policy),
            )
            .await;
            assert_eq!(s, StatusCode::OK, "{id} {path}: {saved}");
            if path == "compliance" {
                assert_eq!(saved["warnings"], json!([]), "{id}");
            }
        }
        let (_, got) = admin_call(
            &server,
            "GET",
            &format!("/api/v1/orgs/{org}/detections"),
            Some(&auth()),
            None,
        )
        .await;
        assert_eq!(
            got["policy"]["rules"].as_array().map(Vec::len),
            b["detections"]["rules"].as_array().map(Vec::len),
            "{id}"
        );
    }
}
