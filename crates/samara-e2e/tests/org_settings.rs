// SPDX-License-Identifier: AGPL-3.0-or-later
//! Per-org agent address (B4, B5): where an org's enrollment URLs send
//! devices. Only addresses the server certificate covers are accepted, so a
//! changed setting can't produce URLs agents would refuse, and the pin in
//! the URL is unchanged whatever the address.

use axum::http::StatusCode;
use samara_e2e::{ADMIN_TOKEN, Agent, HOST, Server, admin_call};
use samara_proto::v1::HeartbeatRequest;
use samara_server::pki;
use serde_json::json;

fn auth() -> String {
    format!("Bearer {ADMIN_TOKEN}")
}

async fn put(
    server: &Server,
    org: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    admin_call(
        server,
        "PUT",
        &format!("/api/v1/orgs/{org}/settings"),
        Some(&auth()),
        Some(body),
    )
    .await
}

async fn new_url(server: &Server, org: &str) -> (StatusCode, serde_json::Value) {
    admin_call(
        server,
        "POST",
        &format!("/api/v1/orgs/{org}/enrollment-tokens"),
        Some(&auth()),
        Some(json!({})),
    )
    .await
}

#[tokio::test]
async fn only_addresses_the_certificate_covers_are_accepted() {
    let server = Server::start().await;
    let org = server.org_with_token("Acme", None).0.id;
    let port = server.agent_addr.port();
    let (s, body) = admin_call(
        &server,
        "GET",
        &format!("/api/v1/orgs/{org}/settings"),
        Some(&auth()),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body["agent_url"], json!(null));
    assert_eq!(
        body["default_agent_url"],
        json!(format!("https://{HOST}:{port}"))
    );
    assert_eq!(body["server_names"], json!([HOST]));
    let other = format!("https://agents.example.com:{port}");
    for bad in [
        json!({"agent_url": format!("http://{HOST}:{port}")}),
        json!({"agent_url": format!("https://user:pw@{HOST}:{port}")}),
        json!({"agent_url": format!("https://{HOST}:{port}/enroll")}),
        json!({"agent_url": format!("https://{HOST}:{port}/?x=1")}),
        json!({"agent_url": format!("https://{HOST}:{port}/#f")}),
        json!({"agent_url": other}),
        json!({"agent_url": "https://127.0.0.1"}),
        json!({"agent_url": format!("https://{}.{HOST}", "a".repeat(250))}),
        json!({"agent_url": "javascript:alert(1)"}),
        json!({"agent_url": "not a url"}),
        json!({"agent_url": 5}),
        json!({"agent_url": null, "extra": 1}),
    ] {
        let (s, _) = put(&server, &org, bad.clone()).await;
        assert!(s.is_client_error(), "{bad}: {s}");
    }
    let (s, _) = admin_call(
        &server,
        "GET",
        &format!("/api/v1/orgs/{org}/settings"),
        Some(&auth()),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = put(&server, "no-such-org", json!({"agent_url": null})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // Normalized: case, trailing slash and surrounding space go.
    let (s, body) = put(
        &server,
        &org,
        json!({"agent_url": format!("  HTTPS://LOCALHOST:{port}/ ")}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(
        body["agent_url"],
        json!(format!("https://localhost:{port}"))
    );
    // Empty clears it.
    let (_, body) = put(&server, &org, json!({"agent_url": ""})).await;
    assert_eq!(body["agent_url"], json!(null));
    // Unauthenticated: refused.
    let (s, _) = admin_call(
        &server,
        "PUT",
        &format!("/api/v1/orgs/{org}/settings"),
        None,
        Some(json!({"agent_url": null})),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn enrollment_urls_use_the_orgs_address_and_keep_the_pin() {
    let server = Server::start_persistent().await;
    pki::reissue_server(&server.pki_dir, &[HOST.into(), "127.0.0.1".into()], &[]).unwrap();
    let server = server.restart().await;
    let port = server.agent_addr.port();
    let acme = server.org_with_token("Acme", None).0.id;
    let globex = server.org_with_token("Globex", None).0.id;
    let by_ip = format!("https://127.0.0.1:{port}");
    let (s, _) = put(&server, &acme, json!({"agent_url": by_ip})).await;
    assert_eq!(s, StatusCode::OK);

    let (s, body) = new_url(&server, &acme).await;
    assert_eq!(s, StatusCode::CREATED);
    let url = body["enrollment_url"].as_str().unwrap();
    assert!(url.starts_with(&format!("{by_ip}/enroll/")), "{url}");
    assert!(
        url.ends_with(&format!("?ca={}", server.pin())),
        "same pin: {url}"
    );
    // Other orgs keep the server's address.
    let (_, body) = new_url(&server, &globex).await;
    assert!(
        body["enrollment_url"]
            .as_str()
            .unwrap()
            .starts_with(&format!("https://{HOST}:{port}/enroll/"))
    );

    // The URL works: an agent enrolls by the org's address and syncs.
    let agent = Agent::new();
    agent.enroll(url).await.unwrap();
    let target = samara_agent::transport::ServerTarget {
        addr: format!("127.0.0.1:{port}"),
        server_name: "127.0.0.1".into(),
    };
    let resp = agent
        .connect(&target)
        .await
        .unwrap()
        .heartbeat(HeartbeatRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.organization.unwrap().name, "Acme");

    // Reissued without that address: no URLs that couldn't work.
    pki::reissue_server(&server.pki_dir, &[HOST.into()], &["127.0.0.1".into()]).unwrap();
    let server = server.restart().await;
    let (s, body) = new_url(&server, &acme).await;
    assert_eq!(s, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        server.app.store.tokens(&acme).unwrap().len(),
        2,
        "no token created for the refused URL"
    );
}
