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
    let org = server.app.store.create_org("Acme".into()).unwrap();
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
        ("POST", format!("/api/v1/orgs/{}/alerts/x/resolve", org.id)),
        ("GET", format!("/api/v1/orgs/{}/detections", org.id)),
        ("PUT", format!("/api/v1/orgs/{}/detections", org.id)),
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

/// The public routes are `/healthz`, the console's three static files
/// (tested below) and the sign-in routes under `/auth` (tests/admin_sso.rs;
/// without SSO configured only `/auth/session` answers, saying so). Anything else is either under `/api/v1` (the route test
/// above) or does not exist. Probes the paths a scanner would try, since a
/// router can't be enumerated: a new public route has to show up here.
#[tokio::test]
async fn only_healthz_and_console_files_are_public() {
    let server = Server::start().await;
    let (status, _) = call(&server, "GET", "/healthz", None, None).await;
    assert_eq!(status, StatusCode::OK);
    for path in [
        "/index.html",
        "/console",
        "/console.js.map",
        "/static/console.js",
        "/favicon.ico",
        "/admin",
        "/metrics",
        "/debug",
        "/debug/pprof",
        "/status",
        "/.env",
        "/api",
        "/api/v1",
        "/api/v1/",
        "/api/v2/orgs",
        "/v1/orgs",
        "/auth",
        "/auth/",
        "/auth/login",
        "/auth/callback",
        "/auth/logout",
        "/auth/admin",
        "/auth/session/x",
    ] {
        let (status, _) = call(&server, "GET", path, None, None).await;
        // POST-only (and with no session it only clears the cookie).
        let post_only = path == "/auth/logout" && status == StatusCode::METHOD_NOT_ALLOWED;
        assert!(
            status == StatusCode::NOT_FOUND || status == StatusCode::UNAUTHORIZED || post_only,
            "{path} is public: {status}"
        );
    }
    let (status, body) = call(&server, "GET", "/auth/session", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, serde_json::json!({"signed_in": false, "sso": false}));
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
    let org = server.app.store.create_org("Acme".into()).unwrap();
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

    // Agents can't block yet, so a rule can't promise it.
    let (s, _) = call(&server, "PUT", &uri, Some(&auth), Some(rule("block"))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    let (s, v) = call(&server, "PUT", &uri, Some(&auth), Some(rule("alert"))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["version"], 2);
    let (_, p) = call(&server, "GET", &uri, Some(&auth), None).await;
    assert_eq!(p["dlp_rules"][0]["action"], "alert");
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
    assert!(server.app.store.orgs().unwrap().is_empty());
}

#[test]
fn admin_listener_refuses_non_loopback_without_tls() {
    use samara_server::admin::check_bind;
    for (addr, tls, ok) in [
        ("0.0.0.0:8080", false, false),
        ("10.0.0.5:8080", false, false),
        ("[::]:8080", false, false),
        ("127.0.0.1:8080", false, true),
        ("[::1]:8080", false, true),
        ("0.0.0.0:8443", true, true),
        ("10.0.0.5:8443", true, true),
    ] {
        assert_eq!(
            check_bind(&addr.parse().unwrap(), tls).is_ok(),
            ok,
            "{addr} tls={tls}"
        );
    }
}

/// Raw GET response (status, headers, body) from the admin router.
async fn raw(
    server: &Server,
    uri: &str,
    auth: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    raw_req(server, "GET", uri, auth, None).await
}

async fn raw_req(
    server: &Server,
    method: &str,
    uri: &str,
    auth: Option<&str>,
    json: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    use axum::body::Body;
    use axum::http::{Request, header};
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(a) = auth {
        req = req.header(header::AUTHORIZATION, a);
    }
    let body = match json {
        Some(j) => {
            req = req.header(header::CONTENT_TYPE, "application/json");
            Body::from(j.to_owned())
        }
        None => Body::empty(),
    };
    let resp = samara_server::admin::router(server.app.clone())
        .oneshot(req.body(body).unwrap())
        .await
        .unwrap();
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    (
        parts.status,
        parts.headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

fn assert_hardened(h: &axum::http::HeaderMap, what: &str) {
    assert_eq!(
        h["content-security-policy"],
        samara_server::admin::CSP,
        "{what}"
    );
    assert_eq!(h["x-content-type-options"], "nosniff", "{what}");
    assert_eq!(h["x-frame-options"], "DENY", "{what}");
    assert_eq!(h["cache-control"], "no-store", "{what}");
    assert_eq!(h["referrer-policy"], "no-referrer", "{what}");
    assert_eq!(h["cross-origin-opener-policy"], "same-origin", "{what}");
    assert_eq!(h["cross-origin-resource-policy"], "same-origin", "{what}");
}

/// The console's files are public, so they must carry no tenant data, and
/// every admin response (including refusals and 404s) is browser-hardened.
#[tokio::test]
async fn console_is_public_static_and_hardened() {
    let server = Server::start().await;
    let org = server.app.store.create_org("SecretCorp".into()).unwrap();
    for (path, ctype) in [
        ("/", "text/html"),
        ("/console.js", "text/javascript"),
        ("/console.css", "text/css"),
    ] {
        let (s, h, body) = raw(&server, path, None).await;
        assert_eq!(s, StatusCode::OK, "{path}");
        assert!(
            h["content-type"].to_str().unwrap().starts_with(ctype),
            "{path}"
        );
        assert_hardened(&h, path);
        assert!(
            !body.contains("SecretCorp") && !body.contains(&org.id),
            "{path} leaks data"
        );
    }
    // The data stays behind the token.
    let (s, h, body) = raw(&server, "/api/v1/orgs", None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(!body.contains("SecretCorp"));
    assert_hardened(&h, "401");
    let (s, h, body) = raw(&server, "/api/v1/orgs", Some(&bearer())).await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("SecretCorp"));
    assert_hardened(&h, "api");
    let (s, h, _) = raw(&server, "/nope", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_hardened(&h, "404");
    // Responses axum generates itself (method not allowed, extractor
    // rejections) are hardened too.
    let (s, h, _) = raw_req(&server, "DELETE", "/console.js", None, None).await;
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);
    assert_hardened(&h, "405");
    let (s, h, _) = raw_req(&server, "POST", "/api/v1/orgs", Some(&bearer()), Some("{")).await;
    assert!(s.is_client_error(), "bad json: {s}");
    assert_hardened(&h, "bad json");
    let uri = format!("/api/v1/orgs/{}/alerts?status=bogus", org.id);
    let (s, h, _) = raw(&server, &uri, Some(&bearer())).await;
    assert!(s.is_client_error(), "bad query: {s}");
    assert_hardened(&h, "bad query");
}

/// Cross-origin pages can't read the API: no CORS headers are ever sent, so
/// a browser blocks the response even if the request is made.
#[tokio::test]
async fn admin_api_sends_no_cors_grants() {
    let server = Server::start().await;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;
    let req = Request::builder()
        .uri("/api/v1/orgs")
        .header("origin", "https://evil.example")
        .header("authorization", bearer())
        .body(Body::empty())
        .unwrap();
    let resp = samara_server::admin::router(server.app.clone())
        .oneshot(req)
        .await
        .unwrap();
    assert!(
        resp.headers()
            .keys()
            .all(|k| !k.as_str().starts_with("access-control-")),
        "{:?}",
        resp.headers()
    );
}
