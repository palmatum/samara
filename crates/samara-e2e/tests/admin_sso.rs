// SPDX-License-Identifier: AGPL-3.0-or-later
//! Boundary B4: admin single sign-on, sessions, CSRF, per-org roles and the
//! admin listener's TLS. See docs/security/boundaries.md.

use axum::http::StatusCode;
use samara_e2e::idp::{Tamper, User};
use samara_e2e::{ADMIN_TOKEN, Browser, Options, Server};
use samara_server::auth::{AdminEntry, CSRF_HEADER, Role, SESSION_COOKIE};
use serde_json::json;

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
        admin("policy@example.com", Role::PolicyAdmin, None),
        admin("operator@example.com", Role::Operator, None),
        admin("viewer@example.com", Role::Viewer, None),
    ]
}

async fn signed_in(server: &Server, email: &str) -> Browser {
    server.idp.as_ref().unwrap().sign_in_as(User::new(email));
    let mut b = Browser::default();
    let page = b.sign_in(server).await;
    assert_eq!(page.status, StatusCode::OK, "{email}: {}", page.body);
    b
}

fn signed_out(b: &Browser) -> bool {
    !b.cookies.contains_key(SESSION_COOKIE)
}

#[tokio::test]
async fn sign_in_session_and_sign_out() {
    let server = Server::start_sso(team()).await;
    let mut b = Browser::default();
    let before = b.get(&server, "/auth/session").await.json();
    assert_eq!(before, json!({"signed_in": false, "sso": true}));

    // The login step sets only the binding cookie, scoped and hardened.
    let start = b.get(&server, "/auth/login").await;
    assert_eq!(start.status, StatusCode::SEE_OTHER);
    let login_cookie = &start.set_cookies()[0];
    for attr in [
        "__Host-samara_login=",
        "Path=/",
        "Secure",
        "HttpOnly",
        "SameSite=Lax",
    ] {
        assert!(login_cookie.contains(attr), "{login_cookie} lacks {attr}");
    }
    let loc = start.location();
    for p in [
        "code_challenge_method=S256",
        "code_challenge=",
        "nonce=",
        "state=",
        "hd=example.com",
    ] {
        assert!(loc.contains(p), "authorization request lacks {p}: {loc}");
    }
    let back = server.idp.as_ref().unwrap().authorize(&loc).unwrap();
    let cb = b
        .get(&server, back.strip_prefix("http://localhost").unwrap())
        .await;
    assert_eq!(cb.status, StatusCode::OK, "{}", cb.body);
    let session_cookie = cb
        .set_cookies()
        .into_iter()
        .find(|c| c.starts_with(SESSION_COOKIE))
        .unwrap();
    for attr in [
        "Path=/",
        "Secure",
        "HttpOnly",
        "SameSite=Strict",
        "Max-Age=28800",
    ] {
        assert!(
            session_cookie.contains(attr),
            "{session_cookie} lacks {attr}"
        );
    }
    assert!(
        !b.cookies.contains_key("__Host-samara_login"),
        "binding cookie cleared"
    );
    // The page moves on to the console itself (see SIGNED_IN_HTML).
    assert!(cb.body.contains("url=/"), "{}", cb.body);

    let me = b.get(&server, "/auth/session").await.json();
    assert_eq!(me["signed_in"], true);
    // Still says SSO is offered, so the console can offer it again once
    // this session ends rather than only the admin token.
    assert_eq!(me["sso"], true);
    assert_eq!(me["email"], "owner@example.com");
    assert_eq!(me["role"], "owner");
    let csrf = me["csrf"].as_str().unwrap().to_string();
    assert!(csrf.len() >= 40);

    let orgs = b.get(&server, "/api/v1/orgs").await;
    assert_eq!(orgs.status, StatusCode::OK);
    let created = b
        .send(
            &server,
            "POST",
            "/api/v1/orgs",
            &[(CSRF_HEADER, &csrf)],
            Some(json!({"name": "Acme"})),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    // Sign-out ends the session on the server, not only in this browser.
    let stolen = b.clone();
    let out = b
        .send(
            &server,
            "POST",
            "/auth/logout",
            &[(CSRF_HEADER, &csrf)],
            None,
        )
        .await;
    assert_eq!(out.status, StatusCode::NO_CONTENT);
    assert!(signed_out(&b));
    let mut stolen = stolen;
    assert_eq!(
        stolen.get(&server, "/api/v1/orgs").await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn forged_or_wrong_id_tokens_are_refused() {
    let server = Server::start_sso(team()).await;
    let idp = server.idp.as_ref().unwrap();
    // A valid viewer, so each refusal is down to the tampering alone.
    idp.sign_in_as(User::new("viewer@example.com"));
    for t in [
        Tamper::WrongIssuer,
        Tamper::WrongAudience,
        Tamper::Expired,
        Tamper::WrongNonce,
        Tamper::NoNonce,
        Tamper::ForeignKey,
        Tamper::UnknownKid,
        Tamper::AlgNone,
        Tamper::Modified,
        Tamper::Hs256WithSecret,
    ] {
        idp.tamper(t);
        let mut b = Browser::default();
        let page = b.sign_in(&server).await;
        assert_eq!(page.status, StatusCode::FORBIDDEN, "{t:?} accepted");
        assert!(signed_out(&b), "{t:?} set a session");
        assert_eq!(
            b.get(&server, "/api/v1/orgs").await.status,
            StatusCode::UNAUTHORIZED
        );
    }
    idp.tamper(Tamper::None);
    signed_in(&server, "owner@example.com").await;
}

#[tokio::test]
async fn only_verified_allowlisted_accounts_in_the_domain_get_in() {
    let server = Server::start_sso(team()).await;
    let idp = server.idp.as_ref().unwrap();
    let refused = [
        User {
            email_verified: false,
            ..User::new("owner@example.com")
        },
        User {
            hd: Some("evil.com".into()),
            ..User::new("owner@example.com")
        },
        // A personal account with an allowlisted address: no hd claim.
        User {
            hd: None,
            ..User::new("owner@example.com")
        },
        // A real account in the domain that isn't an admin.
        User::new("intern@example.com"),
    ];
    for u in refused {
        idp.sign_in_as(u.clone());
        let mut b = Browser::default();
        let page = b.sign_in(&server).await;
        assert_eq!(page.status, StatusCode::FORBIDDEN, "{u:?}");
        assert!(signed_out(&b), "{u:?}");
    }
    // The allowlist is case-insensitive, like email addresses.
    idp.sign_in_as(User::new("Owner@Example.COM"));
    let mut b = Browser::default();
    assert_eq!(b.sign_in(&server).await.status, StatusCode::OK);
}

#[tokio::test]
async fn login_csrf_replay_and_code_injection_are_refused() {
    let server = Server::start_sso(team()).await;
    let idp = server.idp.as_ref().unwrap();

    // Login CSRF: the attacker starts a sign-in with their own account and
    // gets the victim's browser to complete it. The victim lacks the
    // binding cookie, so it fails.
    let mut attacker = Browser::default();
    let cb = attacker.to_provider_and_back(&server).await.unwrap();
    let mut victim = Browser::default();
    let page = victim.get(&server, &cb).await;
    assert_eq!(page.status, StatusCode::BAD_REQUEST);
    assert!(signed_out(&victim));
    // ...and the attempt is spent, even for the attacker.
    assert_eq!(
        attacker.get(&server, &cb).await.status,
        StatusCode::BAD_REQUEST
    );

    // A binding cookie from another sign-in doesn't match.
    let mut a = Browser::default();
    let cb_a = a.to_provider_and_back(&server).await.unwrap();
    let mut b = Browser::default();
    b.to_provider_and_back(&server).await.unwrap();
    let page = b.get(&server, &cb_a).await;
    assert_eq!(page.status, StatusCode::BAD_REQUEST);

    // Replay of a completed callback.
    // The replaying browser keeps the original binding cookie, so only
    // single use of the state can stop it.
    let mut c = Browser::default();
    let cb = c.to_provider_and_back(&server).await.unwrap();
    let mut replay = c.clone();
    assert_eq!(c.get(&server, &cb).await.status, StatusCode::OK);
    let p = replay.get(&server, &cb).await;
    assert_eq!(p.status, StatusCode::BAD_REQUEST);
    assert!(signed_out(&replay));

    // Code injection: a code issued for one sign-in (one PKCE challenge),
    // redeemed through another sign-in (another verifier). The provider
    // refuses it because the server sends its verifier.
    let mut d = Browser::default();
    let cb_d = d.to_provider_and_back(&server).await.unwrap();
    let stolen_code = url_param(&cb_d, "code");
    let mut e = Browser::default();
    let cb_e = e.to_provider_and_back(&server).await.unwrap();
    let state_e = url_param(&cb_e, "state");
    let forged = format!("/auth/callback?code={stolen_code}&state={state_e}");
    assert_eq!(e.get(&server, &forged).await.status, StatusCode::FORBIDDEN);
    assert!(signed_out(&e));
    assert!(
        idp.refused().contains(&"PKCE verifier".to_string()),
        "{:?}",
        idp.refused()
    );

    // Unknown state, missing state, provider error.
    let mut f = Browser::default();
    f.to_provider_and_back(&server).await.unwrap();
    for bad in [
        "/auth/callback?code=x&state=forged",
        "/auth/callback?code=x",
        "/auth/callback",
    ] {
        assert_eq!(
            f.get(&server, bad).await.status,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }
    let mut g = Browser::default();
    let cb = g.to_provider_and_back(&server).await.unwrap();
    let state = url_param(&cb, "state");
    let denied = format!("/auth/callback?error=access_denied&state={state}");
    assert_eq!(g.get(&server, &denied).await.status, StatusCode::FORBIDDEN);
    assert!(signed_out(&g));
}

fn url_param(path_and_query: &str, name: &str) -> String {
    let u = url::Url::parse(&format!("http://x{path_and_query}")).unwrap();
    u.query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
        .unwrap()
}

#[tokio::test]
async fn provider_metadata_must_name_the_configured_issuer() {
    let server = Server::start_sso(team()).await;
    server.idp.as_ref().unwrap().lie_about_issuer();
    let mut b = Browser::default();
    let page = b.get(&server, "/auth/login").await;
    assert_eq!(page.status, StatusCode::BAD_GATEWAY);
    assert!(
        !page.body.contains("issuer"),
        "detail stays in the log: {}",
        page.body
    );
    // The failure is remembered briefly: a burst of sign-ins doesn't turn
    // into a burst of requests to the provider.
    for _ in 0..5 {
        assert_eq!(
            b.get(&server, "/auth/login").await.status,
            StatusCode::BAD_GATEWAY
        );
    }
    assert_eq!(server.idp.as_ref().unwrap().discovery_hits(), 1);
}

#[tokio::test]
async fn session_mutations_need_the_csrf_token() {
    let server = Server::start_sso(team()).await;
    let mut b = signed_in(&server, "owner@example.com").await;
    let csrf = b.csrf(&server).await;
    let body = || Some(json!({"name": "Acme"}));
    for headers in [
        vec![],
        vec![(CSRF_HEADER, "wrong")],
        vec![(CSRF_HEADER, "")],
        // The right token, but the browser says the request is cross-site.
        vec![
            (CSRF_HEADER, csrf.as_str()),
            ("sec-fetch-site", "cross-site"),
        ],
        vec![
            (CSRF_HEADER, csrf.as_str()),
            ("sec-fetch-site", "same-site"),
        ],
    ] {
        let p = b
            .send(&server, "POST", "/api/v1/orgs", &headers, body())
            .await;
        assert_eq!(p.status, StatusCode::FORBIDDEN, "{headers:?}");
    }
    assert!(server.app.store.orgs().unwrap().is_empty());
    let ok = [
        (CSRF_HEADER, csrf.as_str()),
        ("sec-fetch-site", "same-origin"),
    ];
    let p = b.send(&server, "POST", "/api/v1/orgs", &ok, body()).await;
    assert_eq!(p.status, StatusCode::CREATED);
    // Sign-out is CSRF-protected too.
    let p = b.send(&server, "POST", "/auth/logout", &[], None).await;
    assert_eq!(p.status, StatusCode::FORBIDDEN);
    assert_eq!(b.get(&server, "/api/v1/orgs").await.status, StatusCode::OK);

    // A bad bearer token doesn't fall back to the session cookie.
    let p = b
        .send(
            &server,
            "GET",
            "/api/v1/orgs",
            &[("authorization", "Bearer nope")],
            None,
        )
        .await;
    assert_eq!(p.status, StatusCode::UNAUTHORIZED);
    // Bearer tokens need no CSRF token (browsers never send them on their own).
    let bearer = format!("Bearer {ADMIN_TOKEN}");
    let p = Browser::default()
        .send(
            &server,
            "POST",
            "/api/v1/orgs",
            &[("authorization", &bearer)],
            body(),
        )
        .await;
    assert_eq!(p.status, StatusCode::CREATED);
}

/// Every mutating route, by the minimum role it needs.
#[tokio::test]
async fn roles_gate_every_mutation() {
    let server = Server::start_sso(team()).await;
    let (org, url) = server.org_with_token("Acme", None);
    let agent = samara_e2e::Agent::new();
    agent.enroll(&url).await.unwrap();
    let agent_id = agent.agent_id();
    let token_id = server.app.store.tokens(&org.id).unwrap()[0].id.clone();
    let o = &org.id;
    // The status each route gives once past the role check. The 404 for the
    // alert comes from the handler (no such alert), not the gate.
    let routes: Vec<(&str, String, Option<serde_json::Value>, Role, u16)> = vec![
        (
            "POST",
            "/api/v1/orgs".into(),
            Some(json!({"name": "New"})),
            Role::Owner,
            201,
        ),
        (
            "PUT",
            format!("/api/v1/orgs/{o}/policy"),
            Some(json!({})),
            Role::PolicyAdmin,
            200,
        ),
        (
            "PUT",
            format!("/api/v1/orgs/{o}/browser"),
            Some(json!({"url_rules": []})),
            Role::PolicyAdmin,
            200,
        ),
        (
            "PUT",
            format!("/api/v1/orgs/{o}/compliance"),
            Some(json!({"rules": []})),
            Role::PolicyAdmin,
            200,
        ),
        (
            "POST",
            format!("/api/v1/orgs/{o}/enrollment-tokens"),
            Some(json!({})),
            Role::Operator,
            201,
        ),
        (
            "POST",
            format!("/api/v1/orgs/{o}/enrollment-tokens/{token_id}/revoke"),
            None,
            Role::Operator,
            204,
        ),
        (
            "POST",
            format!("/api/v1/orgs/{o}/alerts/none/acknowledge"),
            None,
            Role::Operator,
            404,
        ),
        (
            "POST",
            format!("/api/v1/orgs/{o}/alerts/none/resolve"),
            None,
            Role::Operator,
            404,
        ),
        (
            "PUT",
            format!("/api/v1/orgs/{o}/detections"),
            Some(json!({"rules": []})),
            Role::PolicyAdmin,
            200,
        ),
        (
            "PUT",
            format!("/api/v1/orgs/{o}/settings"),
            Some(json!({"agent_url": null})),
            Role::Owner,
            200,
        ),
        // No such device / exception: the handler's 404, past the gate.
        (
            "POST",
            format!("/api/v1/orgs/{o}/exceptions"),
            Some(json!({"agent_id": "none", "check": "tpm", "reason": "r"})),
            Role::PolicyAdmin,
            404,
        ),
        (
            "POST",
            format!("/api/v1/orgs/{o}/exceptions/none/revoke"),
            None,
            Role::PolicyAdmin,
            404,
        ),
        (
            "POST",
            format!("/api/v1/orgs/{o}/agents/{agent_id}/revoke"),
            None,
            Role::Operator,
            204,
        ),
    ];
    let reads = [
        "/api/v1/orgs".to_string(),
        format!("/api/v1/orgs/{o}/agents"),
        format!("/api/v1/orgs/{o}/enrollment-tokens"),
        format!("/api/v1/orgs/{o}/alerts"),
        format!("/api/v1/orgs/{o}/events"),
        format!("/api/v1/orgs/{o}/policy"),
        format!("/api/v1/orgs/{o}/compliance"),
        format!("/api/v1/orgs/{o}/detections"),
        format!("/api/v1/orgs/{o}/settings"),
        format!("/api/v1/orgs/{o}/exceptions"),
        format!("/api/v1/orgs/{o}/sign-ins"),
        format!("/api/v1/orgs/{o}/agents/{agent_id}/compliance"),
    ];
    // No posture reported yet: the handler's 404, past the gate.
    let no_posture = format!("/api/v1/orgs/{o}/agents/{agent_id}/posture");
    // Weakest first. Revoking again is idempotent (204).
    for (email, role) in [
        ("viewer@example.com", Role::Viewer),
        ("operator@example.com", Role::Operator),
        ("policy@example.com", Role::PolicyAdmin),
        ("owner@example.com", Role::Owner),
    ] {
        let mut b = signed_in(&server, email).await;
        let csrf = b.csrf(&server).await;
        for r in &reads {
            let p = b.get(&server, r).await;
            assert_eq!(p.status, StatusCode::OK, "{role:?} GET {r}");
        }
        assert_eq!(
            b.get(&server, &no_posture).await.status,
            StatusCode::NOT_FOUND
        );
        for (method, path, body, need, ok) in &routes {
            let p = b
                .send(&server, method, path, &[(CSRF_HEADER, &csrf)], body.clone())
                .await;
            if role >= *need {
                assert_eq!(
                    p.status.as_u16(),
                    *ok,
                    "{role:?} {method} {path}: {}",
                    p.body
                );
            } else {
                assert_eq!(p.status, StatusCode::FORBIDDEN, "{role:?} {method} {path}");
            }
        }
    }
}

#[tokio::test]
async fn scoped_admins_see_and_change_only_their_orgs() {
    let server = Server::start_with(Options {
        persistent: true,
        admins: team(),
        ..Default::default()
    })
    .await;
    let (a, _) = server.org_with_token("A", None);
    let (b_org, url_b) = server.org_with_token("B", None);
    let agent_b = samara_e2e::Agent::new();
    agent_b.enroll(&url_b).await.unwrap();
    // Org ids are in the config, so the scoped admin is added on restart.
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

    let mut s = signed_in(&server, "scoped@example.com").await;
    let csrf = s.csrf(&server).await;
    let me = s.get(&server, "/auth/session").await.json();
    assert_eq!(me["orgs"], json!([a.id]));
    let orgs = s.get(&server, "/api/v1/orgs").await.json();
    let names: Vec<&str> = orgs
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["A"]);
    let other = &b_org.id;
    for path in [
        format!("/api/v1/orgs/{other}/agents"),
        format!("/api/v1/orgs/{other}/policy"),
        format!("/api/v1/orgs/{other}/events"),
        format!("/api/v1/orgs/{other}/alerts"),
        format!("/api/v1/orgs/{other}/enrollment-tokens"),
        format!("/api/v1/orgs/{other}/settings"),
        format!("/api/v1/orgs/{other}/exceptions"),
        format!("/api/v1/orgs/{other}/sign-ins"),
    ] {
        assert_eq!(
            s.get(&server, &path).await.status,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    for (method, path, body) in [
        (
            "PUT",
            format!("/api/v1/orgs/{other}/policy"),
            Some(json!({})),
        ),
        (
            "POST",
            format!("/api/v1/orgs/{other}/enrollment-tokens"),
            Some(json!({})),
        ),
        (
            "POST",
            format!("/api/v1/orgs/{other}/agents/{}/revoke", agent_b.agent_id()),
            None,
        ),
        (
            "POST",
            format!("/api/v1/orgs/{other}/exceptions"),
            Some(json!({"agent_id": agent_b.agent_id(), "check": "secure_boot", "reason": "r"})),
        ),
    ] {
        let p = s
            .send(&server, method, &path, &[(CSRF_HEADER, &csrf)], body)
            .await;
        assert_eq!(p.status, StatusCode::NOT_FOUND, "{method} {path}");
    }
    assert!(!server.app.store.agents(other).unwrap()[0].revoked);
    assert!(
        server
            .app
            .store
            .exceptions(other, None, 10)
            .unwrap()
            .is_empty()
    );
    // Its own org works.
    let own = format!("/api/v1/orgs/{}/policy", a.id);
    let p = s
        .send(
            &server,
            "PUT",
            &own,
            &[(CSRF_HEADER, &csrf)],
            Some(json!({})),
        )
        .await;
    assert_eq!(p.status, StatusCode::OK, "{}", p.body);
    // Creating organizations is for (global) owners only.
    let p = s
        .send(
            &server,
            "POST",
            "/api/v1/orgs",
            &[(CSRF_HEADER, &csrf)],
            Some(json!({"name": "C"})),
        )
        .await;
    assert_eq!(p.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn auth_endpoints_without_sso_expose_nothing() {
    let server = Server::start().await;
    let mut b = Browser::default();
    assert_eq!(
        b.get(&server, "/auth/login").await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        b.get(&server, "/auth/callback?code=x&state=y").await.status,
        StatusCode::NOT_FOUND
    );
    let s = b.get(&server, "/auth/session").await;
    assert_eq!(s.json(), json!({"signed_in": false, "sso": false}));
    // A forged session cookie is just "signed out".
    b.cookies.insert(SESSION_COOKIE.into(), "forged".into());
    assert_eq!(
        b.get(&server, "/auth/session").await.json()["signed_in"],
        false
    );
    assert_eq!(
        b.get(&server, "/api/v1/orgs").await.status,
        StatusCode::UNAUTHORIZED
    );
}

// ---------------------------------------------------------------------------
// TLS on the admin listener

fn test_tls() -> (std::sync::Arc<rustls::ServerConfig>, rustls::RootCertStore) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let der = ck.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der()).unwrap();
    let cfg = samara_server::admin_tls_config(vec![der.clone()], key).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der).unwrap();
    (cfg, roots)
}

async fn https_get(
    addr: std::net::SocketAddr,
    roots: rustls::RootCertStore,
    path: &str,
) -> anyhow::Result<(StatusCode, axum::http::HeaderMap)> {
    use http_body_util::{BodyExt, Empty};
    let cfg = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    let tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg))
        .connect("localhost".try_into()?, tcp)
        .await?;
    let (mut tx, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls)).await?;
    tokio::spawn(conn);
    let req = hyper::Request::get(path)
        .header("host", "localhost")
        .body(Empty::<hyper::body::Bytes>::new())?;
    let resp = tx.send_request(req).await?;
    let (parts, body) = resp.into_parts();
    body.collect().await?;
    Ok((parts.status, parts.headers))
}

#[tokio::test]
async fn admin_listener_serves_tls_with_hsts() {
    let (tls, roots) = test_tls();
    let server = Server::start_with(Options {
        admin_tls: Some(tls),
        ..Default::default()
    })
    .await;
    let (status, headers) = https_get(server.admin_addr, roots.clone(), "/healthz")
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["strict-transport-security"], "max-age=31536000");
    assert_eq!(
        headers["content-security-policy"],
        samara_server::admin::CSP
    );
    let (status, _) = https_get(server.admin_addr, roots.clone(), "/api/v1/orgs")
        .await
        .unwrap();
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Plain HTTP to the TLS port gets no answer.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut tcp = tokio::net::TcpStream::connect(server.admin_addr)
        .await
        .unwrap();
    tcp.write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ =
        tokio::time::timeout(std::time::Duration::from_secs(5), tcp.read_to_end(&mut buf)).await;
    assert!(!String::from_utf8_lossy(&buf).contains("200 OK"));

    // A client that doesn't trust the certificate can't connect.
    assert!(
        https_get(
            server.admin_addr,
            rustls::RootCertStore::empty(),
            "/healthz"
        )
        .await
        .is_err()
    );

    // Without TLS there is no HSTS (it would pin localhost to HTTPS).
    let plain = Server::start().await;
    let (_, h, _) = {
        let mut b = Browser::default();
        let p = b.get(&plain, "/healthz").await;
        (p.status, p.headers, p.body)
    };
    assert!(h.get("strict-transport-security").is_none());
}

/// A route and method missing from the role table is refused even for an
/// owner. axum answers HEAD on GET routes by itself; the table doesn't list
/// HEAD, so it shows the default.
#[tokio::test]
async fn unclassified_requests_are_refused_even_for_owners() {
    let server = Server::start().await;
    let bearer = format!("Bearer {ADMIN_TOKEN}");
    let mut b = Browser::default();
    let p = b
        .send(
            &server,
            "GET",
            "/api/v1/orgs",
            &[("authorization", &bearer)],
            None,
        )
        .await;
    assert_eq!(p.status, StatusCode::OK);
    let p = b
        .send(
            &server,
            "HEAD",
            "/api/v1/orgs",
            &[("authorization", &bearer)],
            None,
        )
        .await;
    assert_eq!(p.status, StatusCode::FORBIDDEN);
}

/// A TLS admin listener with short limits, for the connection tests.
async fn tls_listener_with(
    limits: samara_server::admin::ConnLimits,
) -> (Server, std::net::SocketAddr, rustls::RootCertStore) {
    let server = Server::start().await;
    let (tls, roots) = test_tls();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let router = samara_server::admin::router(server.app.clone());
    tokio::spawn(samara_server::admin::serve_tls(l, tls, router, limits));
    (server, addr, roots)
}

fn short_limits() -> samara_server::admin::ConnLimits {
    use std::time::Duration;
    samara_server::admin::ConnLimits {
        max_connections: 8,
        max_per_ip: 3,
        handshake: Duration::from_millis(800),
        header_read: Duration::from_millis(800),
        idle: Duration::from_millis(800),
        lifetime: Duration::from_secs(4),
    }
}

async fn tls_connect(
    addr: std::net::SocketAddr,
    roots: &rustls::RootCertStore,
    alpn: &[&[u8]],
) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let mut cfg = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots.clone())
    .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg))
        .connect("localhost".try_into().unwrap(), tcp)
        .await
}

/// Whether the server closes `s` within `within` (reading until EOF/error).
async fn closed_within<S: tokio::io::AsyncRead + Unpin>(
    s: &mut S,
    within: std::time::Duration,
) -> bool {
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 4096];
    tokio::time::timeout(within, async {
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })
    .await
    .is_ok()
}

const GET: &[u8] = b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n";

#[tokio::test]
async fn admin_tls_connections_cant_be_held_open() {
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (_server, addr, roots) = tls_listener_with(short_limits()).await;

    // HTTP/2 is not offered: an h2-only client can't connect.
    assert!(tls_connect(addr, &roots, &[b"h2"]).await.is_err());

    // No TLS handshake: closed after the handshake timeout.
    let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    assert!(
        closed_within(&mut tcp, Duration::from_secs(3)).await,
        "silent TCP"
    );

    // Handshake, then nothing: closed (header timeout or idle).
    let mut s = tls_connect(addr, &roots, &[b"http/1.1"]).await.unwrap();
    assert!(
        closed_within(&mut s, Duration::from_secs(3)).await,
        "idle after handshake"
    );

    // Headers trickled a byte at a time: closed by the header timeout.
    let mut s = tls_connect(addr, &roots, &[]).await.unwrap();
    let t = Instant::now();
    let mut cut = false;
    for b in GET.iter().cycle().take(40) {
        if s.write_all(&[*b]).await.is_err() || s.flush().await.is_err() {
            cut = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(
        cut || closed_within(&mut s, Duration::from_millis(500)).await,
        "trickle"
    );
    assert!(t.elapsed() < Duration::from_secs(4));

    // A request, then an idle keep-alive connection: closed.
    let mut s = tls_connect(addr, &roots, &[]).await.unwrap();
    s.write_all(GET).await.unwrap();
    let mut buf = [0u8; 1024];
    let n = s.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
    assert!(
        closed_within(&mut s, Duration::from_secs(3)).await,
        "idle keep-alive"
    );

    // A body promised but never sent (the handler waits for it): closed
    // once nothing moves.
    let mut s = tls_connect(addr, &roots, &[]).await.unwrap();
    let req = format!(
        "POST /api/v1/orgs HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {ADMIN_TOKEN}\r\n\
         content-type: application/json\r\ncontent-length: 100\r\n\r\n{{"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    assert!(
        closed_within(&mut s, Duration::from_secs(3)).await,
        "stalled body"
    );

    // A busy connection still ends at its lifetime.
    let mut s = tls_connect(addr, &roots, &[]).await.unwrap();
    let t = Instant::now();
    let ended = loop {
        if t.elapsed() > Duration::from_secs(8) {
            break false;
        }
        if s.write_all(GET).await.is_err() {
            break true;
        }
        match tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {}
            _ => break true,
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    };
    assert!(ended, "busy connection outlived its lifetime");
    assert!(
        t.elapsed() >= Duration::from_secs(3),
        "closed too early: {:?}",
        t.elapsed()
    );
}

#[tokio::test]
async fn one_address_cant_take_every_admin_connection() {
    use std::time::Duration;
    let mut limits = short_limits();
    limits.idle = Duration::from_secs(30);
    limits.header_read = Duration::from_secs(30);
    limits.lifetime = Duration::from_secs(60);
    let (_server, addr, roots) = tls_listener_with(limits).await;
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(tls_connect(addr, &roots, &[]).await.unwrap());
    }
    // The fourth from the same address is dropped at once, before TLS.
    assert!(tls_connect(addr, &roots, &[]).await.is_err());
    // Its slots come back when connections close.
    held.pop();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut s = tls_connect(addr, &roots, &[]).await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    s.write_all(GET).await.unwrap();
    let mut buf = [0u8; 64];
    let n = s.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
}

/// The console's automatic refreshes (`X-Samara-Background`) are served but
/// don't count as use, so an unattended console still idles out.
#[tokio::test]
async fn background_refreshes_dont_keep_a_session_alive() {
    let server = Server::start_sso(team()).await;
    let mut b = signed_in(&server, "viewer@example.com").await;
    let bg = [(samara_server::auth::BACKGROUND_HEADER, "1")];
    let left = |p: samara_e2e::Page| p.json()["idle_seconds_left"].as_u64().unwrap();
    let full = left(b.send(&server, "GET", "/auth/session", &bg, None).await);
    assert_eq!(full, 3600);
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    let p = b.send(&server, "GET", "/api/v1/orgs", &bg, None).await;
    assert_eq!(p.status, StatusCode::OK);
    let after_bg = left(b.send(&server, "GET", "/auth/session", &bg, None).await);
    assert!(after_bg < full, "background request extended the session");
    // A request without the header is use.
    assert_eq!(b.get(&server, "/api/v1/orgs").await.status, StatusCode::OK);
    let after_use = left(b.send(&server, "GET", "/auth/session", &bg, None).await);
    assert_eq!(after_use, 3600);
}
