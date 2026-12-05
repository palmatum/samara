// SPDX-License-Identifier: AGPL-3.0-or-later
//! The browser extension's URL rules: B4/B7 (validated before agents get
//! them, written only by policy admins, org-scoped), and saving the DLP
//! rules or the browser rules never drops the other. See
//! docs/security/boundaries.md and docs/browser.md.

use axum::http::StatusCode;
use samara_e2e::{ADMIN_TOKEN, Agent, Server, admin_call};
use samara_proto::v1::GetPolicyRequest;
use samara_proto::v1::url_rule::{Match, When};
use serde_json::{Value, json};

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

fn rules() -> Value {
    json!({"url_rules": [
        {"id": "emr", "name": "EMR on compliant devices only", "match": "prefix",
         "pattern": "https://EMR.example.com", "when": "not_compliant",
         "message": "The EMR opens only on a compliant device."},
        {"id": "paste", "name": "Paste sites", "match": "domain", "pattern": "Paste.Example"},
        {"id": "admin", "name": "Admin pages", "match": "regex",
         "pattern": "^https://[a-z]+\\.example\\.com/admin"}
    ]})
}

#[tokio::test]
async fn url_rules_are_validated_normalized_and_reach_agents() {
    let server = Server::start().await;
    let (org, url) = server.org_with_token("Acme", None);
    let org = org.id;
    let uri = format!("/api/v1/orgs/{org}/browser");
    let with = |f: &dyn Fn(&mut Value)| {
        let mut b = rules();
        f(&mut b);
        b
    };
    let bad = [
        with(&|b| b["url_rules"][0]["pattern"] = json!("javascript:alert(1)")),
        with(&|b| b["url_rules"][0]["pattern"] = json!("https://example.com/*")),
        with(&|b| b["url_rules"][1]["pattern"] = json!("*.paste.example")),
        with(&|b| b["url_rules"][2]["pattern"] = json!("(")),
        with(&|b| b["url_rules"][0]["when"] = json!("sometimes")),
        with(&|b| b["url_rules"][0]["match"] = json!("glob")),
        with(&|b| b["url_rules"][0]["message"] = json!("hi\u{202e}")),
        with(&|b| b["url_rules"][1]["id"] = json!("emr")),
        // A misspelt field is refused, not dropped.
        with(&|b| b["url_rules"][0]["pattrn"] = json!("x")),
        with(&|b| b["rules"] = json!([])),
    ];
    for b in bad {
        let (s, body) = call(&server, "PUT", &uri, Some(b.clone())).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b} -> {body}");
        // Through the whole-policy route too.
        let (s, body) = call(
            &server,
            "PUT",
            &format!("/api/v1/orgs/{org}/policy"),
            Some(json!({"browser": b})),
        )
        .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b} -> {body}");
    }
    let (_, got) = call(&server, "GET", &uri, None).await;
    assert_eq!(
        got,
        json!({"url_rules": [], "manage": {}}),
        "a rejected rule set must not be stored"
    );

    let (s, _) = call(&server, "PUT", &uri, Some(rules())).await;
    assert_eq!(s, StatusCode::OK);
    let (_, got) = call(&server, "GET", &uri, None).await;
    assert_eq!(got["url_rules"][0]["pattern"], "https://emr.example.com/");
    assert_eq!(got["url_rules"][0]["when"], "not_compliant");
    assert_eq!(got["url_rules"][1]["pattern"], "paste.example");
    assert_eq!(got["url_rules"][1]["when"], "always");

    // The agent gets them with the policy, in the form the browser matches.
    let agent = Agent::new();
    agent.enroll(&url).await.unwrap();
    let mut c = agent.connect(&server.target()).await.unwrap();
    let p = c
        .get_policy(GetPolicyRequest::default())
        .await
        .unwrap()
        .into_inner();
    let b = p.browser.unwrap();
    assert_eq!(b.url_rules.len(), 3);
    assert_eq!(b.url_rules[0].r#match(), Match::Prefix);
    assert_eq!(b.url_rules[0].when(), When::NotCompliant);
    assert_eq!(
        b.url_rules[0].message,
        "The EMR opens only on a compliant device."
    );
    assert_eq!(b.url_rules[2].r#match(), Match::Regex);

    // Another organization's are its own.
    let other = server.app.store.create_org("Other".into()).unwrap().id;
    let (_, theirs) = call(
        &server,
        "GET",
        &format!("/api/v1/orgs/{other}/browser"),
        None,
    )
    .await;
    assert_eq!(theirs, json!({"url_rules": [], "manage": {}}));
}

#[tokio::test]
async fn saving_dlp_rules_keeps_browser_rules_and_back() {
    let server = Server::start().await;
    let org = server.app.store.create_org("Acme".into()).unwrap().id;
    let policy = format!("/api/v1/orgs/{org}/policy");
    let browser = format!("/api/v1/orgs/{org}/browser");
    let dlp = json!({"dlp_rules": [{"id": "ssn", "name": "SSNs", "detectors": ["us_ssn"],
                                    "action": "alert", "severity": "high"}]});

    let (s, _) = call(&server, "PUT", &browser, Some(rules())).await;
    assert_eq!(s, StatusCode::OK);
    // A DLP editor that doesn't send the browser section keeps it.
    let (s, _) = call(&server, "PUT", &policy, Some(dlp.clone())).await;
    assert_eq!(s, StatusCode::OK);
    let (_, p) = call(&server, "GET", &policy, None).await;
    assert_eq!(p["dlp_rules"][0]["id"], "ssn");
    assert_eq!(p["browser"]["url_rules"].as_array().unwrap().len(), 3);
    // Saving the browser rules keeps the DLP rules.
    let (s, _) = call(
        &server,
        "PUT",
        &browser,
        Some(json!({"url_rules": [rules()["url_rules"][1]]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, p) = call(&server, "GET", &policy, None).await;
    assert_eq!(p["dlp_rules"][0]["id"], "ssn");
    assert_eq!(p["browser"]["url_rules"].as_array().unwrap().len(), 1);
    // A policy that does send it replaces it.
    let mut both = dlp;
    both["browser"] = json!({"url_rules": []});
    let (s, _) = call(&server, "PUT", &policy, Some(both)).await;
    assert_eq!(s, StatusCode::OK);
    let (_, b) = call(&server, "GET", &browser, None).await;
    assert_eq!(b, json!({"url_rules": [], "manage": {}}));
}

const ID: &str = "obefcpabjbpggpgcdomaniopjclhlppj";
const CHROME_STORE: &str = "https://clients2.google.com/service/update2/crx";

#[tokio::test]
async fn managed_browsers_are_validated_kept_and_reach_agents() {
    let server = Server::start().await;
    let (org, url) = server.org_with_token("Acme", None);
    let org = org.id;
    let browser = format!("/api/v1/orgs/{org}/browser");
    let policy = format!("/api/v1/orgs/{org}/policy");
    let with = |manage: Value| {
        let mut b = rules();
        b["manage"] = manage;
        b
    };
    let bad = [
        json!({"chrome": {"extension_id": "short"}}),
        json!({"chrome": {"extension_id": "obefcpabjbpggpgcdomaniopjclhlppz"}}),
        json!({"chrome": {"extension_id": "OBEFCPABJBPGGPGCDOMANIOPJCLHLPPJ"}}),
        json!({"edge": {"extension_id": ID, "update_url": "http://u.example/x"}}),
        // The entry is "ID;URL": a separator in the URL would add another.
        json!({"edge": {"extension_id": ID, "update_url": "https://u.example/x;y"}}),
        json!({"edge": {"extension_id": ID, "update_url": "https://u.example/a b"}}),
        json!({"edge": {"extension_id": ID, "update_url": "https://u.example/x\"y"}}),
        json!({"edge": {"extension_id": ID, "update_url": "https://me:pw@u.example/x"}}),
        json!({"edge": {"extension_id": ID, "update_url": "https://u.example/x#y"}}),
        json!({"edge": {"extension_id": ID, "update_url": "file:///etc/passwd"}}),
        json!({"edge": {"extension_id": ID, "update_url": format!("https://u.example/{}", "a".repeat(512))}}),
        // Misspelt or unknown fields are refused, not dropped.
        json!({"firefox": {"extension_id": ID}}),
        json!({"chrome": {"extension_id": ID, "updateurl": "https://u.example/x"}}),
    ];
    for m in bad {
        let b = with(m.clone());
        let (s, body) = call(&server, "PUT", &browser, Some(b.clone())).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{m} -> {body}");
        let (s, body) = call(&server, "PUT", &policy, Some(json!({"browser": b}))).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{m} -> {body}");
    }
    let (_, got) = call(&server, "GET", &browser, None).await;
    assert_eq!(got["manage"], json!({}), "nothing refused is stored");

    let m = json!({"chrome": {"extension_id": ID},
                   "edge": {"extension_id": ID, "update_url": "https://Updates.Example/samara.xml"}});
    let (s, body) = call(&server, "PUT", &browser, Some(with(m))).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let (_, got) = call(&server, "GET", &browser, None).await;
    assert_eq!(got["manage"]["chrome"]["update_url"], CHROME_STORE);
    assert_eq!(
        got["manage"]["edge"]["update_url"],
        "https://updates.example/samara.xml"
    );

    // The audit log records exactly what agents will force-install.
    let last = || {
        let e = server.app.store.audit(None, None, 1).unwrap();
        e[0].detail["managed_browsers"].clone()
    };
    assert_eq!(
        last(),
        json!({"before": {}, "after": {
            "chrome": {"extension_id": ID, "update_url": CHROME_STORE},
            "edge": {"extension_id": ID, "update_url": "https://updates.example/samara.xml"}}})
    );
    let (s, _) = call(
        &server,
        "PUT",
        &policy,
        Some(json!({"browser": with(json!({"chrome": {"extension_id": ID}}))})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        last()["before"]["edge"]["update_url"],
        "https://updates.example/samara.xml"
    );
    assert_eq!(
        last()["after"],
        json!({"chrome": {"extension_id": ID, "update_url": CHROME_STORE}})
    );
    let m = json!({"chrome": {"extension_id": ID},
                   "edge": {"extension_id": ID, "update_url": "https://Updates.Example/samara.xml"}});
    let (s, _) = call(&server, "PUT", &browser, Some(with(m))).await;
    assert_eq!(s, StatusCode::OK);

    // Saving the rules alone, the DLP rules alone, or a whole policy whose
    // browser section leaves it out keeps it.
    let (s, _) = call(&server, "PUT", &browser, Some(rules())).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(last(), Value::Null, "nothing to record when it's kept");
    let (s, _) = call(&server, "PUT", &policy, Some(json!({"dlp_rules": []}))).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&server, "PUT", &policy, Some(json!({"browser": rules()}))).await;
    assert_eq!(s, StatusCode::OK);
    let (_, got) = call(&server, "GET", &browser, None).await;
    assert_eq!(got["manage"]["chrome"]["extension_id"], ID);

    // The agent gets it with the policy.
    let agent = Agent::new();
    agent.enroll(&url).await.unwrap();
    let mut c = agent.connect(&server.target()).await.unwrap();
    let get = async |c: &mut samara_proto::v1::agent_service_client::AgentServiceClient<_>| {
        c.get_policy(GetPolicyRequest::default())
            .await
            .unwrap()
            .into_inner()
            .browser
            .unwrap()
            .manage
            .unwrap()
    };
    let m = get(&mut c).await;
    let chrome = m.chrome.unwrap();
    assert_eq!(chrome.extension_id, ID);
    assert_eq!(chrome.update_url, CHROME_STORE);
    assert_eq!(
        m.edge.unwrap().update_url,
        "https://updates.example/samara.xml"
    );

    // `{}` turns it off, and the agent is told.
    let (s, _) = call(&server, "PUT", &browser, Some(with(json!({})))).await;
    assert_eq!(s, StatusCode::OK);
    let m = get(&mut c).await;
    assert!(m.chrome.is_none() && m.edge.is_none());

    // Another organization's is its own.
    let other = server.app.store.create_org("Other".into()).unwrap().id;
    let (s, _) = call(
        &server,
        "PUT",
        &format!("/api/v1/orgs/{other}/browser"),
        Some(with(json!({"chrome": {"extension_id": ID}}))),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let m = get(&mut c).await;
    assert!(m.chrome.is_none(), "another organization's setting leaked");
}
