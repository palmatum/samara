// SPDX-License-Identifier: AGPL-3.0-or-later
//! DLP findings and policy: B8 (findings keep masked samples and full
//! paths, cleaned and bounded; alerts, notifications and the event log
//! never carry samples), B4/B7 (policy validated, findings read through the
//! admin API, org-scoped). See docs/security/boundaries.md and docs/dlp.md.

use std::sync::atomic::{AtomicU64, Ordering};

use axum::http::StatusCode;
use samara_e2e::{ADMIN_TOKEN, Agent, Server, admin_call};
use samara_proto::v1::agent_service_client::AgentServiceClient;
use samara_proto::v1::{DlpMatch, DlpViolation, Event, ProcessInfo, Severity, event};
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

fn violation(rule: &str, path: &str) -> Event {
    Event {
        id: format!("d{}", NEXT.fetch_add(1, Ordering::Relaxed)),
        timestamp_ms: samara_common::now_ms(),
        severity: Severity::High as i32,
        kind: Some(event::Kind::DlpViolation(DlpViolation {
            channel: "usb".into(),
            resource: path.into(),
            matches: vec![
                DlpMatch {
                    rule_id: rule.into(),
                    detector: "us_ssn".into(),
                    count: 12,
                    samples: vec!["Patient SSN ***-**-6789".into()],
                    ..Default::default()
                },
                DlpMatch {
                    rule_id: rule.into(),
                    detector: "employee_id".into(),
                    count: 1,
                    samples: vec!["EMP-******".into()],
                    ..Default::default()
                },
            ],
            process: Some(ProcessInfo {
                executable: "C:\\Windows\\explorer.exe".into(),
                user: "ACME\\alice".into(),
                ..Default::default()
            }),
            size: 4096,
            // A claim the server doesn't take: what was done is the policy's.
            action_taken: samara_proto::v1::Action::Block as i32,
            ..Default::default()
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

async fn findings(server: &Server, org: &str, query: &str) -> Vec<Value> {
    let (s, body) = call(
        server,
        "GET",
        &format!("/api/v1/orgs/{org}/dlp/findings{query}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    body.as_array().unwrap().clone()
}

async fn dlp_alerts(server: &Server, org: &str) -> Vec<Value> {
    let (_, body) = call(server, "GET", &format!("/api/v1/orgs/{org}/alerts"), None).await;
    body.as_array()
        .unwrap()
        .iter()
        .filter(|a| a["kind"] == "dlp_violation")
        .cloned()
        .collect()
}

fn policy(action: &str, severity: &str) -> Value {
    json!({
        "dlp_classifiers": [{"id": "employee_id", "name": "Employee ID",
                             "pattern": "EMP-(?P<v>\\d{6})"}],
        "dlp_rules": [{"id": "phi", "name": "PHI to USB",
                       "detectors": ["us_ssn", "employee_id"],
                       "action": action, "severity": severity, "channels": ["usb"]}]
    })
}

#[tokio::test]
async fn findings_keep_masked_samples_and_full_paths_for_admins_only() {
    let server = Server::start().await;
    let (org, id, mut c) = setup(&server, "Acme").await;
    let (other, _, _) = setup(&server, "Other").await;
    let (s, _) = call(
        &server,
        "PUT",
        &format!("/api/v1/orgs/{org}/policy"),
        Some(policy("audit", "medium")),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let path = "E:\\Clinic\\2026\\patients.xlsx";
    send(&mut c, vec![violation("phi", path)]).await;

    let list = findings(&server, &org, "").await;
    assert_eq!(list.len(), 1);
    let f = &list[0];
    assert_eq!(f["agent_id"], id.as_str());
    assert_eq!(f["resource"], path);
    assert_eq!(f["rule_id"], "phi");
    assert_eq!(f["channel"], "usb");
    // What was done is the policy's: the agent claimed "block".
    assert_eq!(f["action"], "audit");
    assert_eq!(f["user"], "ACME\\alice");
    assert_eq!(f["size"], 4096);
    assert_eq!(f["matches"][0]["detector"], "us_ssn");
    assert_eq!(f["matches"][0]["category"], "phi_pii");
    assert_eq!(f["matches"][0]["count"], 12);
    assert_eq!(f["matches"][0]["samples"][0], "Patient SSN ***-**-6789");
    assert_eq!(f["matches"][1]["category"], "custom");

    // Audit rules record without alerting.
    assert!(dlp_alerts(&server, &org).await.is_empty());
    // The event log names what was found, never a sample.
    let (_, events) = call(&server, "GET", &format!("/api/v1/orgs/{org}/events"), None).await;
    let text = events.to_string();
    assert!(text.contains("us_ssn x12"), "{text}");
    assert!(
        !text.contains("6789") && !text.contains("Patient"),
        "{text}"
    );

    // Another org sees none of it, by listing or by naming the device.
    assert!(findings(&server, &other, "").await.is_empty());
    assert!(
        findings(&server, &other, &format!("?agent={id}"))
            .await
            .is_empty()
    );
    // Unknown orgs and no credentials are refused.
    let (s, _) = call(&server, "GET", "/api/v1/orgs/nope/dlp/findings", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = admin_call(
        &server,
        "GET",
        &format!("/api/v1/orgs/{org}/dlp/findings"),
        None,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn alert_rules_alert_at_their_severity_without_samples() {
    let server = Server::start().await;
    let (org, _, mut c) = setup(&server, "Acme").await;
    call(
        &server,
        "PUT",
        &format!("/api/v1/orgs/{org}/policy"),
        Some(policy("alert", "critical")),
    )
    .await;
    send(&mut c, vec![violation("phi", "/Volumes/USB/a.docx")]).await;
    let alerts = dlp_alerts(&server, &org).await;
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0]["severity"], "critical");
    assert_eq!(alerts[0]["check_id"], "dlp:phi");
    assert!(!alerts[0].to_string().contains("6789"));
    // A rule the policy doesn't have still alerts (at high), so a report is
    // never silently dropped.
    send(&mut c, vec![violation("gone", "/Volumes/USB/b.docx")]).await;
    let alerts = dlp_alerts(&server, &org).await;
    let gone = alerts.iter().find(|a| a["check_id"] == "dlp:gone").unwrap();
    assert_eq!(gone["severity"], "high");
    assert_eq!(findings(&server, &org, "").await.len(), 2);
}

#[tokio::test]
async fn hostile_findings_are_cleaned_and_bounded() {
    let server = Server::start().await;
    let (org, id, mut c) = setup(&server, "Acme").await;
    let mut ev = violation("phi", "x");
    let Some(event::Kind::DlpViolation(d)) = ev.kind.as_mut() else {
        unreachable!()
    };
    d.resource = format!("/tmp/{}\u{202e}\n", "p".repeat(100_000));
    d.channel = "<img src=x>".into();
    d.matches[0].samples = vec!["s\u{1b}[2J".repeat(10_000); 50];
    d.matches[0].detector = "US SSN".into();
    let one = d.matches[1].clone();
    d.matches.extend(std::iter::repeat_n(one, 200));
    ev.timestamp_ms = i64::MAX;
    send(&mut c, vec![ev]).await;
    let f = &findings(&server, &org, "").await[0];
    let resource = f["resource"].as_str().unwrap();
    assert!(resource.chars().count() <= samara_server::dlp::MAX_RESOURCE);
    assert!(!resource.contains(['\u{202e}', '\n']));
    assert_eq!(f["channel"], "other");
    // No policy rule: it alerts, and never claims it blocked.
    assert_eq!(f["action"], "alert");
    let alert = &dlp_alerts(&server, &org).await[0];
    assert_eq!(alert["title"], "Sensitive data via other");
    assert!(f["timestamp_ms"].as_i64().unwrap() <= samara_common::now_ms());
    let matches = f["matches"].as_array().unwrap();
    assert_eq!(matches.len(), samara_server::dlp::MAX_MATCHES);
    // The invalid detector id was dropped, not stored.
    assert!(matches.iter().all(|m| m["detector"] == "employee_id"));

    // One stream keeps at most 1,000 findings.
    let many: Vec<Event> = (0..1_200).map(|_| violation("phi", "y")).collect();
    send(&mut c, many).await;
    let all = findings(&server, &org, &format!("?agent={id}&limit=500")).await;
    assert_eq!(all.len(), 500);
    let mut total = all.len();
    let mut before = all.last().unwrap()["seq"].as_i64().unwrap();
    loop {
        let page = findings(&server, &org, &format!("?before={before}&limit=500")).await;
        if page.is_empty() {
            break;
        }
        total += page.len();
        before = page.last().unwrap()["seq"].as_i64().unwrap();
    }
    assert_eq!(total, 1 + 1_000);
}

#[tokio::test]
async fn files_an_agent_could_not_scan_alert_as_a_gap_even_under_an_audit_rule() {
    let server = Server::start().await;
    let (org, _, mut c) = setup(&server, "Acme").await;
    call(
        &server,
        "PUT",
        &format!("/api/v1/orgs/{org}/policy"),
        Some(policy("audit", "low")),
    )
    .await;
    let gap = |channel: &str| Event {
        id: format!("d{}", NEXT.fetch_add(1, Ordering::Relaxed)),
        timestamp_ms: samara_common::now_ms(),
        severity: Severity::Medium as i32,
        kind: Some(event::Kind::DlpViolation(DlpViolation {
            channel: channel.into(),
            resource: "E:\\\u{202e}".into(),
            unscanned: 10_500,
            ..Default::default()
        })),
    };
    let gaps = |body: &Value| -> Vec<Value> {
        body.as_array()
            .unwrap()
            .iter()
            .filter(|a| a["check_id"] == "dlp:unscanned")
            .cloned()
            .collect()
    };
    // A channel the server doesn't know is named "other", as for findings.
    send(&mut c, vec![gap("<b>")]).await;
    let (_, body) = call(&server, "GET", &format!("/api/v1/orgs/{org}/alerts"), None).await;
    let first = gaps(&body);
    assert_eq!(first.len(), 1, "{body}");
    assert_eq!(first[0]["severity"], "medium");
    assert_eq!(first[0]["kind"], "dlp_violation");
    assert_eq!(
        first[0]["title"],
        "Files not scanned for sensitive data via other"
    );
    send(&mut c, vec![gap("usb")]).await;
    let (_, body) = call(&server, "GET", &format!("/api/v1/orgs/{org}/alerts"), None).await;
    let again = gaps(&body);
    assert_eq!(again.len(), 1, "one alert per device and key: {body}");
    assert_eq!(again[0]["hits"], 2);
    let text = body.to_string();
    assert!(text.contains("10500 files written to"), "{text}");
    assert!(
        !text.contains('\u{202e}') && !text.contains("<b>"),
        "{text}"
    );
    // Not a finding: nothing was found.
    assert!(findings(&server, &org, "").await.is_empty());
    // With matches it is a finding, recorded as the audit rule says.
    let mut ev = violation("phi", "E:\\a.txt");
    if let Some(event::Kind::DlpViolation(d)) = ev.kind.as_mut() {
        d.unscanned = 3;
    }
    send(&mut c, vec![ev]).await;
    let list = findings(&server, &org, "").await;
    assert_eq!((list.len(), list[0]["action"].as_str()), (1, Some("audit")));
}

#[tokio::test]
async fn revoked_agents_findings_are_not_stored() {
    let server = Server::start().await;
    let (org, id, mut c) = setup(&server, "Acme").await;
    let (s, _) = call(
        &server,
        "POST",
        &format!("/api/v1/orgs/{org}/agents/{id}/revoke"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let _ = c
        .report_events(tokio_stream::iter(vec![violation("phi", "z")]))
        .await;
    assert!(findings(&server, &org, "").await.is_empty());
}

#[tokio::test]
async fn dlp_policy_is_validated() {
    let server = Server::start().await;
    let org = server.app.store.create_org("Acme".into()).unwrap().id;
    let uri = format!("/api/v1/orgs/{org}/policy");
    let put = |body: Value| {
        let (server, uri) = (&server, uri.clone());
        async move { call(server, "PUT", &uri, Some(body)).await }
    };
    let with = |f: &dyn Fn(&mut Value)| {
        let mut p = policy("alert", "high");
        f(&mut p);
        p
    };
    let bad = [
        with(&|p| p["dlp_rules"][0]["detectors"] = json!(["nope"])),
        with(&|p| p["dlp_rules"][0]["channels"] = json!(["fax"])),
        with(&|p| p["dlp_rules"][0]["action"] = json!("block")),
        with(&|p| p["dlp_rules"][0]["id"] = json!("Bad Id")),
        with(&|p| p["dlp_rules"][0]["min_matches"] = json!(0)),
        with(&|p| p["dlp_classifiers"][0]["pattern"] = json!("a*")),
        with(&|p| p["dlp_classifiers"][0]["pattern"] = json!("(")),
        with(&|p| p["dlp_classifiers"][0]["pattern"] = json!("\\w{2000}")),
        with(&|p| p["dlp_classifiers"][0]["id"] = json!("us_ssn")),
        with(&|p| p["dlp_classifiers"][0]["name"] = json!("a\u{202e}")),
        with(&|p| p["dlp_classifiers"][0]["extra"] = json!(1)),
        // A misspelt field is refused, not dropped ("channel" for "channels").
        with(&|p| p["dlp_rules"][0]["channel"] = json!(["usb"])),
        // The rule uses a classifier that is no longer defined.
        with(&|p| p["dlp_classifiers"] = json!([])),
    ];
    for b in bad {
        let (s, body) = put(b.clone()).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b} -> {body}");
    }
    let (_, p) = call(&server, "GET", &uri, None).await;
    assert_eq!(p["version"], 1, "a rejected policy must not be stored");

    let (s, _) = put(policy("alert", "high")).await;
    assert_eq!(s, StatusCode::OK);
    let (_, p) = call(&server, "GET", &uri, None).await;
    assert_eq!(p["dlp_classifiers"][0]["pattern"], "EMP-(?P<v>\\d{6})");
    assert_eq!(p["dlp_classifiers"][0]["secret"], false);

    // The built-ins and channels a rule can use.
    let (s, cl) = call(&server, "GET", "/api/v1/dlp/classifiers", None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        cl["builtin"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["id"] == "us_ssn")
    );
    assert!(cl["channels"].as_array().unwrap().contains(&json!("usb")));
}
