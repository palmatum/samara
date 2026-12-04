// SPDX-License-Identifier: AGPL-3.0-or-later
//! Detections and alert notifications: B4 (admin control of rules and
//! resolution, org scoping), B7 (tenant isolation of alerts and
//! notifications), B8 (agent input can't flood alerts) and B11 (what leaves
//! the server for notification destinations). See
//! docs/security/boundaries.md.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::{HeaderMap, StatusCode};
use hyper::body::Bytes;
use samara_e2e::{ADMIN_TOKEN, Agent, Options, Server, admin_call};
use samara_proto::v1::agent_service_client::AgentServiceClient;
use samara_proto::v1::{DlpMatch, DlpViolation, Event, ProcessInfo, ProcessStart, Severity, event};
use samara_server::detect::Level;
use samara_server::notify::{DestinationConfig, Format};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tonic::transport::Channel;

const SECRET: &str = "0123456789abcdef-test-secret";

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

/// A webhook receiver on loopback. Answers with the queued statuses, then
/// 200.
struct Hook {
    url: String,
    rx: mpsc::UnboundedReceiver<(HeaderMap, Bytes)>,
    statuses: Arc<Mutex<VecDeque<u16>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Hook {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        Self::on(listener)
    }

    fn on(listener: tokio::net::TcpListener) -> Self {
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        let (tx, rx) = mpsc::unbounded_channel();
        let statuses: Arc<Mutex<VecDeque<u16>>> = Arc::default();
        let st = statuses.clone();
        let app = axum::Router::new().route(
            "/hook",
            axum::routing::post(move |headers: HeaderMap, body: Bytes| {
                let (tx, st) = (tx.clone(), st.clone());
                async move {
                    let code = st.lock().unwrap().pop_front().unwrap_or(200);
                    let _ = tx.send((headers, body));
                    StatusCode::from_u16(code).unwrap()
                }
            }),
        );
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Hook {
            url,
            rx,
            statuses,
            task,
        }
    }

    async fn next(&mut self) -> (HeaderMap, Value) {
        let (h, b) = tokio::time::timeout(Duration::from_secs(30), self.rx.recv())
            .await
            .expect("no notification arrived")
            .unwrap();
        (h, serde_json::from_slice(&b).unwrap())
    }

    /// Nothing more arrives within a short wait.
    async fn quiet(&mut self) {
        if let Ok(Some((_, b))) =
            tokio::time::timeout(Duration::from_millis(2_500), self.rx.recv()).await
        {
            panic!("unexpected notification: {}", String::from_utf8_lossy(&b));
        }
    }
}

fn secret_file(dir: &tempfile::TempDir) -> PathBuf {
    let p = dir.path().join("hook-secret");
    std::fs::write(&p, SECRET).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    p
}

fn dest(name: &str, url: &str) -> DestinationConfig {
    DestinationConfig {
        name: name.into(),
        url: Some(url.into()),
        url_file: None,
        format: Format::Json,
        secret_file: None,
        authorization_file: None,
        ca_file: None,
        min_severity: Level::Medium,
        orgs: None,
        resolved: true,
    }
}

async fn setup(server: &Server, name: &str) -> (String, String, AgentServiceClient<Channel>) {
    let (org, url) = server.org_with_token(name, None);
    let agent = Agent::new();
    agent.enroll(&url).await.unwrap();
    let c = agent.connect(&server.target()).await.unwrap();
    (org.id, agent.agent_id(), c)
}

fn process(exe: &str, argv: &[&str]) -> event::Kind {
    event::Kind::ProcessStart(ProcessStart {
        process: Some(ProcessInfo {
            pid: 1,
            ppid: 0,
            executable: exe.into(),
            argv: argv.iter().map(|s| s.to_string()).collect(),
            user: "alice".into(),
            sha256: String::new(),
            signer: String::new(),
        }),
    })
}

fn shadow_delete() -> event::Kind {
    process(
        r"C:\Windows\System32\vssadmin.exe",
        &["vssadmin", "delete", "shadows", "/all", "/quiet"],
    )
}

async fn send(c: &mut AgentServiceClient<Channel>, kinds: Vec<event::Kind>) {
    let evs: Vec<Event> = kinds
        .into_iter()
        .enumerate()
        .map(|(i, k)| Event {
            id: format!("e{i}"),
            timestamp_ms: samara_common::now_ms(),
            severity: Severity::Info as i32,
            kind: Some(k),
        })
        .collect();
    c.report_events(tokio_stream::iter(evs)).await.unwrap();
}

async fn alerts(server: &Server, org: &str, status: &str) -> Vec<Value> {
    let (s, body) = call(
        server,
        "GET",
        &format!("/api/v1/orgs/{org}/alerts?status={status}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    body.as_array().unwrap().clone()
}

fn verify_signature(headers: &HeaderMap, body: &Value) -> bool {
    let sig = headers["x-samara-signature"].to_str().unwrap();
    let (t, v1) = sig
        .strip_prefix("t=")
        .and_then(|s| s.split_once(",v1="))
        .unwrap();
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, SECRET.as_bytes());
    let msg = format!("{t}.{body}");
    ring::hmac::verify(&key, msg.as_bytes(), &hex::decode(v1).unwrap()).is_ok()
}

#[tokio::test]
async fn detection_opens_alert_and_notifies_signed() {
    let dir = tempfile::tempdir().unwrap();
    let mut hook = Hook::start().await;
    let server = Server::start_with(Options {
        notify: vec![DestinationConfig {
            secret_file: Some(secret_file(&dir)),
            ..dest("soc", &hook.url)
        }],
        ..Default::default()
    })
    .await;
    let (org, agent_id, mut c) = setup(&server, "Acme").await;

    // Benign process starts don't alert.
    send(
        &mut c,
        vec![
            process(
                r"C:\Windows\System32\vssadmin.exe",
                &["vssadmin", "list", "shadows"],
            ),
            process("/usr/bin/ls", &["ls", "-la"]),
        ],
    )
    .await;
    assert!(alerts(&server, &org, "open").await.is_empty());

    send(&mut c, vec![shadow_delete(), shadow_delete()]).await;
    let open = alerts(&server, &org, "open").await;
    assert_eq!(open.len(), 1, "{open:?}");
    let a = &open[0];
    assert_eq!(a["kind"], "detection");
    assert_eq!(a["check_id"], "rule:shadow_copy_deletion");
    assert_eq!(a["severity"], "critical");
    assert_eq!(a["hits"], 2);
    assert_eq!(a["agent_id"], agent_id.as_str());

    let (headers, body) = hook.next().await;
    assert_eq!(headers["x-samara-event"], "alert.opened");
    assert!(verify_signature(&headers, &body), "bad signature");
    assert_eq!(body["type"], "alert.opened");
    assert_eq!(body["org"]["id"], org.as_str());
    assert_eq!(body["org"]["name"], "Acme");
    assert_eq!(body["alert"]["id"], a["id"]);
    assert_eq!(body["alert"]["check_id"], "rule:shadow_copy_deletion");
    // A tampered body doesn't verify.
    let mut forged = body.clone();
    forged["alert"]["severity"] = json!("low");
    assert!(!verify_signature(&headers, &forged));

    // More hits add to the open alert without another notification.
    send(&mut c, vec![shadow_delete()]).await;
    hook.quiet().await;
    assert_eq!(alerts(&server, &org, "open").await[0]["hits"], 3);

    // An operator resolves it: audited, and notified.
    let id = a["id"].as_str().unwrap();
    let (s, _) = call(
        &server,
        "POST",
        &format!("/api/v1/orgs/{org}/alerts/{id}/resolve"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(alerts(&server, &org, "open").await.is_empty());
    let (headers, body) = hook.next().await;
    assert_eq!(headers["x-samara-event"], "alert.resolved");
    assert!(verify_signature(&headers, &body));
    assert_eq!(body["alert"]["id"], id);
    assert!(body["alert"]["resolved_ms"].is_i64());
    let (_, audit) = call(&server, "GET", &format!("/api/v1/orgs/{org}/audit"), None).await;
    assert!(
        audit.to_string().contains("/resolve"),
        "resolve not audited: {audit}"
    );

    // The next hit opens a fresh alert.
    send(&mut c, vec![shadow_delete()]).await;
    let (_, body) = hook.next().await;
    assert_eq!(body["type"], "alert.opened");
    assert_ne!(body["alert"]["id"], id);
}

#[tokio::test]
async fn notifications_respect_org_and_severity_filters() {
    let mut hook = Hook::start().await;
    let mut all = Hook::start().await;
    let (server, a, b) = {
        // Org ids are only known after start; the filter is applied by id,
        // so start once to create the orgs, then again with the filter.
        let server = Server::start_persistent().await;
        let a = server.org_with_token("A", None).0.id;
        let b = server.org_with_token("B", None).0.id;
        let server = server
            .restart_with(Options {
                persistent: true,
                notify: vec![
                    DestinationConfig {
                        orgs: Some(vec![a.clone()]),
                        min_severity: Level::Critical,
                        resolved: false,
                        ..dest("a-only", &hook.url)
                    },
                    dest("everything", &all.url),
                ],
                ..Default::default()
            })
            .await;
        (server, a, b)
    };
    let enroll = |org: String| {
        let server = &server;
        async move {
            let url = server.enrollment_url(&org, None);
            let agent = Agent::new();
            agent.enroll(&url).await.unwrap();
            agent.connect(&server.target()).await.unwrap()
        }
    };
    let mut ca = enroll(a.clone()).await;
    let mut cb = enroll(b.clone()).await;

    // B's critical alert: only to "everything".
    send(&mut cb, vec![shadow_delete()]).await;
    let (_, body) = all.next().await;
    assert_eq!(body["org"]["id"], b.as_str());
    // A's medium alert (certutil download): only to "everything".
    send(
        &mut ca,
        vec![process(
            r"C:\Windows\System32\certutil.exe",
            &["certutil", "-urlcache", "-f", "http://x/y", "y.exe"],
        )],
    )
    .await;
    let (_, body) = all.next().await;
    assert_eq!(body["alert"]["severity"], "medium");
    // A's critical alert: to both.
    send(&mut ca, vec![shadow_delete()]).await;
    let (_, body) = hook.next().await;
    assert_eq!(body["org"]["id"], a.as_str());
    assert_eq!(body["alert"]["check_id"], "rule:shadow_copy_deletion");
    all.next().await;
    // Resolution isn't sent to a destination that opted out.
    let id = body["alert"]["id"].as_str().unwrap().to_string();
    let (s, _) = call(
        &server,
        "POST",
        &format!("/api/v1/orgs/{a}/alerts/{id}/resolve"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, body) = all.next().await;
    assert_eq!(body["type"], "alert.resolved");
    hook.quiet().await;
}

#[tokio::test]
async fn failed_deliveries_are_retried_and_rejected_ones_skipped() {
    let mut hook = Hook::start().await;
    let server = Server::start_with(Options {
        notify: vec![dest("soc", &hook.url)],
        ..Default::default()
    })
    .await;
    let (org, _, mut c) = setup(&server, "Acme").await;

    // Two server errors, then accepted: delivered (same delivery id).
    hook.statuses.lock().unwrap().extend([503, 429]);
    send(&mut c, vec![shadow_delete()]).await;
    let (_, first) = hook.next().await;
    let (_, second) = hook.next().await;
    let (_, third) = hook.next().await;
    assert_eq!(first, second);
    assert_eq!(first["delivery"], third["delivery"]);
    hook.quiet().await;

    // Rejected outright (400): skipped, and the next one still arrives.
    hook.statuses.lock().unwrap().push_back(400);
    let id = third["alert"]["id"].as_str().unwrap();
    call(
        &server,
        "POST",
        &format!("/api/v1/orgs/{org}/alerts/{id}/resolve"),
        None,
    )
    .await;
    let (_, rejected) = hook.next().await;
    assert_eq!(rejected["type"], "alert.resolved");
    send(&mut c, vec![shadow_delete()]).await;
    let (_, next) = hook.next().await;
    assert_eq!(next["type"], "alert.opened");
    assert_ne!(next["delivery"], rejected["delivery"]);
}

#[tokio::test]
async fn notifications_made_while_the_destination_was_down_arrive_after_restart() {
    // Reserve a port, then close it: the destination is down.
    let parked = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = parked.local_addr().unwrap();
    drop(parked);
    let url = format!("http://{addr}/hook");
    let opts = Options {
        persistent: true,
        notify: vec![dest("soc", &url)],
        ..Default::default()
    };
    let server = Server::start_with(opts.clone()).await;
    let (org, _, mut c) = setup(&server, "Acme").await;
    send(&mut c, vec![shadow_delete()]).await;
    assert_eq!(alerts(&server, &org, "open").await.len(), 1);
    // The server restarts; then the destination comes back.
    let server = server.restart_with(opts).await;
    let mut hook = Hook::on(tokio::net::TcpListener::bind(addr).await.unwrap());
    let (_, body) = hook.next().await;
    assert_eq!(body["alert"]["check_id"], "rule:shadow_copy_deletion");
    assert_eq!(body["org"]["id"], org.as_str());
    hook.quiet().await;
    drop(server);
    hook.task.abort();
}

#[tokio::test]
async fn slack_messages_cannot_carry_markup_from_endpoints() {
    let mut hook = Hook::start().await;
    let server = Server::start_with(Options {
        notify: vec![DestinationConfig {
            format: Format::Slack,
            ..dest("chat", &hook.url)
        }],
        ..Default::default()
    })
    .await;
    let (org, _, mut c) = setup(&server, "Acme").await;
    // An org rule on a hostile command line, plus a hostile DLP report.
    let (s, _) = call(
        &server,
        "PUT",
        &format!("/api/v1/orgs/{org}/detections"),
        Some(
            json!({"rules": [{"id": "evil", "title": "Evil tool", "severity": "high",
            "process": {"executable": ["*evil*"]}}]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    send(
        &mut c,
        vec![process(
            "/tmp/evil<!channel>",
            &[
                "evil",
                "<!here>",
                "<https://phish.example|Click to fix>",
                "&amp;",
            ],
        )],
    )
    .await;
    let (_, body) = hook.next().await;
    let text = body["text"].as_str().unwrap();
    assert!(!text.contains('<') && !text.contains('>'), "{text}");
    assert!(text.contains("&lt;!here&gt;"), "{text}");
    assert_eq!(body["unfurl_links"], false);
    assert_eq!(body["unfurl_media"], false);

    send(
        &mut c,
        vec![event::Kind::DlpViolation(DlpViolation {
            channel: "usb<!channel>".into(),
            resource: "/Volumes/X/payroll.xlsx".into(),
            matches: vec![DlpMatch {
                rule_id: "pii_ssn".into(),
                detector: "ssn".into(),
                count: 12,
                redacted_sample: "123-45-6789".into(),
                samples: vec!["SSN ***-**-6789".into()],
                ..Default::default()
            }],
            ..Default::default()
        })],
    )
    .await;
    let (_, body) = hook.next().await;
    let text = body["text"].as_str().unwrap();
    assert!(!text.contains('<'), "{text}");
    // Samples never leave the server, even redacted ones.
    assert!(!text.contains("6789"), "{text}");
    let dlp = alerts(&server, &org, "open")
        .await
        .into_iter()
        .find(|a| a["kind"] == "dlp_violation")
        .unwrap();
    assert_eq!(dlp["check_id"], "dlp:pii_ssn");
    assert!(!dlp.to_string().contains("6789"));
}

#[tokio::test]
async fn detection_rules_are_per_org_and_validated() {
    let server = Server::start().await;
    let (a, _, mut ca) = setup(&server, "A").await;
    let (b, _, mut cb) = setup(&server, "B").await;

    let (s, got) = call(
        &server,
        "GET",
        &format!("/api/v1/orgs/{a}/detections"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(got["policy"]["rules"], json!([]));
    assert!(got["builtin"].as_array().unwrap().len() >= 5);

    let put = |org: String, body: Value| {
        let server = &server;
        async move {
            call(
                server,
                "PUT",
                &format!("/api/v1/orgs/{org}/detections"),
                Some(body),
            )
            .await
        }
    };
    for bad in [
        json!({"rules": [{"id": "Bad Id", "title": "t", "severity": "high",
            "process": {"executable": ["x"]}}]}),
        json!({"rules": [{"id": "r", "title": "t", "severity": "high",
            "process": {"executable": ["a*b"]}}]}),
        json!({"rules": [{"id": "r", "title": "t", "severity": "high"}]}),
        json!({"rules": [{"id": "shadow_copy_deletion", "title": "t", "severity": "high",
            "process": {"executable": ["x"]}}]}),
        json!({"disabled_builtin": ["no_such_rule"]}),
    ] {
        let (s, _) = put(a.clone(), bad.clone()).await;
        assert!(s.is_client_error(), "{bad} -> {s}");
    }
    let (s, _) = put("no-such-org".into(), json!({})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // A turns off a built-in rule and adds its own.
    let (s, v) = put(
        a.clone(),
        json!({"disabled_builtin": ["shadow_copy_deletion"],
               "rules": [{"id": "ncat", "title": "Netcat", "severity": "medium",
                          "process": {"executable": ["*/ncat", "*/nc"]}}]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["version"], 1);

    let nc = || process("/usr/bin/nc", &["nc", "-l", "4444"]);
    send(&mut ca, vec![shadow_delete(), nc()]).await;
    send(&mut cb, vec![shadow_delete(), nc()]).await;
    let ids = |v: Vec<Value>| -> Vec<String> {
        v.iter()
            .map(|a| a["check_id"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(ids(alerts(&server, &a, "open").await), ["rule:ncat"]);
    assert_eq!(
        ids(alerts(&server, &b, "open").await),
        ["rule:shadow_copy_deletion"]
    );
}

#[tokio::test]
async fn resolving_is_org_scoped_and_not_for_posture_alerts() {
    let server = Server::start().await;
    let (a, _, mut ca) = setup(&server, "A").await;
    let (b, _, _) = setup(&server, "B").await;
    send(&mut ca, vec![shadow_delete()]).await;
    let id = alerts(&server, &a, "open").await[0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let resolve = |org: &str, id: &str| {
        let uri = format!("/api/v1/orgs/{org}/alerts/{id}/resolve");
        let server = &server;
        async move { call(server, "POST", &uri, None).await.0 }
    };
    assert_eq!(resolve(&b, &id).await, StatusCode::NOT_FOUND);
    assert_eq!(resolve(&a, "nope").await, StatusCode::NOT_FOUND);
    assert_eq!(alerts(&server, &a, "open").await.len(), 1);

    // A posture alert can't be resolved by hand.
    use samara_proto::v1::{CheckState, PostureCheck, PostureReport};
    let report = event::Kind::PostureReport(PostureReport {
        checks: vec![PostureCheck {
            id: "disk_encryption".into(),
            title: "Disk".into(),
            state: CheckState::Fail as i32,
            detail: String::new(),
            severity: Severity::High as i32,
            value: String::new(),
        }],
    });
    send(&mut ca, vec![report]).await;
    let posture = alerts(&server, &a, "open")
        .await
        .into_iter()
        .find(|x| x["kind"] == "posture_check_failed")
        .unwrap();
    assert_eq!(
        resolve(&a, posture["id"].as_str().unwrap()).await,
        StatusCode::CONFLICT
    );
    assert_eq!(resolve(&a, &id).await, StatusCode::NO_CONTENT);
    assert_eq!(resolve(&a, &id).await, StatusCode::NO_CONTENT);
    assert_eq!(alerts(&server, &a, "open").await.len(), 1);
}

#[tokio::test]
async fn a_flood_of_hits_is_bounded() {
    let server = Server::start().await;
    let (org, _, mut c) = setup(&server, "Acme").await;
    let rules: Vec<Value> = (0..150)
        .map(|i| {
            json!({"id": format!("r{i}"), "title": format!("R{i}"), "severity": "low",
                   "process": {"executable": [format!("*/tool{i}")]}})
        })
        .collect();
    let (s, _) = call(
        &server,
        "PUT",
        &format!("/api/v1/orgs/{org}/detections"),
        Some(json!({ "rules": rules })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let kinds: Vec<_> = (0..150)
        .map(|i| process(&format!("/bin/tool{i}"), &["x"]))
        .collect();
    send(&mut c, kinds).await;
    // The per-device hourly budget caps new alerts.
    let n = alerts(&server, &org, "open").await.len();
    assert_eq!(n, samara_server::store::MAX_NEW_ALERTS_PER_AGENT_PER_HOUR);

    // One stream keeps at most 1,000 hits: a rule firing 1,500 times in it
    // counts 1,000 on its alert.
    let (s, _) = call(
        &server,
        "PUT",
        &format!("/api/v1/orgs/{org}/detections"),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (other, _, mut c2) = setup(&server, "Other").await;
    send(&mut c2, (0..1_500).map(|_| shadow_delete()).collect()).await;
    let a = alerts(&server, &other, "open").await;
    assert_eq!(a.len(), 1);
    assert_eq!(a[0]["hits"], 1_000);
}
