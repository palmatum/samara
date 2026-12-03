// SPDX-License-Identifier: AGPL-3.0-or-later
//! Admin REST API: all endpoint configuration happens here.
//!
//! This is a primary security boundary. Rules:
//!
//! * Deny by default: every `/api` route sits behind [`require_admin`]; only
//!   `/healthz` and the console's static files (no data) are public.
//! * Every response carries a strict CSP and browser hardening headers
//!   ([`security_headers`]); the console never builds HTML from API data.
//! * Only SHA-256 hashes of admin tokens are configured; comparison is
//!   constant-time.
//! * The listener refuses non-loopback addresses until TLS + SSO land (see
//!   docs/security-model.md roadmap: OIDC with MFA, RBAC scoped per org,
//!   append-only audit log of every mutation).

use anyhow::{Result, bail};
use axum::extract::{Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use samara_proto::v1::{Action, DlpRule, Policy, Severity};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use subtle::ConstantTimeEq;
use tracing::info;

use crate::compliance;
use crate::store::{AlertFilter, StoreError, token_hash};

type AdminState = crate::App;

pub fn router(state: AdminState) -> Router {
    let api = Router::new()
        .route("/orgs", get(list_orgs).post(create_org))
        .route(
            "/orgs/{org}/enrollment-tokens",
            get(list_tokens).post(create_token),
        )
        .route(
            "/orgs/{org}/enrollment-tokens/{id}/revoke",
            post(revoke_token),
        )
        .route("/orgs/{org}/agents", get(list_agents))
        .route("/orgs/{org}/agents/{id}/revoke", post(revoke_agent))
        .route("/orgs/{org}/agents/{id}/posture", get(get_posture))
        .route(
            "/orgs/{org}/agents/{id}/compliance",
            get(get_agent_compliance),
        )
        .route(
            "/orgs/{org}/compliance",
            get(get_compliance).put(put_compliance),
        )
        .route("/orgs/{org}/alerts", get(list_alerts))
        .route(
            "/orgs/{org}/alerts/{id}/acknowledge",
            post(acknowledge_alert),
        )
        .route("/orgs/{org}/policy", get(get_policy).put(put_policy))
        .route("/orgs/{org}/events", get(list_events))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_admin));
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/", get(console_page))
        .route("/console.js", get(console_script))
        .route("/console.css", get(console_style))
        .nest("/api/v1", api)
        .layer(middleware::map_response(security_headers))
        .with_state(state)
}

// The read-only web console. These are static files with no data in them,
// so they need no auth. Everything they show comes from the authenticated
// API, using a token the user types in and the page keeps in memory.
const CONSOLE_HTML: &str = include_str!("console/index.html");
const CONSOLE_JS: &str = include_str!("console/console.js");
const CONSOLE_CSS: &str = include_str!("console/console.css");

async fn console_page() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        CONSOLE_HTML,
    )
}

async fn console_script() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        CONSOLE_JS,
    )
}

async fn console_style() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        CONSOLE_CSS,
    )
}

/// Content-Security-Policy for every admin response. Scripts and styles only
/// from this origin (no inline code, no eval), fetches only to this origin,
/// nothing may frame the console, and forms can't submit anywhere. Trusted
/// Types with no policies makes every HTML/script sink (innerHTML, eval, ...)
/// throw at runtime, so "never build HTML from strings" holds even for code
/// the static tests below can't recognize.
pub const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
    connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; \
    frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'";

/// Browser hardening on every admin response, API and console alike.
async fn security_headers(mut resp: Response) -> Response {
    use axum::http::HeaderValue;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    // Admin data must not linger in browser or proxy caches.
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    resp
}

pub fn check_bind(addr: &SocketAddr) -> Result<()> {
    if !addr.ip().is_loopback() {
        bail!(
            "admin API must bind to loopback until TLS + SSO are implemented (got {addr}); \
             front it with an authenticating TLS proxy if remote access is needed"
        );
    }
    Ok(())
}

async fn require_admin(State(s): State<AdminState>, req: Request, next: Next) -> Response {
    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(token_hash);
    let Some(hash) = presented else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    // Check every configured hash without short-circuiting.
    let ok = s
        .admin_token_hashes
        .iter()
        .fold(subtle::Choice::from(0), |acc, h| acc | h.ct_eq(&hash));
    if bool::from(ok) {
        next.run(req).await
    } else {
        StatusCode::UNAUTHORIZED.into_response()
    }
}

/// Why a request failed. Store failures are logged and returned as a bare
/// 500: the error text (SQL, paths) never reaches the client.
enum ApiError {
    Status(StatusCode),
    Message(StatusCode, String),
    Store(StoreError),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            Self::Status(c) => c.into_response(),
            Self::Message(c, m) => (c, m).into_response(),
            Self::Store(e) => {
                tracing::error!(error = %e, "admin request failed");
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        }
    }
}

impl From<StatusCode> for ApiError {
    fn from(c: StatusCode) -> Self {
        Self::Status(c)
    }
}

impl From<StoreError> for ApiError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

impl From<(StatusCode, String)> for ApiError {
    fn from((c, m): (StatusCode, String)) -> Self {
        Self::Message(c, m)
    }
}

type ApiResult<T> = Result<Json<T>, ApiError>;

fn require_org(s: &AdminState, org: &str) -> Result<(), ApiError> {
    match s.store.org(org)? {
        Some(_) => Ok(()),
        None => Err(StatusCode::NOT_FOUND.into()),
    }
}

/// 204 if something was changed, else 404.
fn done(found: bool) -> Result<StatusCode, ApiError> {
    if found {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(StatusCode::NOT_FOUND.into())
    }
}

#[derive(Deserialize)]
struct CreateOrg {
    name: String,
}

async fn create_org(
    State(s): State<AdminState>,
    Json(b): Json<CreateOrg>,
) -> Result<(StatusCode, Json<crate::store::Org>), ApiError> {
    if !samara_common::valid_name(&b.name) {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "name must be 1-100 characters with no control characters".to_string(),
        )
            .into());
    }
    let org = s.store.create_org(b.name)?;
    info!(org_id = ?org.id, name = ?org.name, "audit: organization created");
    Ok((StatusCode::CREATED, Json(org)))
}

async fn list_orgs(State(s): State<AdminState>) -> ApiResult<Vec<crate::store::Org>> {
    Ok(Json(s.store.orgs()?))
}

#[derive(Deserialize)]
struct CreateToken {
    /// Defaults to 24 hours; capped at 30 days.
    ttl_hours: Option<u32>,
    /// `None` = unlimited uses until expiry (MDM mass deployment).
    max_uses: Option<u32>,
}

#[derive(Serialize)]
struct CreatedToken {
    id: String,
    expires_at_ms: i64,
    max_uses: Option<u32>,
    /// Shown once. Treat as a secret: anyone holding it can enroll an agent
    /// into this organization until it expires or is revoked.
    enrollment_url: String,
}

async fn create_token(
    State(s): State<AdminState>,
    Path(org): Path<String>,
    Json(b): Json<CreateToken>,
) -> Result<(StatusCode, Json<CreatedToken>), ApiError> {
    let ttl_hours = i64::from(b.ttl_hours.unwrap_or(24).clamp(1, 24 * 30));
    let expires_at_ms = samara_common::now_ms() + ttl_hours * 3_600_000;
    let (id, token) = s
        .store
        .create_token(&org, expires_at_ms, b.max_uses)?
        .ok_or(StatusCode::NOT_FOUND)?;
    info!(org_id = ?org, token_id = ?id, ttl_hours, max_uses = ?b.max_uses, "audit: enrollment token created");
    let enrollment_url = format!(
        "{}/enroll/{token}?ca={}",
        s.agent_public_url.trim_end_matches('/'),
        s.pki.root_pin
    );
    Ok((
        StatusCode::CREATED,
        Json(CreatedToken {
            id,
            expires_at_ms,
            max_uses: b.max_uses,
            enrollment_url,
        }),
    ))
}

async fn list_tokens(
    State(s): State<AdminState>,
    Path(org): Path<String>,
) -> ApiResult<Vec<crate::store::TokenInfo>> {
    require_org(&s, &org)?;
    Ok(Json(s.store.tokens(&org)?))
}

async fn revoke_token(
    State(s): State<AdminState>,
    Path((org, id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let found = s.store.revoke_token(&org, &id)?;
    if found {
        info!(org_id = ?org, token_id = ?id, "audit: enrollment token revoked");
    }
    done(found)
}

#[derive(Serialize)]
struct AgentView {
    #[serde(flatten)]
    agent: crate::store::Agent,
    /// Latest self-reported posture counts (see docs/posture.md).
    posture: Option<crate::posture::Summary>,
    /// Compliance verdict under the org's policy: compliant, noncompliant,
    /// unknown, stale or not_evaluated.
    compliance: &'static str,
}

async fn list_agents(
    State(s): State<AdminState>,
    Path(org): Path<String>,
) -> ApiResult<Vec<AgentView>> {
    require_org(&s, &org)?;
    let policy = s.store.compliance(&org)?;
    let now = samara_common::now_ms();
    Ok(Json(
        s.store
            .agents_with_posture(&org)?
            .into_iter()
            .map(|(agent, posture)| AgentView {
                compliance: compliance::evaluate(posture.as_ref(), agent.platform, &policy, now)
                    .state,
                posture: posture.map(|p| p.summary()),
                agent,
            })
            .collect(),
    ))
}

async fn get_agent_compliance(
    State(s): State<AdminState>,
    Path((org, id)): Path<(String, String)>,
) -> ApiResult<compliance::Evaluation> {
    let agent = s
        .store
        .agents(&org)?
        .into_iter()
        .find(|a| a.id == id)
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(compliance::evaluate(
        s.store.posture(&org, &id)?.as_ref(),
        agent.platform,
        &s.store.compliance(&org)?,
        samara_common::now_ms(),
    )))
}

async fn get_compliance(
    State(s): State<AdminState>,
    Path(org): Path<String>,
) -> ApiResult<compliance::CompliancePolicy> {
    require_org(&s, &org)?;
    Ok(Json(s.store.compliance(&org)?))
}

async fn put_compliance(
    State(s): State<AdminState>,
    Path(org): Path<String>,
    Json(policy): Json<compliance::CompliancePolicy>,
) -> ApiResult<serde_json::Value> {
    policy
        .validate()
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e))?;
    let warnings = policy.warnings();
    let version = s
        .store
        .set_compliance(&org, policy)?
        .ok_or((StatusCode::NOT_FOUND, "no such organization".to_string()))?;
    info!(org_id = ?org, version, "audit: compliance policy updated");
    // Re-judge every device now, so e.g. ignoring a check closes its alerts.
    let now = samara_common::now_ms();
    for agent in s.store.agents(&org)? {
        compliance::reevaluate(&s.store, &agent, now)?;
    }
    Ok(Json(
        serde_json::json!({ "version": version, "warnings": warnings }),
    ))
}

#[derive(Deserialize)]
struct AlertsQuery {
    status: Option<String>,
    limit: Option<usize>,
}

async fn list_alerts(
    State(s): State<AdminState>,
    Path(org): Path<String>,
    Query(q): Query<AlertsQuery>,
) -> ApiResult<Vec<crate::store::Alert>> {
    require_org(&s, &org)?;
    let filter = match q.status.as_deref() {
        None | Some("open") => AlertFilter::Open,
        Some("resolved") => AlertFilter::Resolved,
        Some("all") => AlertFilter::All,
        Some(_) => return Err(StatusCode::UNPROCESSABLE_ENTITY.into()),
    };
    Ok(Json(s.store.alerts(
        &org,
        filter,
        q.limit.unwrap_or(100).min(1_000),
    )?))
}

async fn acknowledge_alert(
    State(s): State<AdminState>,
    Path((org, id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let found = s
        .store
        .acknowledge_alert(&org, &id, samara_common::now_ms())?;
    if found {
        info!(org_id = ?org, alert_id = ?id, "audit: alert acknowledged");
    }
    done(found)
}

async fn get_posture(
    State(s): State<AdminState>,
    Path((org, id)): Path<(String, String)>,
) -> ApiResult<crate::posture::Posture> {
    match s.store.posture(&org, &id)? {
        Some(p) => Ok(Json(p)),
        None => Err(StatusCode::NOT_FOUND.into()),
    }
}

async fn revoke_agent(
    State(s): State<AdminState>,
    Path((org, id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    if !s.store.revoke_agent(&org, &id)? {
        return Err(StatusCode::NOT_FOUND.into());
    }
    // The store resolved the agent's open alerts in the same transaction.
    info!(org_id = ?org, agent_id = ?id, "audit: agent revoked");
    Ok(StatusCode::NO_CONTENT)
}

/// JSON form of a policy. The server assigns versions.
#[derive(Serialize, Deserialize)]
struct PolicyDoc {
    #[serde(default, skip_deserializing)]
    version: u64,
    #[serde(default)]
    collectors: Vec<String>,
    #[serde(default)]
    dlp_rules: Vec<RuleDoc>,
    /// Seconds between posture checks; 0 = agent default (15 min). The agent
    /// clamps to [60, 86400].
    #[serde(default)]
    posture_interval_secs: u32,
}

#[derive(Serialize, Deserialize)]
struct RuleDoc {
    id: String,
    name: String,
    detectors: Vec<String>,
    #[serde(default = "one")]
    min_matches: u32,
    /// audit | alert | block
    action: String,
    /// info | low | medium | high | critical
    severity: String,
    #[serde(default)]
    channels: Vec<String>,
}

fn one() -> u32 {
    1
}

fn parse_action(s: &str) -> Option<Action> {
    Action::from_str_name(&format!("ACTION_{}", s.to_ascii_uppercase()))
        .filter(|a| *a != Action::Unspecified)
}

fn parse_severity(s: &str) -> Option<Severity> {
    Severity::from_str_name(&format!("SEVERITY_{}", s.to_ascii_uppercase()))
        .filter(|v| *v != Severity::Unspecified)
}

fn lower_suffix(name: &str) -> String {
    name.split_once('_')
        .map(|(_, rest)| rest)
        .unwrap_or(name)
        .to_ascii_lowercase()
}

async fn get_policy(State(s): State<AdminState>, Path(org): Path<String>) -> ApiResult<PolicyDoc> {
    require_org(&s, &org)?;
    let p = s.store.policy(&org)?;
    Ok(Json(PolicyDoc {
        version: p.version,
        collectors: p.collectors,
        posture_interval_secs: p.posture_interval_secs,
        dlp_rules: p
            .dlp_rules
            .into_iter()
            .map(|r| RuleDoc {
                action: lower_suffix(r.action().as_str_name()),
                severity: lower_suffix(r.severity().as_str_name()),
                id: r.id,
                name: r.name,
                detectors: r.detectors,
                min_matches: r.min_matches,
                channels: r.channels,
            })
            .collect(),
    }))
}

async fn put_policy(
    State(s): State<AdminState>,
    Path(org): Path<String>,
    Json(doc): Json<PolicyDoc>,
) -> ApiResult<serde_json::Value> {
    let mut rules = Vec::with_capacity(doc.dlp_rules.len());
    for r in doc.dlp_rules {
        let bad = |what: &str| {
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("rule {}: invalid {what}", r.id),
            )
        };
        let action = parse_action(&r.action).ok_or_else(|| bad("action"))?;
        let severity = parse_severity(&r.severity).ok_or_else(|| bad("severity"))?;
        rules.push(DlpRule {
            id: r.id,
            name: r.name,
            detectors: r.detectors,
            min_matches: r.min_matches,
            action: action as i32,
            severity: severity as i32,
            channels: r.channels,
        });
    }
    let policy = Policy {
        version: 0,
        dlp_rules: rules,
        collectors: doc.collectors,
        posture_interval_secs: doc.posture_interval_secs,
    };
    let version = s
        .store
        .set_policy(&org, policy)?
        .ok_or((StatusCode::NOT_FOUND, "no such organization".to_string()))?;
    info!(org_id = ?org, version, "audit: policy updated");
    Ok(Json(serde_json::json!({ "version": version })))
}

#[derive(Deserialize)]
struct EventsQuery {
    limit: Option<usize>,
}

async fn list_events(
    State(s): State<AdminState>,
    Path(org): Path<String>,
    Query(q): Query<EventsQuery>,
) -> ApiResult<Vec<crate::store::StoredEvent>> {
    require_org(&s, &org)?;
    Ok(Json(
        s.store.events(&org, q.limit.unwrap_or(100).min(1_000))?,
    ))
}

#[cfg(test)]
mod console_tests {
    use super::{CONSOLE_HTML, CONSOLE_JS, CSP};

    /// The console's code, without `//` comments (which may name the very
    /// things it must not use).
    fn js_code() -> String {
        CONSOLE_JS
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
            .to_ascii_lowercase()
    }

    #[test]
    fn console_never_builds_html_from_strings() {
        let js = js_code();
        for sink in [
            "inner",
            "outerhtml",
            "insertadjacent",
            "document.write",
            "createcontextualfragment",
            "domparser",
            "sethtml",
            "parsehtml",
            "eval(",
            "function(",
            "import(",
            "setattribute",
            "object.assign",
            ".href",
            ".src",
            "srcdoc",
            ".action",
            "formaction",
            ".style",
            "location",
            "window.open",
            "open(",
        ] {
            assert!(!js.contains(sink), "console.js uses {sink}");
        }
        // Timers take functions, never strings of code.
        for t in ["settimeout(\"", "settimeout('", "settimeout(`"] {
            assert!(!js.contains(t), "console.js uses {t}");
        }
    }

    #[test]
    fn console_keeps_the_token_out_of_storage_and_urls() {
        let js = js_code();
        for leak in [
            "storage",
            "indexeddb",
            "cookie",
            "caches",
            "token=",
            "location",
            "history",
            "postmessage",
            "broadcastchannel",
            "sendbeacon",
            "websocket",
            "eventsource",
            "xmlhttprequest",
            "console.",
        ] {
            assert!(!js.contains(leak), "console.js uses {leak}");
        }
        assert!(js.contains("credentials: \"omit\""));
        // Exactly one place talks to the network, and it is the GET-only api().
        assert_eq!(js.matches("fetch(").count(), 1, "one fetch call only");
    }

    #[test]
    fn console_is_read_only() {
        let js = js_code();
        let words: Vec<&str> = js.split(|c: char| !c.is_ascii_alphanumeric()).collect();
        for m in ["post", "put", "patch", "delete"] {
            assert!(!words.contains(&m), "console.js issues {m}");
        }
        assert_eq!(js.matches("method:").count(), 1);
        assert!(js.contains("method: \"get\""));
    }

    #[test]
    fn console_page_has_no_inline_code_or_external_resources() {
        let html = CONSOLE_HTML.to_ascii_lowercase();
        // Every <script> is external, from this origin (one leading slash).
        for tag in html.split("<script").skip(1) {
            let open = &tag[..tag.find('>').unwrap()];
            assert!(
                open.contains(" src=\"/") && !open.contains("src=\"//"),
                "inline or foreign script: {open}"
            );
        }
        // Attribute values only in double quotes, so the checks below see them.
        assert!(!html.contains("='"), "single-quoted attribute");
        // No inline handlers or styles (the CSP would block them anyway).
        let words = html.replace(|c: char| c.is_whitespace() || c == '/', " ");
        for word in words.split(' ') {
            assert!(
                !(word.starts_with("on") && word.contains('=')),
                "inline handler: {word}"
            );
            assert!(!word.starts_with("style="), "inline style: {word}");
        }
        // Every src/href is a same-origin path.
        for attr in ["src=", "href="] {
            for rest in html.split(attr).skip(1) {
                assert!(
                    rest.starts_with("\"/") && !rest.starts_with("\"//"),
                    "non-local {attr}{}",
                    &rest[..rest.len().min(40)]
                );
            }
        }
        for tag in ["<iframe", "<object", "<embed", "<base", "<style", "<a "] {
            assert!(!html.contains(tag), "console page has {tag}");
        }
    }

    #[test]
    fn csp_forbids_inline_and_foreign_code() {
        // Pinned exactly: any added source or directive is a reviewed change.
        let mut got: Vec<&str> = CSP.split(';').map(str::trim).collect();
        got.sort_unstable();
        let mut want = vec![
            "default-src 'none'",
            "script-src 'self'",
            "style-src 'self'",
            "connect-src 'self'",
            "img-src 'self'",
            "base-uri 'none'",
            "form-action 'none'",
            "frame-ancestors 'none'",
            "require-trusted-types-for 'script'",
            "trusted-types 'none'",
        ];
        want.sort_unstable();
        assert_eq!(got, want);
    }
}
