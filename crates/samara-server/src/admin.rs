// SPDX-License-Identifier: AGPL-3.0-or-later
//! Admin REST API: all endpoint configuration happens here.
//!
//! This is a primary security boundary. Rules:
//!
//! * Deny by default: every `/api` route sits behind [`require_admin`]; only
//!   `/healthz` is public.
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
use crate::store::{AlertFilter, token_hash};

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
        .nest("/api/v1", api)
        .with_state(state)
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

type ApiResult<T> = Result<Json<T>, StatusCode>;

fn require_org(s: &AdminState, org: &str) -> Result<(), StatusCode> {
    s.store.org(org).map(|_| ()).ok_or(StatusCode::NOT_FOUND)
}

#[derive(Deserialize)]
struct CreateOrg {
    name: String,
}

async fn create_org(State(s): State<AdminState>, Json(b): Json<CreateOrg>) -> Response {
    if !samara_common::valid_name(&b.name) {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            "name must be 1-100 characters with no control characters",
        )
            .into_response();
    }
    let org = s.store.create_org(b.name);
    info!(org_id = ?org.id, name = ?org.name, "audit: organization created");
    (StatusCode::CREATED, Json(org)).into_response()
}

async fn list_orgs(State(s): State<AdminState>) -> impl IntoResponse {
    Json(s.store.orgs())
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
) -> Result<(StatusCode, Json<CreatedToken>), StatusCode> {
    let ttl_hours = i64::from(b.ttl_hours.unwrap_or(24).clamp(1, 24 * 30));
    let expires_at_ms = samara_common::now_ms() + ttl_hours * 3_600_000;
    let (id, token) = s
        .store
        .create_token(&org, expires_at_ms, b.max_uses)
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
    Ok(Json(s.store.tokens(&org)))
}

async fn revoke_token(
    State(s): State<AdminState>,
    Path((org, id)): Path<(String, String)>,
) -> StatusCode {
    if s.store.revoke_token(&org, &id) {
        info!(org_id = ?org, token_id = ?id, "audit: enrollment token revoked");
        StatusCode::NO_CONTENT
    } else {
        StatusCode::NOT_FOUND
    }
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
    let policy = s.store.compliance(&org);
    let now = samara_common::now_ms();
    Ok(Json(
        s.store
            .agents_with_posture(&org)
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
        .agents(&org)
        .into_iter()
        .find(|a| a.id == id)
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(compliance::evaluate(
        s.store.posture(&org, &id).as_ref(),
        agent.platform,
        &s.store.compliance(&org),
        samara_common::now_ms(),
    )))
}

async fn get_compliance(
    State(s): State<AdminState>,
    Path(org): Path<String>,
) -> ApiResult<compliance::CompliancePolicy> {
    require_org(&s, &org)?;
    Ok(Json(s.store.compliance(&org)))
}

async fn put_compliance(
    State(s): State<AdminState>,
    Path(org): Path<String>,
    Json(policy): Json<compliance::CompliancePolicy>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    policy
        .validate()
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e))?;
    let warnings = policy.warnings();
    let version = s
        .store
        .set_compliance(&org, policy)
        .ok_or((StatusCode::NOT_FOUND, "no such organization".into()))?;
    info!(org_id = ?org, version, "audit: compliance policy updated");
    // Re-judge every device now, so e.g. ignoring a check closes its alerts.
    let now = samara_common::now_ms();
    for agent in s.store.agents(&org) {
        compliance::reevaluate(&s.store, &agent, now);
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
        Some(_) => return Err(StatusCode::UNPROCESSABLE_ENTITY),
    };
    Ok(Json(s.store.alerts(
        &org,
        filter,
        q.limit.unwrap_or(100).min(1_000),
    )))
}

async fn acknowledge_alert(
    State(s): State<AdminState>,
    Path((org, id)): Path<(String, String)>,
) -> StatusCode {
    if s.store
        .acknowledge_alert(&org, &id, samara_common::now_ms())
    {
        info!(org_id = ?org, alert_id = ?id, "audit: alert acknowledged");
        StatusCode::NO_CONTENT
    } else {
        StatusCode::NOT_FOUND
    }
}

async fn get_posture(
    State(s): State<AdminState>,
    Path((org, id)): Path<(String, String)>,
) -> ApiResult<crate::posture::Posture> {
    s.store
        .posture(&org, &id)
        .map(Json)
        .ok_or(StatusCode::NOT_FOUND)
}

async fn revoke_agent(
    State(s): State<AdminState>,
    Path((org, id)): Path<(String, String)>,
) -> StatusCode {
    if s.store.revoke_agent(&org, &id) {
        info!(org_id = ?org, agent_id = ?id, "audit: agent revoked");
        // Resolves the revoked agent's open alerts.
        if let Some(agent) = s.store.agents(&org).into_iter().find(|a| a.id == id) {
            compliance::reevaluate(&s.store, &agent, samara_common::now_ms());
        }
        StatusCode::NO_CONTENT
    } else {
        StatusCode::NOT_FOUND
    }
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
    let p = s.store.policy(&org);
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
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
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
        .set_policy(&org, policy)
        .ok_or((StatusCode::NOT_FOUND, "no such organization".into()))?;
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
        s.store.events(&org, q.limit.unwrap_or(100).min(1_000)),
    ))
}
