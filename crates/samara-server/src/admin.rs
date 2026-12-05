// SPDX-License-Identifier: AGPL-3.0-or-later
//! Admin REST API: all endpoint configuration happens here.
//!
//! This is a primary security boundary. Rules:
//!
//! * Deny by default: every `/api` route sits behind [`authorize`], which
//!   authenticates (bearer token or SSO session), checks CSRF on session
//!   mutations, the route's minimum role ([`auth::required_role`]) and the
//!   principal's organizations. Only `/healthz`, the console's static files
//!   (no data) and the `/auth/*` sign-in endpoints are public.
//! * Every response carries a strict CSP and browser hardening headers
//!   ([`security_headers`]); the console never builds HTML from API data.
//! * Only SHA-256 hashes of admin tokens are configured; comparison is
//!   constant-time.
//! * The listener refuses non-loopback addresses unless it serves TLS.
//! * Every authenticated mutation, allowed or refused, is written to the
//!   append-only audit log ([`audit`]); handlers add details with
//!   [`AuditDetail`].

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use axum::extract::{Extension, MatchedPath, Path, Query, RawPathParams, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use samara_proto::v1::{DlpClassifier, Policy};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tracing::{error, info, warn};

use crate::auth::{self, CSRF_HEADER, LOGIN_COOKIE, Principal, SESSION_COOKIE, Via};
use crate::compliance;
use crate::store::{AlertFilter, NewAudit, StoreError};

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
        .route(
            "/orgs/{org}/exceptions",
            get(list_exceptions).post(create_exception),
        )
        .route("/orgs/{org}/exceptions/{id}/revoke", post(revoke_exception))
        .route("/orgs/{org}/sign-ins", get(list_sign_ins))
        .route("/orgs/{org}/alerts", get(list_alerts))
        .route(
            "/orgs/{org}/alerts/{id}/acknowledge",
            post(acknowledge_alert),
        )
        .route("/orgs/{org}/alerts/{id}/resolve", post(resolve_alert))
        .route(
            "/orgs/{org}/detections",
            get(get_detections).put(put_detections),
        )
        .route("/orgs/{org}/policy", get(get_policy).put(put_policy))
        .route("/orgs/{org}/browser", get(get_browser).put(put_browser))
        .route("/orgs/{org}/events", get(list_events))
        .route("/orgs/{org}/dlp/findings", get(list_dlp_findings))
        .route("/dlp/classifiers", get(list_dlp_classifiers))
        .route("/orgs/{org}/audit", get(org_audit))
        .route("/audit", get(all_audit))
        .route("/baselines", get(list_baselines))
        .route(
            "/orgs/{org}/settings",
            get(get_org_settings).put(put_org_settings),
        )
        .route_layer(middleware::from_fn_with_state(state.clone(), authorize));
    let tls = state.admin_tls.is_some();
    let mut r = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/", get(console_page))
        .route("/console.js", get(console_script))
        .route("/console.css", get(console_style))
        .route("/auth/login", get(login))
        .route("/auth/callback", get(callback))
        .route("/auth/session", get(session_info))
        .route("/auth/logout", post(logout))
        .nest("/api/v1", api)
        .layer(middleware::map_response(security_headers));
    if tls {
        r = r.layer(middleware::map_response(hsts));
    }
    r.with_state(state)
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

/// Only over TLS: browsers must never fall back to plain HTTP here.
async fn hsts(mut resp: Response) -> Response {
    resp.headers_mut().insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=31536000"),
    );
    resp
}

pub fn check_bind(addr: &SocketAddr, tls: bool) -> Result<()> {
    if !addr.ip().is_loopback() && !tls {
        bail!(
            "admin API must bind to loopback unless admin_tls is configured (got {addr}): \
             admin tokens and sessions must not cross the network in cleartext"
        );
    }
    Ok(())
}

/// Limits on admin TLS connections, so unauthenticated clients can't hold
/// the listener: every connection must finish its handshake, send request
/// headers, and keep making progress in bounded time, and no address may
/// take more than its share.
#[derive(Clone, Copy, Debug)]
pub struct ConnLimits {
    pub max_connections: usize,
    pub max_per_ip: usize,
    pub handshake: Duration,
    pub header_read: Duration,
    /// No bytes either way for this long (between one and two times this)
    /// closes the connection.
    pub idle: Duration,
    /// Even a busy connection is closed after this; browsers reconnect.
    pub lifetime: Duration,
}

impl Default for ConnLimits {
    fn default() -> Self {
        Self {
            max_connections: 512,
            max_per_ip: 32,
            handshake: Duration::from_secs(10),
            header_read: Duration::from_secs(10),
            idle: Duration::from_secs(30),
            lifetime: Duration::from_secs(600),
        }
    }
}

/// Counts bytes moved, for the idle check.
struct Activity<S> {
    inner: S,
    moved: Arc<std::sync::atomic::AtomicU64>,
}

impl<S> Activity<S> {
    fn bump(&self, n: usize) {
        if n > 0 {
            self.moved
                .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Activity<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        let n = buf.filled().len() - before;
        self.bump(n);
        r
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Activity<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let r = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &r {
            self.bump(*n);
        }
        r
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// One slot per connection from an address; released on drop.
struct PerIp {
    ip: std::net::IpAddr,
    counts: Arc<std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>>,
}

impl PerIp {
    fn acquire(
        counts: &Arc<std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>>,
        ip: std::net::IpAddr,
        max: usize,
    ) -> Option<Self> {
        let mut c = counts.lock().unwrap_or_else(|e| e.into_inner());
        let n = c.entry(ip).or_insert(0);
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(Self {
            ip,
            counts: counts.clone(),
        })
    }
}

impl Drop for PerIp {
    fn drop(&mut self) {
        let mut c = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = c.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                c.remove(&self.ip);
            }
        }
    }
}

/// Serve the admin router over TLS (HTTP/1.1 only) within `limits`.
pub async fn serve_tls(
    listener: TcpListener,
    tls: Arc<rustls::ServerConfig>,
    router: Router,
    limits: ConnLimits,
) -> Result<()> {
    let acceptor = tokio_rustls::TlsAcceptor::from(tls);
    let slots = Arc::new(tokio::sync::Semaphore::new(limits.max_connections));
    let per_ip = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                warn!(error = %e, "admin listener accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(ip_slot) = PerIp::acquire(&per_ip, peer.ip(), limits.max_per_ip) else {
            continue; // This address has its share: drop the connection.
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue; // At capacity: drop the connection.
        };
        let acceptor = acceptor.clone();
        let svc = hyper_util::service::TowerToHyperService::new(router.clone());
        tokio::spawn(async move {
            let _slots = (slot, ip_slot);
            let Ok(Ok(stream)) = tokio::time::timeout(limits.handshake, acceptor.accept(tcp)).await
            else {
                return;
            };
            let moved = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let io = Activity {
                inner: stream,
                moved: moved.clone(),
            };
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(limits.header_read)
                .serve_connection(hyper_util::rt::TokioIo::new(io), svc);
            tokio::pin!(conn);
            let end = tokio::time::sleep(limits.lifetime);
            tokio::pin!(end);
            let mut seen = 0;
            // Dropping `conn` closes the connection.
            loop {
                tokio::select! {
                    _ = &mut conn => break,
                    _ = &mut end => break,
                    _ = tokio::time::sleep(limits.idle) => {
                        let now = moved.load(std::sync::atomic::Ordering::Relaxed);
                        if now == seen {
                            break;
                        }
                        seen = now;
                    }
                }
            }
        });
    }
}

fn header_str<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

fn session_cookie(h: &HeaderMap) -> Option<&str> {
    auth::cookie(
        h.get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok()),
        SESSION_COOKIE,
    )
}

/// Authenticate a request. A present `Authorization` header must be a valid
/// bearer token (no falling back to a cookie); otherwise a live session.
fn principal(s: &AdminState, h: &HeaderMap) -> Option<Principal> {
    if let Some(v) = h.get(header::AUTHORIZATION) {
        let t = v.to_str().ok()?.strip_prefix("Bearer ")?;
        return s.auth.token(t);
    }
    // Automatic refreshes don't count as activity (see BACKGROUND_HEADER).
    let touch = h.get(auth::BACKGROUND_HEADER).is_none();
    s.auth.session(session_cookie(h)?, Instant::now(), touch)
}

/// A state-changing request on a session must carry the session's CSRF
/// token, and must not come from another site.
fn csrf_ok(p: &Principal, h: &HeaderMap) -> bool {
    let Via::Session { csrf } = &p.via else {
        return true; // Bearer tokens are never sent automatically.
    };
    let same_origin = header_str(h, "sec-fetch-site").is_none_or(|v| v == "same-origin");
    same_origin && auth::csrf_ok(csrf, header_str(h, CSRF_HEADER))
}

fn is_mutation(m: &Method) -> bool {
    !matches!(*m, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// Authentication, CSRF, role and organization checks for every `/api` route.
async fn authorize(
    State(s): State<AdminState>,
    matched: MatchedPath,
    params: RawPathParams,
    mut req: Request,
    next: Next,
) -> Response {
    let Some(p) = principal(&s, req.headers()) else {
        // Unauthenticated requests are not recorded: anyone could fill the
        // log with them.
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let route = matched.as_str();
    let route = route.strip_prefix("/api/v1").unwrap_or(route).to_string();
    let param = |name: &str| {
        params
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.to_string())
    };
    let org = param("org");
    let method = req.method().clone();
    let mutation = is_mutation(&method);
    let resp = 'resp: {
        if mutation && !csrf_ok(&p, req.headers()) {
            warn!(who = ?p.who, "admin request refused: CSRF check failed");
            break 'resp refused(StatusCode::FORBIDDEN, "csrf");
        }
        match auth::required_role(&method, &route) {
            Some(need) if p.role >= need => {}
            _ => break 'resp refused(StatusCode::FORBIDDEN, "role"),
        }
        // Outside the principal's organizations is indistinguishable from
        // an organization that doesn't exist.
        if let Some(org) = &org
            && !p.sees_org(org)
        {
            break 'resp refused(StatusCode::NOT_FOUND, "organization scope");
        }
        req.extensions_mut().insert(p.clone());
        next.run(req).await
    };
    if mutation {
        let d = resp.extensions().get::<AuditDetail>().cloned();
        audit(
            &s,
            NewAudit {
                at_ms: samara_common::now_ms(),
                actor: p.who.clone(),
                org_id: org.or_else(|| d.as_ref().and_then(|d| d.org_id.clone())),
                action: format!("{method} {route}"),
                target: param("id"),
                status: resp.status().as_u16(),
                detail: d.map_or(serde_json::Value::Null, |d| d.detail),
            },
        );
    }
    resp
}

/// A refusal by [`authorize`], with the reason for the audit log.
fn refused(status: StatusCode, why: &'static str) -> Response {
    let mut r = status.into_response();
    r.extensions_mut().insert(AuditDetail {
        org_id: None,
        detail: serde_json::json!({ "refused": why }),
    });
    r
}

/// What a handler adds to its audit entry (as a response extension). Never
/// put secrets here (enrollment tokens or URLs).
#[derive(Clone, Debug)]
pub struct AuditDetail {
    /// For actions whose organization isn't in the path (creating one).
    pub org_id: Option<String>,
    pub detail: serde_json::Value,
}

fn with_audit(mut r: Response, org_id: Option<String>, detail: serde_json::Value) -> Response {
    r.extensions_mut().insert(AuditDetail { org_id, detail });
    r
}

/// Append to the audit log, and log the entry with its chain hash so copies
/// of the server log anchor the chain. A failed append is logged loudly;
/// the action itself has already happened.
fn audit(s: &AdminState, e: NewAudit) {
    match s.store.append_audit(e) {
        Ok(e) => info!(
            seq = e.seq,
            hash = %e.hash,
            who = ?e.actor,
            org_id = ?e.org_id,
            action = ?e.action,
            target = ?e.target,
            status = e.status,
            "audit: recorded"
        ),
        Err(err) => error!(error = %err, "audit: FAILED to record an admin action"),
    }
}

// ---------------------------------------------------------------------------
// SSO sign-in (see oidc.rs). Public routes: they authenticate the browser.

fn cookie_header(name: &str, value: &str, same_site: &str, max_age: u64) -> HeaderValue {
    // Values are base64url: no characters that need quoting.
    HeaderValue::try_from(format!(
        "{name}={value}; Path=/; Secure; HttpOnly; SameSite={same_site}; Max-Age={max_age}"
    ))
    .expect("cookie values are base64url")
}

fn clear_login_cookie() -> HeaderValue {
    cookie_header(LOGIN_COOKIE, "", "Lax", 0)
}

fn text(code: StatusCode, msg: &'static str) -> Response {
    let mut r = (code, msg).into_response();
    r.headers_mut()
        .insert(header::SET_COOKIE, clear_login_cookie());
    r
}

async fn login(State(s): State<AdminState>) -> Response {
    let Some(provider) = &s.auth.oidc else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let l = s.auth.start_login(Instant::now());
    match provider
        .authorize_url(&l.state, &l.nonce, &l.verifier)
        .await
    {
        Ok(url) => {
            let mut r = StatusCode::SEE_OTHER.into_response();
            let h = r.headers_mut();
            match HeaderValue::try_from(url.as_str()) {
                Ok(v) => h.insert(header::LOCATION, v),
                Err(_) => return StatusCode::BAD_GATEWAY.into_response(),
            };
            h.insert(
                header::SET_COOKIE,
                cookie_header(LOGIN_COOKIE, &l.binding, "Lax", auth::LOGIN_TTL.as_secs()),
            );
            r
        }
        Err(e) => {
            warn!(error = %format!("{e:#}"), "sign-in provider unavailable");
            (StatusCode::BAD_GATEWAY, "Sign-in provider unavailable.").into_response()
        }
    }
}

#[derive(Deserialize)]
struct CallbackQuery {
    state: Option<String>,
    code: Option<String>,
    error: Option<String>,
}

/// Shown after sign-in. It navigates to the console itself, so the
/// `SameSite=Strict` session cookie is sent: a redirect straight from the
/// provider's cross-site navigation would not carry it.
const SIGNED_IN_HTML: &str = "<!doctype html><meta charset=\"utf-8\">\
    <meta http-equiv=\"refresh\" content=\"0;url=/\"><title>Samara</title>\
    <p>Signed in. <a href=\"/\">Continue to the console</a>.</p>";

async fn callback(
    State(s): State<AdminState>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let Some(provider) = &s.auth.oidc else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let binding = auth::cookie(
        headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok()),
        LOGIN_COOKIE,
    );
    let now = Instant::now();
    let Some((nonce, verifier)) = q
        .state
        .as_deref()
        .and_then(|st| s.auth.finish_login(st, binding, now))
    else {
        warn!("admin sign-in refused: unknown, expired or unbound state");
        return text(
            StatusCode::BAD_REQUEST,
            "This sign-in has expired or was started in another browser. Start again from the console.",
        );
    };
    if let Some(e) = &q.error {
        warn!(error = ?e, "admin sign-in refused by the provider");
        return text(StatusCode::FORBIDDEN, "Sign-in failed.");
    }
    let Some(code) = &q.code else {
        return text(StatusCode::BAD_REQUEST, "Sign-in failed.");
    };
    let id = match provider.exchange(code, &verifier, &nonce).await {
        Ok(id) => id,
        Err(e) => {
            warn!(reason = %format!("{e:#}"), "audit: admin sign-in refused");
            return text(StatusCode::FORBIDDEN, "Sign-in failed.");
        }
    };
    let event = |action: &str, status: StatusCode| NewAudit {
        at_ms: samara_common::now_ms(),
        actor: id.email.clone(),
        org_id: None,
        action: action.into(),
        target: None,
        status: status.as_u16(),
        detail: serde_json::json!({ "sub": id.sub }),
    };
    let Some((session, _)) = s.auth.create_session(&id.email, now) else {
        // Recorded: only a verified account of the allowed domain gets here.
        audit(
            &s,
            event("sign-in refused: not an admin", StatusCode::FORBIDDEN),
        );
        return text(
            StatusCode::FORBIDDEN,
            "This account may not administer Samara.",
        );
    };
    audit(&s, event("sign-in", StatusCode::OK));
    let mut r = (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        SIGNED_IN_HTML,
    )
        .into_response();
    let h = r.headers_mut();
    h.append(
        header::SET_COOKIE,
        cookie_header(
            SESSION_COOKIE,
            &session,
            "Strict",
            s.auth.session_ttl().as_secs(),
        ),
    );
    h.append(header::SET_COOKIE, clear_login_cookie());
    r
}

/// Who is signed in (with the CSRF token the console must send), or
/// whether SSO is available. Readable only by this origin (no CORS).
async fn session_info(State(s): State<AdminState>, headers: HeaderMap) -> Response {
    let now = Instant::now();
    let id = session_cookie(&headers);
    let touch = headers.get(auth::BACKGROUND_HEADER).is_none();
    let p = id.and_then(|id| s.auth.session(id, now, touch));
    let Some(p) = p else {
        return Json(serde_json::json!({
            "signed_in": false,
            "sso": s.auth.oidc.is_some(),
        }))
        .into_response();
    };
    let Via::Session { csrf } = &p.via else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let mut orgs: Option<Vec<&String>> = p.orgs.as_ref().map(|o| o.iter().collect());
    if let Some(o) = &mut orgs {
        o.sort();
    }
    Json(serde_json::json!({
        "signed_in": true,
        // Also when signed in: the console offers SSO again when this ends.
        "sso": s.auth.oidc.is_some(),
        "email": p.who,
        "role": p.role,
        "orgs": orgs,
        "csrf": csrf,
        // Rounded up, so a session just used shows the full idle time.
        "idle_seconds_left": id
            .and_then(|id| s.auth.idle_left(id, now))
            .map(|d| d.as_millis().div_ceil(1000)),
    }))
    .into_response()
}

async fn logout(State(s): State<AdminState>, headers: HeaderMap) -> Response {
    let clear = cookie_header(SESSION_COOKIE, "", "Strict", 0);
    let mut done = StatusCode::NO_CONTENT.into_response();
    done.headers_mut().insert(header::SET_COOKIE, clear);
    let Some(id) = session_cookie(&headers) else {
        return done;
    };
    let Some(p) = s.auth.session(id, Instant::now(), true) else {
        return done;
    };
    if !csrf_ok(&p, &headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    s.auth.end_session(id);
    audit(
        &s,
        NewAudit {
            at_ms: samara_common::now_ms(),
            actor: p.who,
            org_id: None,
            action: "sign-out".into(),
            target: None,
            status: StatusCode::NO_CONTENT.as_u16(),
            detail: serde_json::Value::Null,
        },
    );
    done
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
) -> Result<Response, ApiError> {
    if !samara_common::valid_name(&b.name) {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "name must be 1-100 characters with no control characters".to_string(),
        )
            .into());
    }
    let org = s.store.create_org(b.name)?;
    let detail = serde_json::json!({ "name": org.name });
    let id = Some(org.id.clone());
    Ok(with_audit(
        (StatusCode::CREATED, Json(org)).into_response(),
        id,
        detail,
    ))
}

async fn list_orgs(
    State(s): State<AdminState>,
    Extension(p): Extension<Principal>,
) -> ApiResult<Vec<crate::store::Org>> {
    let mut orgs = s.store.orgs()?;
    orgs.retain(|o| p.sees_org(&o.id));
    Ok(Json(orgs))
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
) -> Result<Response, ApiError> {
    let ttl_hours = i64::from(b.ttl_hours.unwrap_or(24).clamp(1, 24 * 30));
    let expires_at_ms = samara_common::now_ms() + ttl_hours * 3_600_000;
    // Before the token: a refused request leaves nothing behind.
    let base = match s.store.org_agent_url(&org)?.flatten() {
        // Checked again: the certificate may have been reissued since.
        Some(u) => crate::normalize_agent_url(&u, &s.pki).map_err(|e| {
            (
                StatusCode::CONFLICT,
                format!("this organization's agent address can't be used: {e}"),
            )
        })?,
        None => s.agent_public_url.trim_end_matches('/').to_string(),
    };
    let (id, token) = s
        .store
        .create_token(&org, expires_at_ms, b.max_uses)?
        .ok_or(StatusCode::NOT_FOUND)?;
    let enrollment_url = format!("{base}/enroll/{token}?ca={}", s.pki.root_pin);
    // The token and URL are secrets: never in the audit detail.
    let detail = serde_json::json!({
        "token_id": id, "ttl_hours": ttl_hours, "max_uses": b.max_uses,
    });
    Ok(with_audit(
        (
            StatusCode::CREATED,
            Json(CreatedToken {
                id,
                expires_at_ms,
                max_uses: b.max_uses,
                enrollment_url,
            }),
        )
            .into_response(),
        None,
        detail,
    ))
}

#[derive(Serialize)]
struct OrgSettings {
    /// This org's agent address, if it has its own.
    agent_url: Option<String>,
    /// The server's, used when the org has none.
    default_agent_url: String,
    /// What the server certificate covers: the hosts an address may use.
    server_names: Vec<String>,
}

async fn get_org_settings(
    State(s): State<AdminState>,
    Path(org): Path<String>,
) -> ApiResult<OrgSettings> {
    let agent_url = s
        .store
        .org_agent_url(&org)?
        .ok_or((StatusCode::NOT_FOUND, "no such organization".to_string()))?;
    Ok(Json(OrgSettings {
        agent_url,
        default_agent_url: s.agent_public_url.trim_end_matches('/').to_string(),
        server_names: s.pki.server_names().map_err(|e| {
            error!(error = %e, "reading server certificate names");
            StatusCode::INTERNAL_SERVER_ERROR
        })?,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PutOrgSettings {
    /// Empty or null: use the server's address.
    agent_url: Option<String>,
}

async fn put_org_settings(
    State(s): State<AdminState>,
    Path(org): Path<String>,
    Json(b): Json<PutOrgSettings>,
) -> Result<Response, ApiError> {
    let url = match b.agent_url.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw) => Some(
            crate::normalize_agent_url(raw, &s.pki)
                .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e))?,
        ),
    };
    if !s.store.set_org_agent_url(&org, url.as_deref())? {
        return Err((StatusCode::NOT_FOUND, "no such organization".to_string()).into());
    }
    Ok(with_audit(
        Json(serde_json::json!({ "agent_url": url })).into_response(),
        None,
        serde_json::json!({ "agent_url": url }),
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
    let exceptions: Vec<_> = s
        .store
        .exceptions(&org, None, usize::MAX)?
        .into_iter()
        .filter(|e| e.active(now))
        .collect();
    Ok(Json(
        s.store
            .agents_with_posture(&org)?
            .into_iter()
            .map(|(agent, posture)| AgentView {
                compliance: compliance::evaluate(
                    posture.as_ref(),
                    agent.platform,
                    &policy,
                    &exceptions
                        .iter()
                        .filter(|e| e.agent_id == agent.id)
                        .cloned()
                        .collect::<Vec<_>>(),
                    now,
                )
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
    Ok(Json(compliance::evaluate_agent(
        &s.store,
        &agent,
        samara_common::now_ms(),
    )?))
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
) -> Result<Response, ApiError> {
    policy
        .validate()
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e))?;
    let warnings = policy.warnings();
    let version = s
        .store
        .set_compliance(&org, policy)?
        .ok_or((StatusCode::NOT_FOUND, "no such organization".to_string()))?;
    // Re-judge every device now, so e.g. ignoring a check closes its alerts.
    let now = samara_common::now_ms();
    for agent in s.store.agents(&org)? {
        compliance::reevaluate(&s.store, &agent, now)?;
    }
    Ok(with_audit(
        Json(serde_json::json!({ "version": version, "warnings": warnings })).into_response(),
        None,
        serde_json::json!({ "version": version }),
    ))
}

/// Longest exception reason, in characters.
const EXCEPTION_REASON_MAX: usize = 500;
/// Longest an exception can be set to last; it can also be open-ended.
const EXCEPTION_MAX_DAYS: u32 = 365;

#[derive(Serialize)]
struct ExceptionView {
    #[serde(flatten)]
    exception: crate::store::CheckException,
    /// active, expired or revoked.
    state: &'static str,
}

/// Most device sign-in events one request returns.
const SIGN_INS_MAX: usize = 1_000;

#[derive(Deserialize)]
struct SignInsQuery {
    agent: Option<String>,
    limit: Option<usize>,
}

/// Sign-in activity on the org's devices (or one device), newest first.
async fn list_sign_ins(
    State(s): State<AdminState>,
    Path(org): Path<String>,
    Query(q): Query<SignInsQuery>,
) -> ApiResult<Vec<crate::store::StoredSignIn>> {
    require_org(&s, &org)?;
    let limit = q.limit.unwrap_or(200).clamp(1, SIGN_INS_MAX);
    Ok(Json(s.store.sign_ins(&org, q.agent.as_deref(), limit)?))
}

#[derive(Deserialize)]
struct DlpQuery {
    agent: Option<String>,
    /// Findings older than this `seq`, for paging.
    before: Option<i64>,
    limit: Option<usize>,
}

const DLP_FINDINGS_MAX: usize = 500;

async fn list_dlp_findings(
    State(s): State<AdminState>,
    Path(org): Path<String>,
    Query(q): Query<DlpQuery>,
) -> ApiResult<Vec<crate::store::StoredDlpFinding>> {
    require_org(&s, &org)?;
    let limit = q.limit.unwrap_or(100).clamp(1, DLP_FINDINGS_MAX);
    Ok(Json(s.store.dlp_findings(
        &org,
        q.agent.as_deref(),
        q.before,
        limit,
    )?))
}

async fn list_dlp_classifiers() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "builtin": crate::dlp::builtins(),
        "channels": crate::dlp::CHANNELS,
        "max_custom": samara_dlp::MAX_CUSTOM,
    }))
}

#[derive(Deserialize)]
struct ExceptionsQuery {
    agent: Option<String>,
}

async fn list_exceptions(
    State(s): State<AdminState>,
    Path(org): Path<String>,
    Query(q): Query<ExceptionsQuery>,
) -> ApiResult<Vec<ExceptionView>> {
    require_org(&s, &org)?;
    let now = samara_common::now_ms();
    Ok(Json(
        s.store
            .exceptions(&org, q.agent.as_deref(), 1_000)?
            .into_iter()
            .map(|e| ExceptionView {
                state: if e.revoked_ms.is_some() {
                    "revoked"
                } else if e.active(now) {
                    "active"
                } else {
                    "expired"
                },
                exception: e,
            })
            .collect(),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewException {
    agent_id: String,
    check: String,
    /// Why the failure is accepted, e.g. "VM: no Secure Boot".
    reason: String,
    /// Absent: until revoked.
    expires_in_days: Option<u32>,
}

async fn create_exception(
    State(s): State<AdminState>,
    Path(org): Path<String>,
    Extension(p): Extension<Principal>,
    Json(b): Json<NewException>,
) -> Result<Response, ApiError> {
    let bad = |m: &str| ApiError::from((StatusCode::UNPROCESSABLE_ENTITY, m.to_string()));
    if !crate::posture::valid_check_id(&b.check) {
        return Err(bad("invalid check id"));
    }
    let reason = b.reason.trim();
    let n = reason.chars().count();
    if n == 0 || n > EXCEPTION_REASON_MAX || reason.chars().any(char::is_control) {
        return Err(bad(&format!(
            "reason must be 1-{EXCEPTION_REASON_MAX} characters with no control characters"
        )));
    }
    if b.expires_in_days
        .is_some_and(|d| !(1..=EXCEPTION_MAX_DAYS).contains(&d))
    {
        return Err(bad(&format!(
            "expires_in_days must be 1-{EXCEPTION_MAX_DAYS}"
        )));
    }
    let now = samara_common::now_ms();
    let expires_ms = b.expires_in_days.map(|d| now + i64::from(d) * 86_400_000);
    use crate::store::ExceptionError as E;
    let e = match s.store.create_exception(
        &org,
        &b.agent_id,
        &b.check,
        reason,
        &p.who,
        now,
        expires_ms,
    )? {
        Ok(e) => e,
        Err(E::NoDevice) => {
            return Err((StatusCode::NOT_FOUND, "no such device".to_string()).into());
        }
        Err(E::Duplicate) => {
            return Err((
                StatusCode::CONFLICT,
                "this check already has an exception on this device".to_string(),
            )
                .into());
        }
        Err(E::TooMany) => {
            return Err((
                StatusCode::CONFLICT,
                format!(
                    "at most {} exceptions per device",
                    crate::store::MAX_ACTIVE_EXCEPTIONS
                ),
            )
                .into());
        }
    };
    reevaluate_one(&s, &org, &e.agent_id, now)?;
    let detail = serde_json::json!({
        "exception_id": e.id, "agent_id": e.agent_id, "check": e.check_id,
        "reason": e.reason, "expires_ms": e.expires_ms,
    });
    Ok(with_audit(
        (StatusCode::CREATED, Json(e)).into_response(),
        None,
        detail,
    ))
}

async fn revoke_exception(
    State(s): State<AdminState>,
    Path((org, id)): Path<(String, String)>,
    Extension(p): Extension<Principal>,
) -> Result<Response, ApiError> {
    let now = samara_common::now_ms();
    let e = s
        .store
        .revoke_exception(&org, &id, &p.who, now)?
        .ok_or(StatusCode::NOT_FOUND)?;
    // The check counts against the device again: reopen its alert now.
    reevaluate_one(&s, &org, &e.agent_id, now)?;
    Ok(with_audit(
        StatusCode::NO_CONTENT.into_response(),
        None,
        serde_json::json!({ "exception_id": e.id, "agent_id": e.agent_id, "check": e.check_id }),
    ))
}

/// Re-judge one device now, so its alerts follow an exception change.
fn reevaluate_one(s: &AdminState, org: &str, agent_id: &str, now: i64) -> Result<(), ApiError> {
    if let Some(agent) = s.store.agents(org)?.into_iter().find(|a| a.id == agent_id) {
        compliance::reevaluate(&s.store, &agent, now)?;
    }
    Ok(())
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

/// Close a detection or DLP alert (they don't resolve themselves). Posture
/// alerts close only when the device passes again: 409.
async fn resolve_alert(
    State(s): State<AdminState>,
    Path((org, id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    use crate::store::Resolve;
    match s.store.resolve_alert(&org, &id, samara_common::now_ms())? {
        Resolve::Resolved | Resolve::AlreadyResolved => Ok(StatusCode::NO_CONTENT),
        Resolve::NotFound => Err(StatusCode::NOT_FOUND.into()),
        Resolve::SelfResolving => Err((
            StatusCode::CONFLICT,
            "posture alerts resolve when the device passes the check".to_string(),
        )
            .into()),
    }
}

/// The starter rulesets (no tenant data): loaded into the console's forms,
/// never applied by themselves.
async fn list_baselines() -> ApiResult<&'static [crate::baselines::Baseline]> {
    Ok(Json(crate::baselines::BASELINES.as_slice()))
}

async fn get_detections(
    State(s): State<AdminState>,
    Path(org): Path<String>,
) -> ApiResult<serde_json::Value> {
    require_org(&s, &org)?;
    let policy = s.store.detection(&org)?;
    Ok(Json(serde_json::json!({
        "policy": policy,
        "builtin": &*crate::detect::BUILTIN,
    })))
}

async fn put_detections(
    State(s): State<AdminState>,
    Path(org): Path<String>,
    Json(policy): Json<crate::detect::DetectionPolicy>,
) -> Result<Response, ApiError> {
    policy
        .validate()
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e))?;
    let version = s
        .store
        .set_detection(&org, policy)?
        .ok_or((StatusCode::NOT_FOUND, "no such organization".to_string()))?;
    Ok(with_audit(
        Json(serde_json::json!({ "version": version })).into_response(),
        None,
        serde_json::json!({ "version": version }),
    ))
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
    dlp_rules: Vec<crate::dlp::RuleDoc>,
    /// The organization's own classifiers, usable in rules by id.
    #[serde(default)]
    dlp_classifiers: Vec<ClassifierDoc>,
    /// Seconds between posture checks; 0 = agent default (15 min). The agent
    /// clamps to [60, 86400].
    #[serde(default)]
    posture_interval_secs: u32,
    /// The browser extension's rules. Left out, the current ones are kept,
    /// so a DLP editor that doesn't know them can't drop them.
    #[serde(default)]
    browser: Option<crate::browser::BrowserDoc>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClassifierDoc {
    id: String,
    name: String,
    pattern: String,
    #[serde(default)]
    secret: bool,
}

async fn get_policy(State(s): State<AdminState>, Path(org): Path<String>) -> ApiResult<PolicyDoc> {
    require_org(&s, &org)?;
    let p = s.store.policy(&org)?;
    Ok(Json(PolicyDoc {
        version: p.version,
        browser: Some(crate::browser::BrowserDoc::from_policy(p.browser)),
        collectors: p.collectors,
        posture_interval_secs: p.posture_interval_secs,
        dlp_rules: p
            .dlp_rules
            .into_iter()
            .map(crate::dlp::RuleDoc::from_rule)
            .collect(),
        dlp_classifiers: p
            .dlp_classifiers
            .into_iter()
            .map(|c| ClassifierDoc {
                id: c.id,
                name: c.name,
                pattern: c.pattern,
                secret: c.secret,
            })
            .collect(),
    }))
}

async fn put_policy(
    State(s): State<AdminState>,
    Path(org): Path<String>,
    Json(doc): Json<PolicyDoc>,
) -> Result<Response, ApiError> {
    let rules = doc
        .dlp_rules
        .into_iter()
        .map(crate::dlp::RuleDoc::into_rule)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e))?;
    let browser = doc
        .browser
        .map(crate::browser::BrowserDoc::check)
        .transpose()
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e))?;
    let mut policy = Policy {
        version: 0,
        browser: None,
        dlp_rules: rules,
        collectors: doc.collectors,
        posture_interval_secs: doc.posture_interval_secs,
        dlp_classifiers: doc
            .dlp_classifiers
            .into_iter()
            .map(|c| DlpClassifier {
                id: c.id,
                name: c.name,
                pattern: c.pattern,
                secret: c.secret,
            })
            .collect(),
    };
    crate::dlp::validate(&policy).map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e))?;
    let mut managed = None;
    let version = s
        .store
        .update_policy(&org, |current| {
            policy.browser = match browser {
                Some(b) => {
                    let sets = b.sets_managed();
                    let before = current.browser.as_ref().and_then(|c| c.manage.clone());
                    let new = b.over(current.browser);
                    if sets {
                        managed = Some(managed_change(before.as_ref(), new.manage.as_ref()));
                    }
                    Some(new)
                }
                None => current.browser,
            };
            policy
        })?
        .ok_or((StatusCode::NOT_FOUND, "no such organization".to_string()))?;
    let mut audit = serde_json::json!({ "version": version });
    if let Some(m) = managed {
        audit["managed_browsers"] = m;
    }
    Ok(with_audit(
        Json(serde_json::json!({ "version": version })).into_response(),
        None,
        audit,
    ))
}

/// The browser extension's rules alone: the Browser tab edits these, and
/// saving them leaves the rest of the policy as it is.
async fn get_browser(
    State(s): State<AdminState>,
    Path(org): Path<String>,
) -> ApiResult<crate::browser::BrowserDoc> {
    require_org(&s, &org)?;
    let p = s.store.policy(&org)?;
    Ok(Json(crate::browser::BrowserDoc::from_policy(p.browser)))
}

async fn put_browser(
    State(s): State<AdminState>,
    Path(org): Path<String>,
    Json(doc): Json<crate::browser::BrowserDoc>,
) -> Result<Response, ApiError> {
    let browser = doc
        .check()
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e))?;
    let mut audit = serde_json::json!({ "url_rules": browser.url_rules() });
    let sets = browser.sets_managed();
    let mut managed = None;
    let version = s
        .store
        .update_policy(&org, |mut current| {
            let before = current.browser.as_ref().and_then(|c| c.manage.clone());
            let new = browser.over(current.browser.take());
            if sets {
                managed = Some(managed_change(before.as_ref(), new.manage.as_ref()));
            }
            current.browser = Some(new);
            current
        })?
        .ok_or((StatusCode::NOT_FOUND, "no such organization".to_string()))?;
    if let Some(m) = managed {
        audit["managed_browsers"] = m;
    }
    audit["version"] = serde_json::json!(version);
    Ok(with_audit(
        Json(serde_json::json!({ "version": version })).into_response(),
        None,
        audit,
    ))
}

/// The managed-browser setting before and after a save, for the audit log.
fn managed_change(
    before: Option<&samara_proto::v1::BrowserManagement>,
    after: Option<&samara_proto::v1::BrowserManagement>,
) -> serde_json::Value {
    serde_json::json!({
        "before": crate::browser::managed_audit(before),
        "after": crate::browser::managed_audit(after),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditQuery {
    before: Option<i64>,
    limit: Option<usize>,
}

const AUDIT_PAGE_MAX: usize = 500;

/// One organization's audit entries, newest first.
async fn org_audit(
    State(s): State<AdminState>,
    Path(org): Path<String>,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Vec<crate::store::AuditEntry>> {
    require_org(&s, &org)?;
    let limit = q.limit.unwrap_or(100).min(AUDIT_PAGE_MAX);
    Ok(Json(s.store.audit(Some(&org), q.before, limit)?))
}

/// Every audit entry (owners): includes sign-ins and organization creation.
async fn all_audit(
    State(s): State<AdminState>,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Vec<crate::store::AuditEntry>> {
    let limit = q.limit.unwrap_or(100).min(AUDIT_PAGE_MAX);
    Ok(Json(s.store.audit(None, q.before, limit)?))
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
        // The token is never sent along with the session cookie.
        assert!(js.contains("credentials: token ? \"omit\" : \"same-origin\""));
        assert!(!js.contains("\"include\""));
        // Exactly one place talks to the network: request().
        assert_eq!(js.matches("fetch(").count(), 1, "one fetch call only");
    }

    #[test]
    fn console_writes_only_what_it_should() {
        let js = js_code();
        // No DELETE or PATCH verbs anywhere.
        for v in ["\"delete\"", "\"patch\"", "'delete'", "'patch'", "`"] {
            assert!(!js.contains(v), "console.js has {v}");
        }
        // One fetch, whose method is request()'s verb.
        assert_eq!(js.matches("method:").count(), 1);
        assert!(js.contains("method: verb,"));
        // Every request() call is a GET, the sign-out POST or mutate().
        let mut calls: Vec<&str> = js
            .split("request(")
            .skip(1)
            .map(|c| &c[..c.find(';').unwrap_or(c.len())])
            .filter(|c| !c.starts_with("\"get\", "))
            .collect();
        calls.sort_unstable();
        assert_eq!(
            calls,
            [
                "\"post\", \"/auth/logout\")",
                "verb, \"/api/v1\" + path, false, body)",
                "verb, path, background, body) {\n    const headers = {}",
            ]
        );
        // And these are all the writes the console can make: each an
        // existing, role-checked admin API route (see auth::required_role).
        let mut writes: Vec<&str> = js
            .split("mutate(")
            .skip(1)
            .map(|c| &c[..c.find(';').unwrap()])
            .collect();
        writes.sort_unstable();
        assert_eq!(
            writes,
            [
                "\"post\", \"/orgs\", { name })",
                "\"post\", \"/orgs/\" + enc(o) + \"/agents/\" + enc(id) + \"/revoke\")",
                "\"post\", \"/orgs/\" + enc(o) + \"/alerts/\" + enc(a.id) + \"/acknowledge\")",
                "\"post\", \"/orgs/\" + enc(o) + \"/alerts/\" + enc(a.id) + \"/resolve\")",
                "\"post\", \"/orgs/\" + enc(o) + \"/enrollment-tokens\", body)",
                "\"post\", \"/orgs/\" + enc(o) + \"/enrollment-tokens/\" + enc(t.id) + \"/revoke\")",
                "\"post\", \"/orgs/\" + enc(o) + \"/exceptions\", exception)",
                "\"post\", \"/orgs/\" + enc(o) + \"/exceptions/\" + enc(x.id) + \"/revoke\")",
                "\"put\", \"/orgs/\" + enc(o) + \"/browser\", body)",
                "\"put\", \"/orgs/\" + enc(o) + \"/compliance\", policy)",
                "\"put\", \"/orgs/\" + enc(o) + \"/detections\", rules)",
                "\"put\", \"/orgs/\" + enc(o) + \"/policy\", agentpolicy)",
                "\"put\", \"/orgs/\" + enc(o) + \"/settings\", settings)",
            ]
        );
        // In session mode every write carries the CSRF token (the server
        // refuses it otherwise; this keeps the console working).
        assert!(
            js.contains("else if (csrf && verb !== \"get\") headers[\"x-samara-csrf\"] = csrf;")
        );
        // Destructive actions ask first.
        assert_eq!(js.matches("confirm(").count(), 1);
        // The one-time enrollment URL goes into a read-only input, nowhere else.
        assert_eq!(js.matches("enrollment_url").count(), 1);
        assert!(js.contains("$(\"enroll-url\").value = created.enrollment_url;"));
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
        for tag in [
            "<iframe",
            "<object",
            "<embed",
            "<base",
            "<style",
            "<form method",
        ] {
            assert!(!html.contains(tag), "console page has {tag}");
        }
        // One link: to the single sign-on start, same origin.
        assert_eq!(html.matches("<a ").count(), 1);
        assert!(html.contains("<a href=\"/auth/login\">"));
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
