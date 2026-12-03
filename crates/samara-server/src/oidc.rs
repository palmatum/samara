// SPDX-License-Identifier: AGPL-3.0-or-later
//! OpenID Connect sign-in for admins (boundary B4).
//!
//! Authorization code flow with PKCE (S256), `state` and `nonce`. The ID
//! token comes straight from the provider's token endpoint over TLS, and is
//! still verified in full: signature against the provider's published keys
//! (RS256 or ES256 only), issuer, audience, authorized party, expiry,
//! issue time, nonce, and a verified email. Who may sign in, and with what
//! role, is decided by the server's own allowlist (see `auth.rs`), never by
//! the provider.
//!
//! Signature checks use `ring` directly; the JWS handling here is the small
//! subset OIDC needs, so it can be audited in one sitting.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex;
use url::{Host, Url};

/// `[oidc]` in samara-server.toml.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// Exact issuer, e.g. `https://accounts.google.com`.
    pub issuer: String,
    pub client_id: String,
    /// File holding the client secret (mode 0600 on Unix). Alternatively set
    /// `SAMARA_OIDC_CLIENT_SECRET`. Never put the secret in this file.
    pub client_secret_file: Option<PathBuf>,
    /// This server's callback, e.g. `https://samara.example.com/auth/callback`.
    /// Must be registered with the provider exactly.
    pub redirect_url: String,
    /// Google Workspace: require this `hd` (hosted domain) claim.
    pub allowed_domain: Option<String>,
    /// Absolute session lifetime. Default 8, at most 24.
    #[serde(default = "default_session_hours")]
    pub session_hours: u32,
    /// Sessions idle this long end. Default 60, between 5 and 480.
    #[serde(default = "default_idle_minutes")]
    pub idle_minutes: u32,
}

fn default_session_hours() -> u32 {
    8
}

fn default_idle_minutes() -> u32 {
    60
}

pub const SECRET_ENV: &str = "SAMARA_OIDC_CLIENT_SECRET";

/// Clock skew tolerated on `exp`, `iat` and `nbf`.
const SKEW_S: i64 = 60;
/// An ID token is used straight after it is issued; an old one is refused.
const MAX_TOKEN_AGE_S: i64 = 600;
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE: usize = 256 * 1024;
const MAX_ID_TOKEN: usize = 16 * 1024;
/// Provider metadata and keys are re-fetched this often.
const CACHE_TTL: Duration = Duration::from_secs(3600);
/// An unknown key id triggers at most one key refresh this often.
const KEY_REFRESH_MIN: Duration = Duration::from_secs(60);

/// `https`, or `http` to a loopback host (local testing only).
pub fn allowed_url(u: &Url) -> bool {
    let loopback = match u.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    let plain = u.username().is_empty() && u.password().is_none() && u.fragment().is_none();
    plain && u.host().is_some() && (u.scheme() == "https" || (u.scheme() == "http" && loopback))
}

fn parse_url(s: &str, what: &str) -> Result<Url> {
    let u = Url::parse(s).with_context(|| format!("{what}: not a URL"))?;
    ensure!(
        allowed_url(&u),
        "{what} must be https:// (http:// only to localhost), with no credentials or fragment"
    );
    Ok(u)
}

/// Validated settings. `Debug` redacts the client secret.
#[derive(Clone)]
pub struct Settings {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_url: Url,
    pub allowed_domain: Option<String>,
    pub session: Duration,
    pub idle: Duration,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("redirect_url", &self.redirect_url.as_str())
            .field("allowed_domain", &self.allowed_domain)
            .field("session", &self.session)
            .field("idle", &self.idle)
            .finish()
    }
}

/// Google's issuer. Any Google account can sign in to any client, so the
/// Workspace domain must be pinned.
pub const GOOGLE_ISSUER: &str = "https://accounts.google.com";

impl Settings {
    pub fn from_config(c: &OidcConfig) -> Result<Self> {
        let secret = match (&c.client_secret_file, std::env::var(SECRET_ENV).ok()) {
            (Some(_), Some(_)) => {
                bail!("set either oidc.client_secret_file or {SECRET_ENV}, not both")
            }
            (Some(path), None) => read_secret_file(path)?,
            (None, Some(s)) => s,
            (None, None) => bail!("oidc needs client_secret_file or {SECRET_ENV}"),
        };
        Self::new(c, secret.trim().to_string())
    }

    pub fn new(c: &OidcConfig, client_secret: String) -> Result<Self> {
        parse_url(&c.issuer, "oidc.issuer")?;
        let redirect_url = parse_url(&c.redirect_url, "oidc.redirect_url")?;
        ensure!(
            redirect_url.path() == "/auth/callback" && redirect_url.query().is_none(),
            "oidc.redirect_url must end in /auth/callback"
        );
        ensure!(!c.client_id.is_empty(), "oidc.client_id is empty");
        ensure!(
            c.issuer.trim_end_matches('/') != GOOGLE_ISSUER || c.allowed_domain.is_some(),
            "oidc.allowed_domain is required with Google: without it, a personal Google \
             account using an admin's address could sign in"
        );
        if let Some(d) = &c.allowed_domain {
            ensure!(
                !d.is_empty()
                    && d.chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'),
                "oidc.allowed_domain must be a domain name"
            );
        }
        ensure!(!client_secret.is_empty(), "the OIDC client secret is empty");
        ensure!(
            (1..=24).contains(&c.session_hours),
            "oidc.session_hours must be 1-24"
        );
        ensure!(
            (5..=480).contains(&c.idle_minutes),
            "oidc.idle_minutes must be 5-480"
        );
        Ok(Self {
            issuer: c.issuer.clone(),
            client_id: c.client_id.clone(),
            client_secret,
            redirect_url,
            allowed_domain: c.allowed_domain.as_ref().map(|d| d.to_ascii_lowercase()),
            session: Duration::from_secs(u64::from(c.session_hours) * 3600),
            idle: Duration::from_secs(u64::from(c.idle_minutes) * 60),
        })
    }
}

fn read_secret_file(path: &std::path::Path) -> Result<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(path)
            .with_context(|| format!("oidc.client_secret_file {}", path.display()))?;
        ensure!(
            m.mode() & 0o077 == 0,
            "oidc.client_secret_file {} must not be accessible by group or others (chmod 600)",
            path.display()
        );
    }
    std::fs::read_to_string(path)
        .with_context(|| format!("oidc.client_secret_file {}", path.display()))
}

/// Random URL-safe string from 32 bytes.
pub fn random_token() -> String {
    use rand::RngExt;
    let bytes: [u8; 32] = rand::rng().random();
    URL_SAFE_NO_PAD.encode(bytes)
}

/// PKCE S256 challenge for a verifier.
pub fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

// ---------------------------------------------------------------------------
// ID token verification

/// A verification key from the provider's JWKS.
#[derive(Debug, Clone)]
pub struct Jwk {
    kid: String,
    /// The key's declared `alg`, if any; it must match the token's.
    alg: Option<String>,
    key: KeyMaterial,
}

#[derive(Debug, Clone)]
enum KeyMaterial {
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    /// Uncompressed SEC1 point.
    P256(Vec<u8>),
}

/// Parse a JWKS document, keeping only usable signature keys.
pub fn parse_jwks(doc: &[u8]) -> Result<Vec<Jwk>> {
    #[derive(Deserialize)]
    struct Doc {
        keys: Vec<Value>,
    }
    let doc: Doc = serde_json::from_slice(doc).context("JWKS is not valid JSON")?;
    let b64 = |v: &Value, f: &str| -> Option<Vec<u8>> {
        URL_SAFE_NO_PAD.decode(v.get(f)?.as_str()?).ok()
    };
    let mut out = Vec::new();
    for k in &doc.keys {
        let Some(kid) = k.get("kid").and_then(Value::as_str) else {
            continue;
        };
        if k.get("use").is_some_and(|u| u != "sig") {
            continue;
        }
        let key = match k.get("kty").and_then(Value::as_str) {
            Some("RSA") => match (b64(k, "n"), b64(k, "e")) {
                (Some(n), Some(e)) => KeyMaterial::Rsa { n, e },
                _ => continue,
            },
            Some("EC") if k.get("crv").and_then(Value::as_str) == Some("P-256") => {
                match (b64(k, "x"), b64(k, "y")) {
                    (Some(x), Some(y)) if x.len() == 32 && y.len() == 32 => {
                        let mut p = vec![4u8];
                        p.extend_from_slice(&x);
                        p.extend_from_slice(&y);
                        KeyMaterial::P256(p)
                    }
                    _ => continue,
                }
            }
            _ => continue,
        };
        out.push(Jwk {
            kid: kid.to_string(),
            alg: k.get("alg").and_then(Value::as_str).map(str::to_string),
            key,
        });
    }
    Ok(out)
}

/// Why an ID token was refused (for server logs only).
#[derive(Debug, PartialEq, Eq)]
pub enum Reject {
    Malformed(&'static str),
    /// No key with this id: the caller may refresh the keys once and retry.
    UnknownKey,
    BadSignature,
    Claim(&'static str),
}

impl std::fmt::Display for Reject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(m) => write!(f, "malformed ID token: {m}"),
            Self::UnknownKey => write!(f, "ID token signed with an unknown key"),
            Self::BadSignature => write!(f, "ID token signature invalid"),
            Self::Claim(m) => write!(f, "ID token claim check failed: {m}"),
        }
    }
}

/// Check a compact JWS's signature and return its payload as JSON. Only
/// RS256 and ES256 are accepted, each only with a key of the matching type:
/// `none`, HMAC and anything else are refused before any key is touched.
pub fn verify_signature(token: &str, keys: &[Jwk]) -> Result<Value, Reject> {
    use ring::signature;
    if token.len() > MAX_ID_TOKEN {
        return Err(Reject::Malformed("too long"));
    }
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Reject::Malformed("not three parts"));
    };
    let dec = |x: &str| {
        URL_SAFE_NO_PAD
            .decode(x)
            .map_err(|_| Reject::Malformed("bad base64url"))
    };
    let header: Value =
        serde_json::from_slice(&dec(h)?).map_err(|_| Reject::Malformed("header not JSON"))?;
    if header.get("crit").is_some() {
        return Err(Reject::Malformed("crit header"));
    }
    let alg = header.get("alg").and_then(Value::as_str).unwrap_or("");
    if alg != "RS256" && alg != "ES256" {
        return Err(Reject::Malformed("algorithm not allowed"));
    }
    let kid = header
        .get("kid")
        .and_then(Value::as_str)
        .ok_or(Reject::Malformed("no kid"))?;
    let key = keys
        .iter()
        .find(|k| k.kid == kid && k.alg.as_deref().is_none_or(|a| a == alg))
        .ok_or(Reject::UnknownKey)?;
    let sig = dec(s)?;
    let signed = &token.as_bytes()[..h.len() + 1 + p.len()];
    let ok = match (&key.key, alg) {
        (KeyMaterial::Rsa { n, e }, "RS256") => signature::RsaPublicKeyComponents { n, e }
            .verify(&signature::RSA_PKCS1_2048_8192_SHA256, signed, &sig)
            .is_ok(),
        (KeyMaterial::P256(point), "ES256") => {
            signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                .verify(signed, &sig)
                .is_ok()
        }
        // Key type doesn't match the algorithm (e.g. an RSA key id with ES256).
        _ => false,
    };
    if !ok {
        return Err(Reject::BadSignature);
    }
    serde_json::from_slice(&dec(p)?).map_err(|_| Reject::Malformed("payload not JSON"))
}

/// What a verified ID token must say.
pub struct Expected<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub nonce: &'a str,
    pub allowed_domain: Option<&'a str>,
    pub now_s: i64,
}

/// A verified admin identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub sub: String,
    /// Lowercased.
    pub email: String,
}

/// Check the claims of a signature-verified ID token.
pub fn check_claims(c: &Value, want: &Expected<'_>) -> Result<Identity, Reject> {
    let s = |k: &str| c.get(k).and_then(Value::as_str);
    let n = |k: &str| c.get(k).and_then(Value::as_i64);
    if s("iss") != Some(want.issuer) {
        return Err(Reject::Claim("iss"));
    }
    let aud_ok = match c.get("aud") {
        Some(Value::String(a)) => a == want.client_id,
        Some(Value::Array(a)) => {
            let ours = a.iter().any(|x| x.as_str() == Some(want.client_id));
            // Several audiences: the token must have been issued to us.
            ours && (a.len() == 1 || s("azp") == Some(want.client_id))
        }
        _ => false,
    };
    if !aud_ok {
        return Err(Reject::Claim("aud"));
    }
    if c.get("azp").is_some() && s("azp") != Some(want.client_id) {
        return Err(Reject::Claim("azp"));
    }
    let exp = n("exp").ok_or(Reject::Claim("exp"))?;
    if want.now_s >= exp.saturating_add(SKEW_S) {
        return Err(Reject::Claim("expired"));
    }
    let iat = n("iat").ok_or(Reject::Claim("iat"))?;
    if iat > want.now_s.saturating_add(SKEW_S) || iat < want.now_s.saturating_sub(MAX_TOKEN_AGE_S) {
        return Err(Reject::Claim("iat"));
    }
    if c.get("nbf").is_some() {
        let nbf = n("nbf").ok_or(Reject::Claim("nbf"))?;
        if nbf > want.now_s.saturating_add(SKEW_S) {
            return Err(Reject::Claim("nbf"));
        }
    }
    let nonce = s("nonce").ok_or(Reject::Claim("nonce"))?;
    if !bool::from(nonce.as_bytes().ct_eq(want.nonce.as_bytes())) {
        return Err(Reject::Claim("nonce"));
    }
    let sub = s("sub")
        .filter(|x| !x.is_empty())
        .ok_or(Reject::Claim("sub"))?;
    let email = s("email")
        .filter(|x| !x.is_empty())
        .ok_or(Reject::Claim("email"))?;
    if c.get("email_verified") != Some(&Value::Bool(true)) {
        return Err(Reject::Claim("email not verified"));
    }
    if let Some(domain) = want.allowed_domain {
        let hd = s("hd").ok_or(Reject::Claim("hd"))?;
        if !hd.eq_ignore_ascii_case(domain) {
            return Err(Reject::Claim("hd"));
        }
    }
    Ok(Identity {
        sub: sub.to_string(),
        email: email.to_ascii_lowercase(),
    })
}

// ---------------------------------------------------------------------------
// Provider

#[derive(Clone)]
struct Metadata {
    authorization_endpoint: Url,
    token_endpoint: Url,
    jwks_uri: Url,
}

/// After failing to fetch provider metadata, sign-ins fail fast for this
/// long instead of each waiting on another fetch.
const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(15);

#[derive(Default)]
struct MetaCache {
    ok: Option<(Instant, Metadata)>,
    failed: Option<Instant>,
}

/// A configured OIDC provider, with cached metadata and keys. The caches'
/// locks are held across fetches, so concurrent sign-ins share one fetch.
pub struct Provider {
    pub settings: Settings,
    http: HttpClient,
    meta: Mutex<MetaCache>,
    keys: Mutex<Option<(Instant, Vec<Jwk>)>>,
}

impl Provider {
    pub fn new(settings: Settings) -> Self {
        Self {
            settings,
            http: HttpClient::new(),
            meta: Mutex::new(MetaCache::default()),
            keys: Mutex::new(None),
        }
    }

    async fn metadata(&self) -> Result<Metadata> {
        let mut g = self.meta.lock().await;
        if let Some((at, m)) = &g.ok
            && at.elapsed() < CACHE_TTL
        {
            return Ok(m.clone());
        }
        if g.failed
            .is_some_and(|at| at.elapsed() < RETRY_AFTER_FAILURE)
        {
            bail!("provider metadata unavailable (recent failure)");
        }
        match self.fetch_metadata().await {
            Ok(m) => {
                *g = MetaCache {
                    ok: Some((Instant::now(), m.clone())),
                    failed: None,
                };
                Ok(m)
            }
            Err(e) => {
                g.failed = Some(Instant::now());
                Err(e)
            }
        }
    }

    async fn fetch_metadata(&self) -> Result<Metadata> {
        let url = Url::parse(&format!(
            "{}/.well-known/openid-configuration",
            self.settings.issuer.trim_end_matches('/')
        ))?;
        let doc: Value = serde_json::from_slice(&self.http.get(&url).await?)
            .context("provider metadata is not JSON")?;
        let field = |k: &str| {
            doc.get(k)
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("provider metadata lacks {k}"))
        };
        // The document must describe the issuer we were configured with.
        ensure!(
            field("issuer")? == self.settings.issuer,
            "provider metadata issuer does not match oidc.issuer"
        );
        let m = Metadata {
            authorization_endpoint: parse_url(
                field("authorization_endpoint")?,
                "authorization_endpoint",
            )?,
            token_endpoint: parse_url(field("token_endpoint")?, "token_endpoint")?,
            jwks_uri: parse_url(field("jwks_uri")?, "jwks_uri")?,
        };
        Ok(m)
    }

    async fn keys(&self, refresh: bool) -> Result<Vec<Jwk>> {
        let mut g = self.keys.lock().await;
        if let Some((at, k)) = &*g {
            let fresh = at.elapsed() < CACHE_TTL;
            if (fresh && !refresh) || at.elapsed() < KEY_REFRESH_MIN {
                return Ok(k.clone());
            }
        }
        let jwks_uri = self.metadata().await?.jwks_uri;
        let k = parse_jwks(&self.http.get(&jwks_uri).await?)?;
        *g = Some((Instant::now(), k.clone()));
        Ok(k)
    }

    /// Where to send the browser to sign in.
    pub async fn authorize_url(&self, state: &str, nonce: &str, verifier: &str) -> Result<Url> {
        let mut u = self.metadata().await?.authorization_endpoint;
        {
            let mut q = u.query_pairs_mut();
            q.append_pair("response_type", "code")
                .append_pair("client_id", &self.settings.client_id)
                .append_pair("redirect_uri", self.settings.redirect_url.as_str())
                .append_pair("scope", "openid email")
                .append_pair("state", state)
                .append_pair("nonce", nonce)
                .append_pair("code_challenge", &pkce_challenge(verifier))
                .append_pair("code_challenge_method", "S256")
                .append_pair("prompt", "select_account");
            if let Some(d) = &self.settings.allowed_domain {
                // A hint for Google's account chooser; enforced via the claim.
                q.append_pair("hd", d);
            }
        }
        Ok(u)
    }

    /// Redeem an authorization code and verify the resulting ID token.
    pub async fn exchange(&self, code: &str, verifier: &str, nonce: &str) -> Result<Identity> {
        let token_endpoint = self.metadata().await?.token_endpoint;
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", code)
            .append_pair("redirect_uri", self.settings.redirect_url.as_str())
            .append_pair("client_id", &self.settings.client_id)
            .append_pair("client_secret", &self.settings.client_secret)
            .append_pair("code_verifier", verifier)
            .finish();
        let body = self.http.post_form(&token_endpoint, form).await?;
        #[derive(Deserialize)]
        struct TokenResponse {
            id_token: String,
        }
        let t: TokenResponse =
            serde_json::from_slice(&body).context("token response has no id_token")?;
        let mut claims = verify_signature(&t.id_token, &self.keys(false).await?);
        if claims == Err(Reject::UnknownKey) {
            // The provider may have rotated its keys.
            claims = verify_signature(&t.id_token, &self.keys(true).await?);
        }
        let claims = claims.map_err(|r| anyhow!("{r}"))?;
        let want = Expected {
            issuer: &self.settings.issuer,
            client_id: &self.settings.client_id,
            nonce,
            allowed_domain: self.settings.allowed_domain.as_deref(),
            now_s: samara_common::now_ms() / 1000,
        };
        check_claims(&claims, &want).map_err(|r| anyhow!("{r}"))
    }
}

// ---------------------------------------------------------------------------
// Minimal HTTPS client: one request per connection, no redirects, no
// proxies, bounded time and size. TLS is verified against Mozilla's roots.

struct HttpClient {
    tls: tokio_rustls::TlsConnector,
}

impl HttpClient {
    fn new() -> Self {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        Self {
            tls: tokio_rustls::TlsConnector::from(Arc::new(cfg)),
        }
    }

    async fn get(&self, url: &Url) -> Result<Bytes> {
        self.request(hyper::Method::GET, url, None).await
    }

    async fn post_form(&self, url: &Url, form: String) -> Result<Bytes> {
        self.request(hyper::Method::POST, url, Some(form)).await
    }

    async fn request(
        &self,
        method: hyper::Method,
        url: &Url,
        form: Option<String>,
    ) -> Result<Bytes> {
        ensure!(allowed_url(url), "refusing to fetch {url}");
        tokio::time::timeout(HTTP_TIMEOUT, self.request_inner(method, url, form))
            .await
            .map_err(|_| anyhow!("{url}: timed out"))?
            .with_context(|| format!("fetching {}", url.origin().ascii_serialization()))
    }

    async fn request_inner(
        &self,
        method: hyper::Method,
        url: &Url,
        form: Option<String>,
    ) -> Result<Bytes> {
        let host = url.host_str().ok_or_else(|| anyhow!("no host"))?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| anyhow!("no port"))?;
        let addr_host = host.trim_start_matches('[').trim_end_matches(']');
        let tcp = tokio::net::TcpStream::connect((addr_host, port)).await?;
        let path = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        };
        let authority = match url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        };
        let mut req = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header(hyper::header::HOST, authority)
            .header(hyper::header::USER_AGENT, "samara-server")
            .header(hyper::header::ACCEPT, "application/json");
        if form.is_some() {
            req = req.header(
                hyper::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            );
        }
        let req = req.body(Full::new(Bytes::from(form.unwrap_or_default())))?;
        if url.scheme() == "https" {
            let name = rustls::pki_types::ServerName::try_from(addr_host.to_string())?;
            let tls = self.tls.connect(name, tcp).await?;
            send(tls, req).await
        } else {
            send(tcp, req).await
        }
    }
}

async fn send<S>(io: S, req: hyper::Request<Full<Bytes>>) -> Result<Bytes>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut tx, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(io)).await?;
    let conn = tokio::spawn(conn);
    let resp = tx.send_request(req).await?;
    let status = resp.status();
    let body = Limited::new(resp.into_body(), MAX_RESPONSE)
        .collect()
        .await
        .map_err(|e| anyhow!("reading response: {e}"))?
        .to_bytes();
    conn.abort();
    // Redirects are not followed: a provider endpoint answers directly.
    ensure!(status == hyper::StatusCode::OK, "HTTP {status}");
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn es256_key() -> (ring::signature::EcdsaKeyPair, Jwk) {
        use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let jwk = Jwk {
            kid: "k1".into(),
            alg: Some("ES256".into()),
            key: KeyMaterial::P256(kp.public_key().as_ref().to_vec()),
        };
        (kp, jwk)
    }

    fn sign(kp: &ring::signature::EcdsaKeyPair, header: &Value, claims: &Value) -> String {
        let h = URL_SAFE_NO_PAD.encode(header.to_string());
        let p = URL_SAFE_NO_PAD.encode(claims.to_string());
        let msg = format!("{h}.{p}");
        let sig = kp
            .sign(&ring::rand::SystemRandom::new(), msg.as_bytes())
            .unwrap();
        format!("{msg}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    }

    // An RS256 token from a throwaway 2048-bit key whose private half was
    // discarded after signing (only the public key is kept here).
    const RS256_JWKS: &str = include_str!("testdata/rs256-jwks.json");
    const RS256_TOKEN: &str = include_str!("testdata/rs256-token.txt");

    #[test]
    fn rs256_signature_verifies_and_tampering_fails() {
        let keys = parse_jwks(RS256_JWKS.as_bytes()).unwrap();
        let tok = RS256_TOKEN.trim();
        let claims = verify_signature(tok, &keys).unwrap();
        assert_eq!(claims["sub"], "rs256-test");
        // Flip one payload character.
        let mut parts: Vec<String> = tok.split('.').map(String::from).collect();
        let mut p = URL_SAFE_NO_PAD.decode(&parts[1]).unwrap();
        p[2] ^= 1;
        parts[1] = URL_SAFE_NO_PAD.encode(p);
        assert_eq!(
            verify_signature(&parts.join("."), &keys),
            Err(Reject::BadSignature)
        );
        // The same RSA key id presented as ES256 must not verify.
        let h = URL_SAFE_NO_PAD.encode(json!({"alg": "ES256", "kid": "rsa1"}).to_string());
        let forged = format!("{h}.{}.{}", parts[1], parts[2]);
        assert!(verify_signature(&forged, &keys).is_err());
    }

    #[test]
    fn only_rs256_and_es256_are_accepted() {
        let (kp, jwk) = es256_key();
        let keys = vec![jwk];
        let claims = json!({"sub": "x"});
        assert!(
            verify_signature(
                &sign(&kp, &json!({"alg":"ES256","kid":"k1"}), &claims),
                &keys
            )
            .is_ok()
        );
        for alg in ["none", "HS256", "RS384", "ES384", "PS256", "", "es256"] {
            let t = sign(&kp, &json!({"alg": alg, "kid": "k1"}), &claims);
            assert_eq!(
                verify_signature(&t, &keys),
                Err(Reject::Malformed("algorithm not allowed")),
                "{alg}"
            );
        }
        // alg none with an empty signature.
        let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#);
        let p = URL_SAFE_NO_PAD.encode(claims.to_string());
        assert!(verify_signature(&format!("{h}.{p}."), &keys).is_err());
        // A key whose declared alg differs is not used.
        let t = sign(&kp, &json!({"alg":"ES256","kid":"k1"}), &claims);
        let mut k = keys.clone();
        k[0].alg = Some("RS256".into());
        assert_eq!(verify_signature(&t, &k), Err(Reject::UnknownKey));
    }

    #[test]
    fn malformed_tokens_are_refused() {
        let (kp, jwk) = es256_key();
        let keys = vec![jwk];
        let good = sign(&kp, &json!({"alg":"ES256","kid":"k1"}), &json!({"sub":"x"}));
        assert!(verify_signature(&good, &keys).is_ok());
        let parts: Vec<&str> = good.split('.').collect();
        for bad in [
            String::new(),
            parts[..2].join("."),
            format!("{good}.x"),
            format!("{}=.{}.{}", parts[0], parts[1], parts[2]), // padding
            format!("{}.{}.{}+", parts[0], parts[1], parts[2]), // not URL-safe
            "a".repeat(MAX_ID_TOKEN + 1),
        ] {
            assert!(verify_signature(&bad, &keys).is_err(), "{bad:.40}");
        }
        let t = sign(&kp, &json!({"alg":"ES256","kid":"other"}), &json!({}));
        assert_eq!(verify_signature(&t, &keys), Err(Reject::UnknownKey));
        let t = sign(&kp, &json!({"alg":"ES256"}), &json!({}));
        assert_eq!(
            verify_signature(&t, &keys),
            Err(Reject::Malformed("no kid"))
        );
        let t = sign(
            &kp,
            &json!({"alg":"ES256","kid":"k1","crit":["x"]}),
            &json!({}),
        );
        assert_eq!(
            verify_signature(&t, &keys),
            Err(Reject::Malformed("crit header"))
        );
        // Signed by a different key with the same kid.
        let (other, _) = es256_key();
        let t = sign(&other, &json!({"alg":"ES256","kid":"k1"}), &json!({}));
        assert_eq!(verify_signature(&t, &keys), Err(Reject::BadSignature));
    }

    fn base_claims() -> Value {
        json!({
            "iss": "https://idp.example", "aud": "client", "sub": "123",
            "exp": 2_000, "iat": 1_000, "nonce": "n0nce",
            "email": "Alice@Example.com", "email_verified": true, "hd": "example.com",
        })
    }

    fn expected(now_s: i64) -> Expected<'static> {
        Expected {
            issuer: "https://idp.example",
            client_id: "client",
            nonce: "n0nce",
            allowed_domain: Some("example.com"),
            now_s,
        }
    }

    #[test]
    fn claims_are_checked() {
        let ok = check_claims(&base_claims(), &expected(1_000)).unwrap();
        assert_eq!(ok.email, "alice@example.com");
        assert_eq!(ok.sub, "123");
        let cases: Vec<(&str, Value, &str)> = vec![
            ("iss", json!("https://evil.example"), "iss"),
            ("iss", json!("https://idp.example/"), "iss"),
            ("aud", json!("other"), "aud"),
            ("aud", json!(["other"]), "aud"),
            ("aud", json!(["client", "other"]), "aud"), // no azp
            ("aud", json!(7), "aud"),
            ("azp", json!("other"), "azp"),
            ("exp", json!("2000"), "exp"),
            ("iat", json!(1_000 + SKEW_S + 1), "iat"),
            ("nbf", json!(1_000 + SKEW_S + 1), "nbf"),
            ("nbf", json!("0"), "nbf"),
            ("nonce", json!("other"), "nonce"),
            ("nonce", json!(""), "nonce"),
            ("sub", json!(""), "sub"),
            ("email", json!(""), "email"),
            ("email_verified", json!("true"), "email not verified"),
            ("email_verified", json!(false), "email not verified"),
            ("hd", json!("evil.com"), "hd"),
        ];
        for (k, v, why) in cases {
            let mut c = base_claims();
            c[k] = v.clone();
            assert_eq!(
                check_claims(&c, &expected(1_000)),
                Err(Reject::Claim(why)),
                "{k}={v}"
            );
        }
        for k in [
            "iss",
            "aud",
            "exp",
            "iat",
            "nonce",
            "sub",
            "email",
            "email_verified",
            "hd",
        ] {
            let mut c = base_claims();
            c.as_object_mut().unwrap().remove(k);
            assert!(check_claims(&c, &expected(1_000)).is_err(), "missing {k}");
        }
        // Age: issued too long ago, even though not yet expired.
        assert_eq!(
            check_claims(&base_claims(), &expected(2_000 + SKEW_S - 1)),
            Err(Reject::Claim("iat"))
        );
        let mut c = base_claims();
        c["exp"] = json!(1_100);
        assert!(check_claims(&c, &expected(1_100 + SKEW_S - 1)).is_ok());
        assert_eq!(
            check_claims(&c, &expected(1_100 + SKEW_S)),
            Err(Reject::Claim("expired"))
        );
        assert_eq!(
            check_claims(&base_claims(), &expected(1_000 + MAX_TOKEN_AGE_S + 1)),
            Err(Reject::Claim("iat"))
        );
        // Several audiences are fine when azp names us.
        let mut c = base_claims();
        c["aud"] = json!(["client", "other"]);
        c["azp"] = json!("client");
        assert!(check_claims(&c, &expected(1_000)).is_ok());
        // hd is only required when configured; case-insensitive.
        let mut c = base_claims();
        c.as_object_mut().unwrap().remove("hd");
        let mut e = expected(1_000);
        e.allowed_domain = None;
        assert!(check_claims(&c, &e).is_ok());
        let mut c = base_claims();
        c["hd"] = json!("EXAMPLE.com");
        assert!(check_claims(&c, &expected(1_000)).is_ok());
    }

    #[test]
    fn urls_must_be_https_or_loopback() {
        for ok in [
            "https://accounts.google.com",
            "http://127.0.0.1:9000/x",
            "http://localhost:1/",
            "http://[::1]:80/",
        ] {
            assert!(allowed_url(&Url::parse(ok).unwrap()), "{ok}");
        }
        for bad in [
            "http://accounts.google.com",
            "http://10.0.0.1/",
            "http://localhost.evil.com/",
            "https://user:pw@idp.example/",
            "https://idp.example/#frag",
            "ftp://idp.example/",
            "file:///etc/passwd",
        ] {
            assert!(!allowed_url(&Url::parse(bad).unwrap()), "{bad}");
        }
    }

    fn cfg() -> OidcConfig {
        OidcConfig {
            issuer: "https://idp.example".into(),
            client_id: "client".into(),
            client_secret_file: None,
            redirect_url: "https://samara.example/auth/callback".into(),
            allowed_domain: None,
            session_hours: 8,
            idle_minutes: 60,
        }
    }

    #[test]
    fn settings_are_validated() {
        assert!(Settings::new(&cfg(), "s".into()).is_ok());
        assert!(Settings::new(&cfg(), String::new()).is_err());
        let mut c = cfg();
        c.issuer = "http://idp.example".into();
        assert!(Settings::new(&c, "s".into()).is_err());
        let mut c = cfg();
        c.redirect_url = "https://samara.example/other".into();
        assert!(Settings::new(&c, "s".into()).is_err());
        let mut c = cfg();
        c.redirect_url = "http://samara.example/auth/callback".into();
        assert!(Settings::new(&c, "s".into()).is_err());
        let mut c = cfg();
        c.session_hours = 25;
        assert!(Settings::new(&c, "s".into()).is_err());
        let mut c = cfg();
        c.idle_minutes = 1;
        assert!(Settings::new(&c, "s".into()).is_err());
        // Google needs the Workspace domain pinned.
        for issuer in [GOOGLE_ISSUER, "https://accounts.google.com/"] {
            let mut c = cfg();
            c.issuer = issuer.into();
            c.allowed_domain = None;
            assert!(Settings::new(&c, "s".into()).is_err(), "{issuer}");
            c.allowed_domain = Some("example.com".into());
            assert!(Settings::new(&c, "s".into()).is_ok());
            c.allowed_domain = Some(String::new());
            assert!(Settings::new(&c, "s".into()).is_err());
        }
    }

    #[test]
    fn debug_never_shows_the_client_secret() {
        let s = Settings::new(&cfg(), "very-secret-value".into()).unwrap();
        let shown = format!("{s:?} {s:#?}");
        assert!(!shown.contains("very-secret-value"), "{shown}");
        assert!(shown.contains("<redacted>"));
    }

    #[cfg(unix)]
    #[test]
    fn secret_file_must_be_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("secret");
        std::fs::write(&f, "s3cret\n").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_secret_file(&f).is_err());
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_secret_file(&f).unwrap().trim(), "s3cret");
    }

    #[test]
    fn pkce_is_base64url_sha256_of_the_verifier() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K0uhbUJU1p1r_wW1gFWFOEjXk"),
            // Computed independently (Python hashlib + urlsafe_b64encode, no padding).
            "JHTHqEz-F0QziCAd3FXMA34M0PEEJSDCiSJQXA_uL6A"
        );
    }
}
