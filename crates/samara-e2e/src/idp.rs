// SPDX-License-Identifier: AGPL-3.0-or-later
//! A mock OpenID Connect provider on loopback, for the SSO tests (B4).
//!
//! It implements discovery, JWKS, the authorization endpoint (as a direct
//! call: the "browser" is the test) and the token endpoint, and it checks
//! what a real provider checks: client id and secret, registered redirect
//! URI, single-use codes and PKCE. Tests can make it misbehave in specific
//! ways ([`Tamper`]) to prove the server refuses the result.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::extract::{Form, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

pub const CLIENT_ID: &str = "samara-test-client";
pub const CLIENT_SECRET: &str = "samara-test-client-secret";
pub const DOMAIN: &str = "example.com";

/// Who signs in next, as the provider would assert it.
#[derive(Clone, Debug)]
pub struct User {
    pub email: String,
    pub email_verified: bool,
    pub hd: Option<String>,
}

impl User {
    pub fn new(email: &str) -> Self {
        Self {
            email: email.into(),
            email_verified: true,
            hd: Some(DOMAIN.into()),
        }
    }
}

/// Ways to make the next ID token wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tamper {
    None,
    WrongIssuer,
    WrongAudience,
    Expired,
    WrongNonce,
    NoNonce,
    /// Signed by a key that is not in the JWKS, under the published kid.
    ForeignKey,
    /// Signed by a key that is not in the JWKS, under an unknown kid.
    UnknownKid,
    /// `alg: none`, no signature.
    AlgNone,
    /// Payload changed after signing.
    Modified,
    /// HS256 with the client secret as the HMAC key (key confusion).
    Hs256WithSecret,
}

struct Code {
    redirect_uri: String,
    challenge: String,
    nonce: String,
    user: User,
}

struct Inner {
    key: EcdsaKeyPair,
    other: EcdsaKeyPair,
    user: User,
    tamper: Tamper,
    codes: HashMap<String, Code>,
    /// Token requests refused, and why (for assertions).
    refused: Vec<String>,
    /// Whether discovery claims a different issuer.
    lie_about_issuer: bool,
    /// Discovery requests served.
    discovery_hits: usize,
}

#[derive(Clone)]
pub struct Idp {
    pub issuer: String,
    pub redirect_uri: String,
    inner: Arc<Mutex<Inner>>,
}

fn keypair() -> EcdsaKeyPair {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap()
}

fn b64(b: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

fn random() -> String {
    let rng = ring::rand::SystemRandom::new();
    let mut b = [0u8; 24];
    ring::rand::SecureRandom::fill(&rng, &mut b).unwrap();
    b64(b)
}

impl Idp {
    /// Start the provider. `redirect_uri` is the one client registration.
    pub async fn start(redirect_uri: &str) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let idp = Idp {
            issuer: format!("http://127.0.0.1:{}", addr.port()),
            redirect_uri: redirect_uri.into(),
            inner: Arc::new(Mutex::new(Inner {
                key: keypair(),
                other: keypair(),
                user: User::new("owner@example.com"),
                tamper: Tamper::None,
                codes: HashMap::new(),
                refused: Vec::new(),
                lie_about_issuer: false,
                discovery_hits: 0,
            })),
        };
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/token", post(token))
            .with_state(idp.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        idp
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap()
    }

    pub fn sign_in_as(&self, user: User) {
        self.lock().user = user;
    }

    pub fn tamper(&self, t: Tamper) {
        self.lock().tamper = t;
    }

    pub fn lie_about_issuer(&self) {
        self.lock().lie_about_issuer = true;
    }

    pub fn discovery_hits(&self) -> usize {
        self.lock().discovery_hits
    }

    pub fn refused(&self) -> Vec<String> {
        self.lock().refused.clone()
    }

    /// The authorization endpoint, as the browser would hit it: checks the
    /// request and returns the redirect back to the client (code + state).
    pub fn authorize(&self, url: &str) -> Result<String, String> {
        let u = Url::parse(url).map_err(|e| e.to_string())?;
        if !url.starts_with(&format!("{}/authorize?", self.issuer)) {
            return Err(format!("not our authorization endpoint: {url}"));
        }
        let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
        let get = |k: &str| q.get(k).cloned().ok_or(format!("missing {k}"));
        if get("response_type")? != "code" {
            return Err("response_type".into());
        }
        if get("client_id")? != CLIENT_ID {
            return Err("client_id".into());
        }
        if get("redirect_uri")? != self.redirect_uri {
            return Err("redirect_uri not registered".into());
        }
        if get("code_challenge_method")? != "S256" {
            return Err("PKCE S256 required".into());
        }
        let scope = get("scope")?;
        if !scope.split(' ').any(|s| s == "openid") {
            return Err("scope".into());
        }
        let code = random();
        let user = self.lock().user.clone();
        self.lock().codes.insert(
            code.clone(),
            Code {
                redirect_uri: self.redirect_uri.clone(),
                challenge: get("code_challenge")?,
                nonce: get("nonce")?,
                user,
            },
        );
        let mut back = Url::parse(&self.redirect_uri).unwrap();
        back.query_pairs_mut()
            .append_pair("code", &code)
            .append_pair("state", &get("state")?);
        Ok(back.to_string())
    }

    fn id_token(&self, c: &Code) -> String {
        let g = self.lock();
        let now = samara_common::now_ms() / 1000;
        let mut claims = json!({
            "iss": self.issuer, "aud": CLIENT_ID, "azp": CLIENT_ID,
            "sub": format!("sub-{}", c.user.email), "email": c.user.email,
            "email_verified": c.user.email_verified, "nonce": c.nonce,
            "iat": now, "exp": now + 300,
        });
        if let Some(hd) = &c.user.hd {
            claims["hd"] = json!(hd);
        }
        let mut header = json!({"alg": "ES256", "kid": "k1", "typ": "JWT"});
        let mut key = &g.key;
        match g.tamper {
            Tamper::None | Tamper::Modified | Tamper::AlgNone | Tamper::Hs256WithSecret => {}
            Tamper::WrongIssuer => claims["iss"] = json!("https://evil.example"),
            Tamper::WrongAudience => claims["aud"] = json!("someone-else"),
            Tamper::Expired => {
                claims["iat"] = json!(now - 400);
                claims["exp"] = json!(now - 100);
            }
            Tamper::WrongNonce => claims["nonce"] = json!("not-the-nonce"),
            Tamper::NoNonce => {
                claims.as_object_mut().unwrap().remove("nonce");
            }
            Tamper::ForeignKey => key = &g.other,
            Tamper::UnknownKid => {
                key = &g.other;
                header["kid"] = json!("k2");
            }
        }
        match g.tamper {
            Tamper::AlgNone => {
                let h = b64(json!({"alg": "none"}).to_string());
                return format!("{h}.{}.", b64(claims.to_string()));
            }
            Tamper::Hs256WithSecret => {
                let h = b64(json!({"alg": "HS256", "kid": "k1"}).to_string());
                let msg = format!("{h}.{}", b64(claims.to_string()));
                let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, CLIENT_SECRET.as_bytes());
                let tag = ring::hmac::sign(&k, msg.as_bytes());
                return format!("{msg}.{}", b64(tag.as_ref()));
            }
            _ => {}
        }
        let msg = format!("{}.{}", b64(header.to_string()), b64(claims.to_string()));
        let sig = key
            .sign(&ring::rand::SystemRandom::new(), msg.as_bytes())
            .unwrap();
        let mut tok = format!("{msg}.{}", b64(sig.as_ref()));
        if g.tamper == Tamper::Modified {
            // Escalate to the owner, whose token would otherwise be valid,
            // so only the signature can stop it.
            let mut c = claims.clone();
            c["email"] = json!("owner@example.com");
            c["sub"] = json!("sub-owner@example.com");
            assert_ne!(c, claims, "sign in as someone else to test Modified");
            let parts: Vec<&str> = tok.split('.').collect();
            tok = format!("{}.{}.{}", parts[0], b64(c.to_string()), parts[2]);
        }
        tok
    }
}

async fn discovery(State(idp): State<Idp>) -> Json<Value> {
    idp.lock().discovery_hits += 1;
    let issuer = if idp.lock().lie_about_issuer {
        "https://accounts.example".to_string()
    } else {
        idp.issuer.clone()
    };
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{}/authorize", idp.issuer),
        "token_endpoint": format!("{}/token", idp.issuer),
        "jwks_uri": format!("{}/jwks", idp.issuer),
    }))
}

async fn jwks(State(idp): State<Idp>) -> Json<Value> {
    let g = idp.lock();
    let p = g.key.public_key().as_ref();
    Json(json!({"keys": [{
        "kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256", "use": "sig",
        "x": b64(&p[1..33]), "y": b64(&p[33..65]),
    }]}))
}

async fn token(State(idp): State<Idp>, Form(f): Form<HashMap<String, String>>) -> Response {
    let refuse = |why: &str| {
        idp.lock().refused.push(why.to_string());
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        )
            .into_response()
    };
    let get = |k: &str| f.get(k).map(String::as_str).unwrap_or("");
    if get("grant_type") != "authorization_code" {
        return refuse("grant_type");
    }
    if get("client_id") != CLIENT_ID || get("client_secret") != CLIENT_SECRET {
        return refuse("client authentication");
    }
    let Some(code) = idp.lock().codes.remove(get("code")) else {
        return refuse("unknown or reused code");
    };
    if get("redirect_uri") != code.redirect_uri {
        return refuse("redirect_uri");
    }
    if b64(Sha256::digest(get("code_verifier").as_bytes())) != code.challenge {
        return refuse("PKCE verifier");
    }
    let id_token = idp.id_token(&code);
    Json(json!({"id_token": id_token, "access_token": "unused", "token_type": "Bearer"}))
        .into_response()
}
