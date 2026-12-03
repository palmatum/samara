// SPDX-License-Identifier: AGPL-3.0-or-later
//! Minimal outbound HTTPS client, shared by single sign-on (talking to the
//! identity provider) and alert notifications (posting to configured
//! destinations). One request per connection, no redirects, no proxies,
//! no cookies, bounded time and response size. TLS is verified against
//! Mozilla's roots, or against one configured CA.
//!
//! Only URLs from the server's own config are fetched (the operator's
//! choice, never an admin API caller's), and only `https`, or plain `http`
//! to a loopback host for local testing.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use url::{Host, Url};

/// Largest response body read; the rest is refused.
pub const MAX_RESPONSE: usize = 256 * 1024;

/// `https`, or `http` to a loopback host (local testing only). No
/// credentials or fragment in the URL.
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

pub struct HttpClient {
    tls: tokio_rustls::TlsConnector,
}

impl Default for HttpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpClient {
    /// Verifies servers against Mozilla's roots.
    pub fn new() -> Self {
        Self::with_roots(rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        })
    }

    /// Verifies servers against the CA certificates in `pem` only (for a
    /// destination behind a private CA).
    pub fn with_ca_file(pem: &Path) -> Result<Self> {
        use rustls::pki_types::CertificateDer;
        use rustls::pki_types::pem::PemObject;
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(pem)
            .with_context(|| format!("reading {}", pem.display()))?
        {
            roots
                .add(cert.with_context(|| format!("parsing {}", pem.display()))?)
                .with_context(|| format!("{}: invalid CA certificate", pem.display()))?;
        }
        ensure!(!roots.is_empty(), "{}: no certificates", pem.display());
        Ok(Self::with_roots(roots))
    }

    fn with_roots(roots: rustls::RootCertStore) -> Self {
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

    /// Send one request; returns the status and (bounded) body. Redirects
    /// are returned as-is, never followed.
    pub async fn send(
        &self,
        method: hyper::Method,
        url: &Url,
        headers: &[(&str, &str)],
        body: Option<(&'static str, Bytes)>,
        timeout: Duration,
    ) -> Result<(hyper::StatusCode, Bytes)> {
        ensure!(allowed_url(url), "refusing to fetch {url}");
        tokio::time::timeout(timeout, self.send_inner(method, url, headers, body))
            .await
            .map_err(|_| anyhow!("{}: timed out", url.origin().ascii_serialization()))?
            .with_context(|| format!("fetching {}", url.origin().ascii_serialization()))
    }

    async fn send_inner(
        &self,
        method: hyper::Method,
        url: &Url,
        headers: &[(&str, &str)],
        body: Option<(&'static str, Bytes)>,
    ) -> Result<(hyper::StatusCode, Bytes)> {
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
            .header(hyper::header::USER_AGENT, "samara-server");
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let bytes = match body {
            Some((content_type, b)) => {
                req = req.header(hyper::header::CONTENT_TYPE, content_type);
                b
            }
            None => Bytes::new(),
        };
        let req = req.body(Full::new(bytes))?;
        if url.scheme() == "https" {
            let name = rustls::pki_types::ServerName::try_from(addr_host.to_string())?;
            let tls = self.tls.connect(name, tcp).await?;
            exchange(tls, req).await
        } else {
            exchange(tcp, req).await
        }
    }
}

async fn exchange<S>(io: S, req: hyper::Request<Full<Bytes>>) -> Result<(hyper::StatusCode, Bytes)>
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
    Ok((status, body))
}
