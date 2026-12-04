// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Samara server library: agent coordination, configuration, alert intake.
//!
//! Two listeners, two security boundaries (docs/security/boundaries.md):
//! * agent listener — gRPC over mTLS (B1/B2)
//! * admin listener — REST + web console; bearer token or SSO session, with
//!   per-org roles; TLS required off loopback (B4)

pub mod admin;
pub mod auth;
pub mod baselines;
pub mod browser;
pub mod compliance;
pub mod detect;
pub mod dlp;
pub mod grpc;
pub mod http;
pub mod notify;
pub mod oidc;
pub mod pki;
pub mod posture;
pub mod signin;
pub mod store;
pub mod winacl;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use tokio::net::TcpListener;
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tracing::info;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub agent_listen: SocketAddr,
    pub admin_listen: SocketAddr,
    /// Base URL agents use, embedded into enrollment URLs.
    pub agent_public_url: String,
    pub pki_dir: PathBuf,
    /// SQLite database holding all server state (boundary B10). Created
    /// with mode 0600 if missing; refused if other users could modify it.
    #[serde(default = "default_database")]
    pub database: PathBuf,
    /// Hex SHA-256 hashes of admin tokens (see `samara-server admin-token`).
    /// Break-glass and automation access; may be empty when SSO is set up.
    #[serde(default)]
    pub admin_token_sha256: Vec<String>,
    /// TLS for the admin listener. Required unless it binds to loopback.
    pub admin_tls: Option<AdminTlsConfig>,
    /// Single sign-on for admins.
    pub oidc: Option<oidc::OidcConfig>,
    /// Who may sign in with SSO, and with what role.
    #[serde(default)]
    pub admins: Vec<auth::AdminEntry>,
    /// Where alerts are sent as they open and resolve (boundary B11).
    #[serde(default)]
    pub notify: Vec<notify::DestinationConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminTlsConfig {
    /// PEM certificate chain, leaf first.
    pub cert: PathBuf,
    /// PEM private key (mode 0600 on Unix).
    pub key: PathBuf,
}

fn default_database() -> PathBuf {
    PathBuf::from("samara.db")
}

/// Validated runtime state shared by both listeners.
#[derive(Clone)]
pub struct App {
    pub store: Arc<store::Store>,
    pub pki: Arc<pki::Pki>,
    pub auth: Arc<auth::Auth>,
    /// Set when the admin listener serves HTTPS.
    pub admin_tls: Option<Arc<rustls::ServerConfig>>,
    pub agent_public_url: String,
    /// Alert notification destinations, from the config file only.
    pub notify: Arc<Vec<notify::Destination>>,
}

impl App {
    pub fn from_config(cfg: &Config) -> Result<Self> {
        if !cfg.agent_public_url.starts_with("https://") {
            bail!("agent_public_url must be https://");
        }
        let hashes = cfg
            .admin_token_sha256
            .iter()
            .map(|h| {
                let bytes = hex::decode(h).context("admin_token_sha256 entries must be hex")?;
                <[u8; 32]>::try_from(bytes)
                    .map_err(|_| anyhow::anyhow!("admin_token_sha256 entries must be 32 bytes"))
            })
            .collect::<Result<Vec<_>>>()?;
        let oidc = cfg
            .oidc
            .as_ref()
            .map(oidc::Settings::from_config)
            .transpose()?;
        let auth = auth::Auth::new(hashes, &cfg.admins, oidc)?;
        let admin_tls = cfg
            .admin_tls
            .as_ref()
            .map(|t| load_admin_tls(&t.cert, &t.key))
            .transpose()?;
        let notify = Arc::new(notify::destinations(&cfg.notify)?);
        let pki = pki::Pki::load(&cfg.pki_dir)?;
        let public = url::Url::parse(&cfg.agent_public_url).context("agent_public_url")?;
        let host = public.host().context("agent_public_url has no host")?;
        if !pki.server_covers(&host)? {
            bail!(
                "agent_public_url host {host} is not in the server certificate, so agents would \
                 refuse to connect. Add it with `samara-server reissue-server-cert --hostname {host}` \
                 (repeat --hostname for each name agents already use)"
            );
        }
        Ok(Self {
            store: Arc::new(store::Store::open(&cfg.database)?),
            pki: Arc::new(pki),
            auth: Arc::new(auth),
            admin_tls,
            agent_public_url: cfg.agent_public_url.clone(),
            notify,
        })
    }
}

/// Check an agent address an admin entered and return it normalized
/// (`https://host[:port]`). It must be plain https with no user, path,
/// query or fragment, and its host must be in the server certificate:
/// agents check the name, so any other address can't enroll anything.
pub fn normalize_agent_url(raw: &str, pki: &pki::Pki) -> std::result::Result<String, String> {
    let raw = raw.trim();
    if raw.len() > 255 {
        return Err("agent address is too long".into());
    }
    let u = url::Url::parse(raw).map_err(|e| format!("not a valid URL: {e}"))?;
    if u.scheme() != "https" {
        return Err("agent address must start with https://".into());
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("agent address can't include a user name or password".into());
    }
    if u.path() != "/" || u.query().is_some() || u.fragment().is_some() {
        return Err("agent address must be just https://host or https://host:port".into());
    }
    let host = u.host().ok_or("agent address needs a host")?;
    // One spelling per host: the stored address is what agents compare.
    if matches!(host, url::Host::Domain(d) if d.ends_with('.')) {
        return Err("agent address can't end in a dot".into());
    }
    if !pki.server_covers(&host).map_err(|e| e.to_string())? {
        return Err(format!(
            "{host} is not in the server certificate, so agents would refuse it. \
             Use one of its names, or reissue it with reissue-server-cert"
        ));
    }
    Ok(u.origin().ascii_serialization())
}

/// TLS settings for the admin listener from a PEM chain and key.
pub fn load_admin_tls(cert: &Path, key: &Path) -> Result<Arc<rustls::ServerConfig>> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m =
            std::fs::metadata(key).with_context(|| format!("admin_tls.key {}", key.display()))?;
        if m.mode() & 0o077 != 0 {
            bail!(
                "admin_tls.key {} must not be accessible by group or others (chmod 600)",
                key.display()
            );
        }
    }
    let chain = CertificateDer::pem_file_iter(cert)
        .with_context(|| format!("admin_tls.cert {}", cert.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("admin_tls.cert {}", cert.display()))?;
    if chain.is_empty() {
        bail!("admin_tls.cert {} has no certificates", cert.display());
    }
    let key = PrivateKeyDer::from_pem_file(key)
        .with_context(|| format!("admin_tls.key {}", key.display()))?;
    admin_tls_config(chain, key)
}

pub fn admin_tls_config(
    chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Result<Arc<rustls::ServerConfig>> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
    .with_no_client_auth()
    .with_single_cert(chain, key)
    .context("admin TLS certificate and key don't match")?;
    // HTTP/1.1 only: the console needs nothing more, and the connection
    // limits in admin::serve_tls are written for it.
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Bind both listeners per config and serve until one fails.
pub async fn serve(cfg: &Config) -> Result<()> {
    admin::check_bind(&cfg.admin_listen, cfg.admin_tls.is_some())?;
    let app = App::from_config(cfg)?;
    let agent = TcpListener::bind(cfg.agent_listen).await?;
    let admin = TcpListener::bind(cfg.admin_listen).await?;
    info!(agent = %cfg.agent_listen, admin = %cfg.admin_listen, root_pin = %app.pki.root_pin, "samara-server listening");
    serve_on(app, agent, admin).await
}

/// Serve on pre-bound listeners (used by `serve` and the e2e tests).
pub async fn serve_on(app: App, agent: TcpListener, admin: TcpListener) -> Result<()> {
    // Stopped when this future is dropped or returns.
    let _workers = notify::spawn(app.store.clone(), app.notify.clone());
    tokio::select! {
        r = serve_agents(app.clone(), agent) => r.context("agent listener"),
        r = serve_admin(app, admin) => r.context("admin listener"),
    }
}

async fn serve_admin(app: App, listener: TcpListener) -> Result<()> {
    let Some(tls) = app.admin_tls.clone() else {
        return Ok(axum::serve(listener, admin::router(app)).await?);
    };
    admin::serve_tls(
        listener,
        tls,
        admin::router(app),
        admin::ConnLimits::default(),
    )
    .await
}

async fn serve_agents(app: App, listener: TcpListener) -> Result<()> {
    // Client certs are optional at the TLS layer only so that `Enroll` works;
    // every other RPC rejects calls without a verified agent certificate.
    let tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(
            app.pki.server_chain_pem(),
            &app.pki.server_key_pem,
        ))
        .client_ca_root(Certificate::from_pem(&app.pki.root_pem))
        .client_auth_optional(true);
    let api = grpc::AgentApi {
        store: app.store,
        pki: app.pki,
    };
    Server::builder()
        .tls_config(tls)?
        .add_service(samara_proto::v1::agent_service_server::AgentServiceServer::new(api))
        .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_database_is_where_state_lives() {
        let tmp = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let pki_dir = tmp.path().join("pki");
        pki::init_dev(&pki_dir, &["localhost".into()]).unwrap();
        let cfg: Config = toml::from_str(&format!(
            "agent_listen = \"127.0.0.1:0\"\nadmin_listen = \"127.0.0.1:0\"\n\
             agent_public_url = \"https://localhost:8443\"\npki_dir = {:?}\n\
             database = {:?}\nadmin_token_sha256 = [\"{}\"]\n",
            pki_dir,
            tmp.path().join("state.db"),
            hex::encode(store::token_hash("t")),
        ))
        .unwrap();
        let org = App::from_config(&cfg)
            .unwrap()
            .store
            .create_org("Kept".into())
            .unwrap();
        assert!(tmp.path().join("state.db").exists());
        let again = App::from_config(&cfg).unwrap();
        assert_eq!(again.store.org(&org.id).unwrap().unwrap().name, "Kept");
    }

    #[test]
    fn agent_addresses_are_checked_and_normalized() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("pki");
        // A name the certificate covers that is too long as an address.
        let long = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(60),
        ]
        .join(".");
        pki::init_dev(&dir, &["agents.example.com".into(), long.clone()]).unwrap();
        let pki = pki::Pki::load(&dir).unwrap();
        assert!(
            pki.server_covers(&url::Host::Domain(long.as_str()))
                .unwrap()
        );
        assert!(
            normalize_agent_url(&format!("https://{long}"), &pki)
                .unwrap_err()
                .contains("too long")
        );
        assert_eq!(
            normalize_agent_url(" HTTPS://Agents.Example.COM:443/ ", &pki).unwrap(),
            "https://agents.example.com"
        );
        assert_eq!(
            normalize_agent_url("https://agents.example.com:8443", &pki).unwrap(),
            "https://agents.example.com:8443"
        );
        for bad in [
            "https://agents.example.com.",
            "https://agents.example.com.:8443",
            "http://agents.example.com",
            "https://x@agents.example.com",
            "https://agents.example.com/p",
            "https://agents.example.com/?q",
            "https://agents.example.com/#f",
            "https://other.example.com",
        ] {
            assert!(normalize_agent_url(bad, &pki).is_err(), "{bad}");
        }
    }

    #[test]
    fn agent_url_must_be_covered_by_the_server_certificate() {
        let tmp = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let pki_dir = tmp.path().join("pki");
        pki::init_dev(&pki_dir, &["agents.example.com".into(), "10.0.0.5".into()]).unwrap();
        let cfg = |url: &str| -> Config {
            toml::from_str(&format!(
                "agent_listen = \"127.0.0.1:0\"\nadmin_listen = \"127.0.0.1:0\"\n\
                 agent_public_url = {url:?}\npki_dir = {:?}\n\
                 database = {:?}\nadmin_token_sha256 = [\"{}\"]\n",
                pki_dir,
                tmp.path().join("state.db"),
                hex::encode(store::token_hash("t")),
            ))
            .unwrap()
        };
        for ok in [
            "https://agents.example.com:8443",
            "https://AGENTS.example.com.",
            "https://10.0.0.5:8443",
        ] {
            App::from_config(&cfg(ok)).unwrap_or_else(|e| panic!("{ok}: {e:#}"));
        }
        for bad in [
            "https://console.example.com:8443",
            "https://10.0.0.6:8443",
            "https://example.com",
        ] {
            let e = App::from_config(&cfg(bad)).err().expect(bad);
            assert!(
                format!("{e:#}").contains("reissue-server-cert"),
                "{bad}: {e:#}"
            );
        }
        // Reissuing for the new name fixes it, keeping the old ones on request.
        pki::reissue_server(
            &pki_dir,
            &["console.example.com".into(), "10.0.0.5".into()],
            &["agents.example.com".into()],
        )
        .unwrap();
        App::from_config(&cfg("https://console.example.com:8443")).unwrap();
        App::from_config(&cfg("https://10.0.0.5:8443")).unwrap();
        assert!(App::from_config(&cfg("https://agents.example.com:8443")).is_err());
    }
}
