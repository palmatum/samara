// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Samara server library: agent coordination, configuration, alert intake.
//!
//! Two listeners, two security boundaries (docs/security/boundaries.md):
//! * agent listener — gRPC over mTLS (B1/B2)
//! * admin listener — REST, bearer-token authenticated, loopback-only (B4)

pub mod admin;
pub mod compliance;
pub mod grpc;
pub mod pki;
pub mod posture;
pub mod store;

use std::net::SocketAddr;
use std::path::PathBuf;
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
    pub admin_token_sha256: Vec<String>,
}

fn default_database() -> PathBuf {
    PathBuf::from("samara.db")
}

/// Validated runtime state shared by both listeners.
#[derive(Clone)]
pub struct App {
    pub store: Arc<store::Store>,
    pub pki: Arc<pki::Pki>,
    pub admin_token_hashes: Arc<Vec<[u8; 32]>>,
    pub agent_public_url: String,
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
        if hashes.is_empty() {
            bail!(
                "no admin_token_sha256 configured; generate one with `samara-server admin-token`"
            );
        }
        Ok(Self {
            store: Arc::new(store::Store::open(&cfg.database)?),
            pki: Arc::new(pki::Pki::load(&cfg.pki_dir)?),
            admin_token_hashes: Arc::new(hashes),
            agent_public_url: cfg.agent_public_url.clone(),
        })
    }
}

/// Bind both listeners per config and serve until one fails.
pub async fn serve(cfg: &Config) -> Result<()> {
    admin::check_bind(&cfg.admin_listen)?;
    let app = App::from_config(cfg)?;
    let agent = TcpListener::bind(cfg.agent_listen).await?;
    let admin = TcpListener::bind(cfg.admin_listen).await?;
    info!(agent = %cfg.agent_listen, admin = %cfg.admin_listen, root_pin = %app.pki.root_pin, "samara-server listening");
    serve_on(app, agent, admin).await
}

/// Serve on pre-bound listeners (used by `serve` and the e2e tests).
pub async fn serve_on(app: App, agent: TcpListener, admin: TcpListener) -> Result<()> {
    tokio::select! {
        r = serve_agents(app.clone(), agent) => r.context("agent listener"),
        r = axum::serve(admin, admin::router(app)) => r.context("admin listener"),
    }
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
}
