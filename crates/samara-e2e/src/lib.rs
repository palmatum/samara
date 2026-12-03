// SPDX-License-Identifier: AGPL-3.0-or-later
//! Test harness: real Samara servers and agents, in-process, on loopback.
//!
//! Every boundary in docs/security/boundaries.md must have tests here that
//! attempt to cross it illegitimately and assert that they fail.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use samara_agent::state::{self, Store as AgentStore};
use samara_agent::transport::{self, ServerTarget};
use samara_proto::v1::agent_service_client::AgentServiceClient;
use samara_server::{App, pki, store};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tonic::transport::Channel;

pub const ADMIN_TOKEN: &str = "test-admin-token-0123456789abcdef";
pub const HOST: &str = "localhost";

/// A running server with its own independent PKI.
pub struct Server {
    pub app: App,
    pub agent_addr: SocketAddr,
    pub admin_addr: SocketAddr,
    pub pki_dir: PathBuf,
    /// On-disk database, for servers started with [`Server::start_persistent`].
    pub db: Option<PathBuf>,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
    _tmp: TempDir,
}

impl Server {
    /// A server with an in-memory store.
    pub async fn start() -> Self {
        Self::launch(TempDir::new().unwrap(), false).await
    }

    /// A server whose store is a database file, so it can be restarted.
    pub async fn start_persistent() -> Self {
        Self::launch(TempDir::new().unwrap(), true).await
    }

    /// Stop the server and start it again on the same PKI and database,
    /// on new ports.
    pub async fn restart(self) -> Self {
        assert!(self.db.is_some(), "restart needs start_persistent");
        self.task.abort();
        let _ = self.task.await;
        let tmp = self._tmp;
        drop(self.app);
        Self::launch(tmp, true).await
    }

    async fn launch(tmp: TempDir, persistent: bool) -> Self {
        let pki_dir = tmp.path().join("pki");
        if !pki_dir.exists() {
            pki::init_dev(&pki_dir, &[HOST.to_string()]).unwrap();
        }
        let db = persistent.then(|| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700))
                    .unwrap();
            }
            tmp.path().join("samara.db")
        });
        let store = match &db {
            Some(path) => store::Store::open(path).unwrap(),
            None => store::Store::default(),
        };
        let agent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let admin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let agent_addr = agent.local_addr().unwrap();
        let admin_addr = admin.local_addr().unwrap();
        let app = App {
            store: Arc::new(store),
            pki: Arc::new(pki::Pki::load(&pki_dir).unwrap()),
            admin_token_hashes: Arc::new(vec![store::token_hash(ADMIN_TOKEN)]),
            agent_public_url: format!("https://{HOST}:{}", agent_addr.port()),
        };
        let task = tokio::spawn(samara_server::serve_on(app.clone(), agent, admin));
        Server {
            app,
            agent_addr,
            admin_addr,
            pki_dir,
            db,
            task,
            _tmp: tmp,
        }
    }

    pub fn target(&self) -> ServerTarget {
        ServerTarget {
            addr: format!("{HOST}:{}", self.agent_addr.port()),
            server_name: HOST.into(),
        }
    }

    pub fn pin(&self) -> &str {
        &self.app.pki.root_pin
    }

    /// Create an org and an enrollment URL for it.
    pub fn org_with_token(&self, name: &str, max_uses: Option<u32>) -> (store::Org, String) {
        let org = self.app.store.create_org(name.into()).unwrap();
        let url = self.enrollment_url(&org.id, max_uses);
        (org, url)
    }

    pub fn enrollment_url(&self, org_id: &str, max_uses: Option<u32>) -> String {
        let (_, token) = self
            .app
            .store
            .create_token(org_id, samara_common::now_ms() + 3_600_000, max_uses)
            .unwrap()
            .unwrap();
        format!(
            "{}/enroll/{token}?ca={}",
            self.app.agent_public_url,
            self.pin()
        )
    }
}

/// An agent with its own data directory.
pub struct Agent {
    pub store: AgentStore,
    _tmp: TempDir,
}

impl Agent {
    pub fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        Agent {
            store: AgentStore::new(tmp.path().join("data")),
            _tmp: tmp,
        }
    }

    pub async fn enroll(&self, url: &str) -> anyhow::Result<()> {
        samara_agent::enroll::enroll(&self.store, url).await
    }

    pub fn agent_id(&self) -> String {
        self.store.enrollment().unwrap().unwrap().agent_id
    }

    pub fn roots(&self) -> String {
        self.store.read_file(state::CA_FILE).unwrap()
    }

    pub fn identity(&self) -> String {
        self.store.read_file(state::IDENTITY_FILE).unwrap()
    }

    /// Connect to `target` with this agent's stored roots and identity.
    pub async fn connect(
        &self,
        target: &ServerTarget,
    ) -> anyhow::Result<AgentServiceClient<Channel>> {
        transport::connect_anchored(target, &self.roots(), &self.identity()).await
    }
}

impl Default for Agent {
    fn default() -> Self {
        Self::new()
    }
}

/// Subject CN of the first certificate in a PEM blob.
pub fn cert_cn(pem: &str) -> String {
    let (_, p) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
    let cert = p.parse_x509().unwrap();
    cert.subject()
        .iter_common_name()
        .next()
        .unwrap()
        .as_str()
        .unwrap()
        .to_string()
}

/// Call the admin API router in-process. Returns status and JSON body
/// (`Null` if the body is not JSON).
pub async fn admin_call(
    server: &Server,
    method: &str,
    uri: &str,
    auth: Option<&str>,
    body: Option<serde_json::Value>,
) -> (axum::http::StatusCode, serde_json::Value) {
    use axum::body::Body;
    use axum::http::{Request, header};
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(a) = auth {
        req = req.header(header::AUTHORIZATION, a);
    }
    let body = match body {
        Some(b) => {
            req = req.header(header::CONTENT_TYPE, "application/json");
            Body::from(b.to_string())
        }
        None => Body::empty(),
    };
    let resp = samara_server::admin::router(server.app.clone())
        .oneshot(req.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}
