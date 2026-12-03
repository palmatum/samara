// SPDX-License-Identifier: AGPL-3.0-or-later
//! Test harness: real Samara servers and agents, in-process, on loopback.
//!
//! Every boundary in docs/security/boundaries.md must have tests here that
//! attempt to cross it illegitimately and assert that they fail.

pub mod idp;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use samara_agent::state::{self, Store as AgentStore};
use samara_agent::transport::{self, ServerTarget};
use samara_proto::v1::agent_service_client::AgentServiceClient;
use samara_server::auth::{AdminEntry, Auth};
use samara_server::{App, oidc, pki, store};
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
    /// The mock identity provider, for servers started with [`Server::start_sso`].
    pub idp: Option<idp::Idp>,
    opts: Options,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
    _tmp: TempDir,
}

/// How to start a test server.
#[derive(Clone, Default)]
pub struct Options {
    pub persistent: bool,
    /// SSO admins (enables the mock identity provider).
    pub admins: Vec<AdminEntry>,
    /// Admin listener TLS.
    pub admin_tls: Option<Arc<rustls::ServerConfig>>,
    /// Alert notification destinations (`[[notify]]`).
    pub notify: Vec<samara_server::notify::DestinationConfig>,
}

/// The admin redirect URI registered with the mock provider. The in-process
/// router doesn't care which host it is reached at.
pub const REDIRECT_URI: &str = "http://localhost/auth/callback";

impl Server {
    /// A server with an in-memory store.
    pub async fn start() -> Self {
        Self::start_with(Options::default()).await
    }

    /// A server whose store is a database file, so it can be restarted.
    pub async fn start_persistent() -> Self {
        Self::start_with(Options {
            persistent: true,
            ..Default::default()
        })
        .await
    }

    /// A server with SSO through a mock identity provider.
    pub async fn start_sso(admins: Vec<AdminEntry>) -> Self {
        Self::start_with(Options {
            admins,
            ..Default::default()
        })
        .await
    }

    pub async fn start_with(opts: Options) -> Self {
        Self::launch(TempDir::new().unwrap(), opts).await
    }

    /// Stop the server and start it again on the same PKI and database,
    /// on new ports.
    pub async fn restart(self) -> Self {
        let opts = self.opts.clone();
        self.restart_with(opts).await
    }

    /// [`Server::restart`] with different options (the database is kept).
    pub async fn restart_with(self, opts: Options) -> Self {
        assert!(self.db.is_some(), "restart needs a persistent server");
        assert!(opts.persistent, "restart_with must keep `persistent`");
        self.task.abort();
        let _ = self.task.await;
        let tmp = self._tmp;
        drop(self.app);
        Self::launch(tmp, opts).await
    }

    async fn launch(tmp: TempDir, opts: Options) -> Self {
        let persistent = opts.persistent;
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
        let (idp, settings) = if opts.admins.is_empty() {
            (None, None)
        } else {
            let idp = idp::Idp::start(REDIRECT_URI).await;
            let cfg = oidc::OidcConfig {
                issuer: idp.issuer.clone(),
                client_id: idp::CLIENT_ID.into(),
                client_secret_file: None,
                redirect_url: REDIRECT_URI.into(),
                allowed_domain: Some(idp::DOMAIN.into()),
                session_hours: 8,
                idle_minutes: 60,
            };
            let settings = oidc::Settings::new(&cfg, idp::CLIENT_SECRET.into()).unwrap();
            (Some(idp), Some(settings))
        };
        let auth = Auth::new(vec![store::token_hash(ADMIN_TOKEN)], &opts.admins, settings).unwrap();
        let app = App {
            store: Arc::new(store),
            pki: Arc::new(pki::Pki::load(&pki_dir).unwrap()),
            auth: Arc::new(auth),
            admin_tls: opts.admin_tls.clone(),
            agent_public_url: format!("https://{HOST}:{}", agent_addr.port()),
            notify: Arc::new(samara_server::notify::destinations(&opts.notify).unwrap()),
        };
        let task = tokio::spawn(samara_server::serve_on(app.clone(), agent, admin));
        Server {
            app,
            agent_addr,
            admin_addr,
            pki_dir,
            db,
            idp,
            opts,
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

/// A minimal browser for the in-process admin router: keeps cookies set by
/// the server (respecting `Max-Age=0`), sends them back, and can follow the
/// SSO round trip through the mock provider.
#[derive(Default, Clone)]
pub struct Browser {
    pub cookies: std::collections::BTreeMap<String, String>,
}

pub struct Page {
    pub status: axum::http::StatusCode,
    pub headers: axum::http::HeaderMap,
    pub body: String,
}

impl Page {
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or(serde_json::Value::Null)
    }

    pub fn location(&self) -> String {
        self.headers[axum::http::header::LOCATION]
            .to_str()
            .unwrap()
            .to_string()
    }

    pub fn set_cookies(&self) -> Vec<String> {
        self.headers
            .get_all(axum::http::header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect()
    }
}

impl Browser {
    /// Send a request with this browser's cookies and extra headers.
    pub async fn send(
        &mut self,
        server: &Server,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: Option<serde_json::Value>,
    ) -> Page {
        use axum::body::Body;
        use axum::http::{Request, header};
        use http_body_util::BodyExt;
        use tower::ServiceExt;
        let mut req = Request::builder().method(method).uri(uri);
        if !self.cookies.is_empty() {
            let c: Vec<String> = self
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            req = req.header(header::COOKIE, c.join("; "));
        }
        for (k, v) in headers {
            req = req.header(*k, *v);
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
        let (parts, body) = resp.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        let page = Page {
            status: parts.status,
            headers: parts.headers,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        };
        for c in page.set_cookies() {
            let first = c.split(';').next().unwrap();
            let (k, v) = first.split_once('=').unwrap();
            if c.contains("Max-Age=0") {
                self.cookies.remove(k);
            } else {
                self.cookies.insert(k.to_string(), v.to_string());
            }
        }
        page
    }

    pub async fn get(&mut self, server: &Server, uri: &str) -> Page {
        self.send(server, "GET", uri, &[], None).await
    }

    /// Start sign-in and pass through the provider. Returns the callback
    /// path (with code and state) the provider redirected back to.
    pub async fn to_provider_and_back(&mut self, server: &Server) -> Result<String, String> {
        let start = self.get(server, "/auth/login").await;
        assert_eq!(
            start.status,
            axum::http::StatusCode::SEE_OTHER,
            "{}",
            start.body
        );
        let back = server.idp.as_ref().unwrap().authorize(&start.location())?;
        Ok(back.strip_prefix("http://localhost").unwrap().to_string())
    }

    /// The whole sign-in. Returns the callback page.
    pub async fn sign_in(&mut self, server: &Server) -> Page {
        let cb = self.to_provider_and_back(server).await.unwrap();
        self.get(server, &cb).await
    }

    /// The CSRF token of the current session.
    pub async fn csrf(&mut self, server: &Server) -> String {
        let s = self.get(server, "/auth/session").await.json();
        s["csrf"].as_str().unwrap().to_string()
    }
}
