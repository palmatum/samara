// SPDX-License-Identifier: AGPL-3.0-or-later
//! MITM-resistant TLS transport to the Samara server.
//!
//! Security properties (see docs/security-model.md):
//!
//! * **The OS trust store is never consulted.** A compromised or coerced
//!   public CA, a corporate TLS-inspection proxy, or a locally-installed rogue
//!   root cannot impersonate the server.
//! * **Bootstrap is pinned.** The enrollment URL carries the SHA-256 of the
//!   server's CA certificate. During enrollment the server chain must contain
//!   a CA certificate with exactly that hash, and must validate to it.
//! * **Post-enrollment is anchored.** The pinned CA is persisted and becomes
//!   the *sole* trust anchor for every later connection.
//! * TLS 1.3 only; the agent authenticates with its client certificate.

use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow, bail};
use hyper_util::rt::TokioIo;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use samara_proto::v1::agent_service_client::AgentServiceClient;
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tonic::transport::{Channel, Endpoint, Uri};

/// SHA-256 fingerprint of the server CA certificate (DER).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaPin(pub [u8; 32]);

impl CaPin {
    /// Parse `sha256:<64 hex chars>`.
    pub fn parse(s: &str) -> Result<Self> {
        let hex_part = s
            .strip_prefix("sha256:")
            .context("CA pin must look like sha256:<hex>")?;
        let bytes = hex::decode(hex_part).context("CA pin is not valid hex")?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow!("CA pin must be 32 bytes"))?;
        Ok(Self(arr))
    }

    pub fn of(cert: &CertificateDer<'_>) -> Self {
        Self(Sha256::digest(cert.as_ref()).into())
    }
}

/// Where the server lives and which name its certificate must present.
pub struct ServerTarget {
    /// `host:port`
    pub addr: String,
    pub server_name: String,
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn builder() -> Result<rustls::ConfigBuilder<ClientConfig, rustls::WantsVerifier>> {
    Ok(ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?)
}

/// Bootstrap connection used only for `Enroll`: no client cert, CA pinned.
/// Returns the verifier so the caller can persist the CA that matched.
pub async fn connect_pinned(
    target: &ServerTarget,
    pin: CaPin,
) -> Result<(AgentServiceClient<Channel>, Arc<PinnedCaVerifier>)> {
    let verifier = Arc::new(PinnedCaVerifier {
        pin,
        provider: provider(),
        matched: Mutex::new(None),
    });
    let config = builder()?
        .dangerous() // custom verifier: strictly *more* restrictive than webpki defaults
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    Ok((connect_with(target, config).await?, verifier))
}

/// Normal mTLS connection: the persisted CA is the only trust anchor.
pub async fn connect_anchored(
    target: &ServerTarget,
    ca_pem: &str,
    identity_pem: &str,
) -> Result<AgentServiceClient<Channel>> {
    let mut roots = RootCertStore::empty();
    for ca in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(ca.context("parsing CA PEM")?)?;
    }
    if roots.is_empty() {
        bail!("no CA certificate stored; re-enroll the agent");
    }
    let chain = CertificateDer::pem_slice_iter(identity_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .context("parsing agent certificate")?;
    let key =
        PrivateKeyDer::from_pem_slice(identity_pem.as_bytes()).context("parsing agent key")?;
    let config = builder()?
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)?;
    connect_with(target, config).await
}

async fn connect_with(
    target: &ServerTarget,
    mut config: ClientConfig,
) -> Result<AgentServiceClient<Channel>> {
    config.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(config));
    let server_name = ServerName::try_from(target.server_name.clone())?;
    let addr = target.addr.clone();

    // TLS is done here rather than by tonic so we control verification
    // fully. Tonic sees a plain `http://` endpoint over an encrypted stream.
    let dial = tower::service_fn(move |_: Uri| {
        let (connector, server_name, addr) = (connector.clone(), server_name.clone(), addr.clone());
        async move {
            let tcp = TcpStream::connect(&addr).await?;
            let tls = connector.connect(server_name, tcp).await?;
            Ok::<_, std::io::Error>(TokioIo::new(tls))
        }
    });
    let channel = Endpoint::from_shared(format!("http://{}", target.addr))?
        .connect_with_connector(dial)
        .await
        .with_context(|| format!("connecting to {}", target.addr))?;
    Ok(AgentServiceClient::new(channel))
}

/// Accepts a server chain only if it contains a CA certificate whose SHA-256
/// equals the pin, *and* the chain fully validates (name, expiry, signatures)
/// with that certificate as the sole trust anchor.
#[derive(Debug)]
pub struct PinnedCaVerifier {
    pin: CaPin,
    provider: Arc<CryptoProvider>,
    matched: Mutex<Option<CertificateDer<'static>>>,
}

impl PinnedCaVerifier {
    /// The CA certificate that satisfied the pin, after a successful handshake.
    pub fn matched_ca(&self) -> Option<CertificateDer<'static>> {
        self.matched.lock().ok()?.clone()
    }
}

impl ServerCertVerifier for PinnedCaVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // Only chain certificates are eligible: pinning the leaf is refused.
        let ca = intermediates
            .iter()
            .find(|c| CaPin::of(c) == self.pin)
            .ok_or_else(|| {
                rustls::Error::General("server CA does not match enrollment pin".into())
            })?;
        let mut roots = RootCertStore::empty();
        roots.add(ca.clone().into_owned())?;
        let inner =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
                .build()
                .map_err(|e| rustls::Error::General(e.to_string()))?;
        let others: Vec<_> = intermediates.iter().filter(|c| *c != ca).cloned().collect();
        let verified =
            inner.verify_server_cert(end_entity, &others, server_name, ocsp_response, now)?;
        if let Ok(mut m) = self.matched.lock() {
            *m = Some(ca.clone().into_owned());
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not permitted".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pins() {
        let hex64 = "ab".repeat(32);
        assert_eq!(
            CaPin::parse(&format!("sha256:{hex64}")).unwrap().0,
            [0xab; 32]
        );
        assert!(CaPin::parse(&hex64).is_err());
        assert!(CaPin::parse("sha256:abcd").is_err());
        assert!(CaPin::parse(&format!("sha256:{}", "zz".repeat(32))).is_err());
    }
}
