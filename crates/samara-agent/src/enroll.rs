// SPDX-License-Identifier: AGPL-3.0-or-later
//! First-time setup from a deployment enrollment URL.
//!
//! Admins generate an enrollment URL on the backend, scoped to one
//! organization, and pass it to the installer:
//!
//! ```text
//! samara-agent enroll 'https://agents.example.com:8443/enroll/<token>?ca=sha256:<hex>'
//! ```
//!
//! The URL is only parsed locally; it is never fetched. `ca` pins the root CA
//! so even the very first connection cannot be intercepted. The agent creates
//! its key pair locally and sends only a CSR: the key never leaves the host.

use anyhow::{Context, Result, bail};
use samara_proto::v1::EnrollRequest;
use url::Url;

use crate::state::{self, Enrollment, Store};
use crate::transport::{self, CaPin, ServerTarget};

#[derive(Debug, PartialEq, Eq)]
pub struct EnrollmentUrl {
    pub addr: String,
    pub server_name: String,
    pub token: String,
    pub pin: CaPin,
}

pub fn parse_url(raw: &str) -> Result<EnrollmentUrl> {
    let url = Url::parse(raw).context("invalid enrollment URL")?;
    if url.scheme() != "https" {
        bail!("enrollment URL must use https");
    }
    // `addr` keeps an IPv6 address's brackets (for connecting); the name
    // checked against the certificate is the bare address.
    let host = url
        .host_str()
        .context("enrollment URL has no host")?
        .to_string();
    let server_name = match url.host() {
        Some(url::Host::Ipv6(a)) => a.to_string(),
        _ => host.clone(),
    };
    let mut segments = url.path_segments().context("enrollment URL has no path")?;
    let (Some("enroll"), Some(token), None) = (segments.next(), segments.next(), segments.next())
    else {
        bail!("expected https://<host>[:port]/enroll/<token>?ca=sha256:<hex>");
    };
    if token.is_empty() {
        bail!("enrollment token is empty");
    }
    let pin = url
        .query_pairs()
        .find(|(k, _)| k == "ca")
        .context("enrollment URL is missing the ca=sha256:<hex> pin")?
        .1;
    Ok(EnrollmentUrl {
        addr: format!("{host}:{}", url.port().unwrap_or(443)),
        server_name,
        token: token.to_string(),
        pin: CaPin::parse(&pin)?,
    })
}

pub async fn enroll(store: &Store, raw_url: &str) -> Result<()> {
    if let Some(existing) = store.enrollment()? {
        bail!(
            "already enrolled as {} in organization \"{}\"; uninstall to re-enroll",
            existing.agent_id,
            existing.organization_name
        );
    }
    let target_url = parse_url(raw_url)?;
    store.ensure_dir()?;

    let (key, csr) = crate::identity::new_key_and_csr()?;
    let target = ServerTarget {
        addr: target_url.addr.clone(),
        server_name: target_url.server_name.clone(),
    };
    let (mut client, verifier) = transport::connect_pinned(&target, target_url.pin).await?;
    let resp = client
        .enroll(EnrollRequest {
            enrollment_token: target_url.token,
            csr_pem: csr,
            host: Some(crate::host_info()),
        })
        .await
        .context("enrollment rejected")?
        .into_inner();
    let org = resp.organization.unwrap_or_default();
    let root = verifier
        .matched_ca()
        .context("TLS handshake completed without matching the CA pin")?;

    store.write_secret(
        state::IDENTITY_FILE,
        &format!("{}{}{}", resp.client_cert_pem, resp.chain_pem, key),
    )?;
    store.write_file(state::CA_FILE, &pem_encode_cert(root.as_ref()))?;
    store.save_enrollment(&Enrollment {
        agent_id: resp.agent_id.clone(),
        organization_id: org.id,
        organization_name: org.name.clone(),
        server_addr: target.addr,
        server_name: target.server_name,
        enrolled_at_ms: samara_common::now_ms(),
    })?;
    println!(
        "Enrolled as {} in organization \"{}\"",
        samara_common::display_safe(&resp.agent_id, 64),
        samara_common::display_safe(&org.name, 100)
    );
    Ok(())
}

fn pem_encode_cert(der: &[u8]) -> String {
    let cfg = pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF);
    pem::encode_config(&pem::Pem::new("CERTIFICATE", der), cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_enrollment_urls() {
        let pin = "ab".repeat(32);
        let u = parse_url(&format!(
            "https://agents.example.com:8443/enroll/tok123?ca=sha256:{pin}"
        ))
        .unwrap();
        assert_eq!(u.addr, "agents.example.com:8443");
        assert_eq!(u.server_name, "agents.example.com");
        assert_eq!(u.token, "tok123");
        assert_eq!(u.pin.0, [0xab; 32]);
        assert_eq!(
            parse_url(&format!("https://h/enroll/t?ca=sha256:{pin}"))
                .unwrap()
                .addr,
            "h:443"
        );
        let v6 = parse_url(&format!("https://[fd00::5]:8443/enroll/t?ca=sha256:{pin}")).unwrap();
        assert_eq!(v6.addr, "[fd00::5]:8443");
        assert_eq!(v6.server_name, "fd00::5");
        rustls::pki_types::ServerName::try_from(v6.server_name).expect("a name rustls accepts");
        // No pin -> refuse: first contact must not be trust-on-first-use.
        assert!(parse_url("https://agents.example.com/enroll/tok").is_err());
        assert!(parse_url(&format!("http://h/enroll/t?ca=sha256:{pin}")).is_err());
        assert!(parse_url(&format!("https://h/enroll/?ca=sha256:{pin}")).is_err());
    }

    #[test]
    fn pem_roundtrip() {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["x".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let ours = pem_encode_cert(cert.der());
        // We always write LF; rcgen uses the platform line ending (CRLF on
        // Windows), so compare line by line.
        assert!(!ours.contains('\r'));
        assert!(ours.lines().eq(cert.pem().trim().lines()), "{ours}");
    }
}
