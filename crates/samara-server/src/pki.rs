// SPDX-License-Identifier: AGPL-3.0-or-later
//! Server-side PKI.
//!
//! Hierarchy (see docs/security-model.md):
//!
//! ```text
//! Root CA (offline, long-lived; its SHA-256 is pinned in enrollment URLs)
//!  └── Intermediate CA (online, rotatable)
//!       ├── server TLS leaf (serverAuth, short-lived, rotate freely)
//!       └── agent client certs (clientAuth, 30 days, auto-renewed)
//! ```
//!
//! Agents trust only the root, so the intermediate and server leaf can be
//! rotated at any time without touching endpoints. The server process never
//! needs the root private key; `init-pki` creates one for development only.

use std::path::Path;

use anyhow::{Context, Result, bail};
use rand::RngExt;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SerialNumber,
};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

pub const AGENT_CERT_LIFETIME: Duration = Duration::days(30);
const SERVER_CERT_LIFETIME: Duration = Duration::days(90);
const INTERMEDIATE_LIFETIME: Duration = Duration::days(365);
const ROOT_LIFETIME: Duration = Duration::days(365 * 15);
/// Backdate not_before to tolerate endpoint clock skew.
const CLOCK_SKEW: Duration = Duration::minutes(5);

const ROOT: &str = "root.pem";
const ROOT_KEY: &str = "root.key.pem";
const INTERMEDIATE: &str = "intermediate.pem";
const INTERMEDIATE_KEY: &str = "intermediate.key.pem";
const SERVER: &str = "server.pem";
const SERVER_KEY: &str = "server.key.pem";

pub struct Pki {
    pub root_pem: String,
    pub intermediate_pem: String,
    pub server_cert_pem: String,
    pub server_key_pem: String,
    /// `sha256:<hex>` of the root certificate DER, for enrollment URLs.
    pub root_pin: String,
    issuer: Issuer<'static, KeyPair>,
}

impl Pki {
    pub fn load(dir: &Path) -> Result<Self> {
        let read = |name: &str| {
            std::fs::read_to_string(dir.join(name))
                .with_context(|| format!("reading {}", dir.join(name).display()))
        };
        let root_pem = read(ROOT)?;
        let intermediate_pem = read(INTERMEDIATE)?;
        let intermediate_key = KeyPair::from_pem(&read(INTERMEDIATE_KEY)?)?;
        let issuer = Issuer::from_ca_cert_pem(&intermediate_pem, intermediate_key)?;
        if dir.join(ROOT_KEY).exists() {
            tracing::warn!(
                "root CA private key found in {} — fine for development, but in production keep it offline",
                dir.display()
            );
        }
        Ok(Self {
            root_pin: pin_of_pem(&root_pem)?,
            root_pem,
            intermediate_pem,
            server_cert_pem: read(SERVER)?,
            server_key_pem: read(SERVER_KEY)?,
            issuer,
        })
    }

    /// Server TLS chain: leaf, intermediate, root. The root is included so a
    /// bootstrapping agent can match it against its enrollment pin.
    pub fn server_chain_pem(&self) -> String {
        format!(
            "{}{}{}",
            self.server_cert_pem, self.intermediate_pem, self.root_pem
        )
    }

    /// Parse a CSR and verify its self-signature (proof of key possession).
    pub fn parse_csr(&self, csr_pem: &str) -> Result<CertificateSigningRequestParams> {
        Ok(CertificateSigningRequestParams::from_pem(csr_pem)?)
    }

    /// Issue an agent client certificate. Everything except the public key is
    /// decided here; nothing requested in the CSR is honoured.
    ///
    /// Returns `(cert_pem, serial_hex)`. Serials are random 127-bit values, so
    /// they are unique even if a key is reused.
    pub fn issue_agent_cert(
        &self,
        mut csr: CertificateSigningRequestParams,
        agent_id: &str,
    ) -> Result<(String, String)> {
        let now = OffsetDateTime::now_utc();
        let mut serial: [u8; 16] = rand::rng().random();
        serial[0] &= 0x7f; // positive DER INTEGER
        serial[0] |= 0x40; // fixed length, no leading-zero normalisation
        let mut params = CertificateParams::default();
        params.serial_number = Some(SerialNumber::from_slice(&serial));
        params.distinguished_name = dn(&format!("{}{agent_id}", samara_common::AGENT_CN_PREFIX));
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.not_before = now - CLOCK_SKEW;
        params.not_after = now + AGENT_CERT_LIFETIME;
        params.use_authority_key_identifier_extension = true;
        csr.params = params;
        Ok((csr.signed_by(&self.issuer)?.pem(), hex::encode(serial)))
    }
}

/// Create a development PKI: root, intermediate, and server leaf.
pub fn init_dev(dir: &Path, hostnames: &[String]) -> Result<String> {
    if dir.join(ROOT).exists() {
        bail!(
            "{} already contains a PKI; refusing to overwrite",
            dir.display()
        );
    }
    if hostnames.is_empty() {
        bail!("at least one --hostname is required (the name agents connect to)");
    }
    std::fs::create_dir_all(dir)?;
    let now = OffsetDateTime::now_utc();

    let root_key = KeyPair::generate()?;
    let mut root = ca_params("Samara Root CA", 1);
    root.not_before = now - CLOCK_SKEW;
    root.not_after = now + ROOT_LIFETIME;
    let root_cert = root.self_signed(&root_key)?;
    let root_issuer = Issuer::new(root, &root_key);

    let int_key = KeyPair::generate()?;
    let mut int = ca_params("Samara Intermediate CA", 0);
    int.not_before = now - CLOCK_SKEW;
    int.not_after = now + INTERMEDIATE_LIFETIME;
    int.use_authority_key_identifier_extension = true;
    let int_cert = int.signed_by(&int_key, &root_issuer)?;
    let int_issuer = Issuer::new(int, &int_key);

    let server_key = KeyPair::generate()?;
    let mut server = CertificateParams::new(hostnames.to_vec())?;
    server.distinguished_name = dn("Samara Server");
    server.is_ca = IsCa::ExplicitNoCa;
    server.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    server.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    server.not_before = now - CLOCK_SKEW;
    server.not_after = now + SERVER_CERT_LIFETIME;
    server.use_authority_key_identifier_extension = true;
    let server_cert = server.signed_by(&server_key, &int_issuer)?;

    write_secret(&dir.join(ROOT_KEY), &root_key.serialize_pem())?;
    write_secret(&dir.join(INTERMEDIATE_KEY), &int_key.serialize_pem())?;
    write_secret(&dir.join(SERVER_KEY), &server_key.serialize_pem())?;
    std::fs::write(dir.join(ROOT), root_cert.pem())?;
    std::fs::write(dir.join(INTERMEDIATE), int_cert.pem())?;
    std::fs::write(dir.join(SERVER), server_cert.pem())?;
    pin_of_pem(&root_cert.pem())
}

fn ca_params(cn: &str, path_len: u8) -> CertificateParams {
    let mut p = CertificateParams::default();
    p.distinguished_name = dn(cn);
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(path_len));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p
}

fn dn(cn: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, "Samara");
    dn.push(DnType::CommonName, cn);
    dn
}

fn pin_of_pem(pem: &str) -> Result<String> {
    let (_, parsed) =
        x509_parser::pem::parse_x509_pem(pem.as_bytes()).context("parsing root PEM")?;
    Ok(format!(
        "sha256:{}",
        hex::encode(Sha256::digest(&parsed.contents))
    ))
}

fn write_secret(path: &Path, contents: &str) -> Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .with_context(|| format!("creating {}", path.display()))?
        .write_all(contents.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issues_agent_cert_with_server_chosen_identity() {
        let dir = std::env::temp_dir().join(format!("samara-pki-{}", uuid::Uuid::new_v4()));
        let pin = init_dev(&dir, &["localhost".into()]).unwrap();
        assert!(pin.starts_with("sha256:") && pin.len() == 7 + 64);
        let pki = Pki::load(&dir).unwrap();

        // The CSR asks for a forged identity, a server SAN and serverAuth
        // EKU: all of it must be ignored.
        let key = KeyPair::generate().unwrap();
        let mut req = CertificateParams::new(vec!["samara.example.com".into()]).unwrap();
        req.distinguished_name = dn("samara-agent:someone-else");
        req.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let csr = req.serialize_request(&key).unwrap().pem().unwrap();

        let (pem, serial) = pki
            .issue_agent_cert(pki.parse_csr(&csr).unwrap(), "agent-1")
            .unwrap();
        let (_, again) = pki
            .issue_agent_cert(pki.parse_csr(&csr).unwrap(), "agent-1")
            .unwrap();
        assert_ne!(serial, again, "same key must still get unique serials");
        let (_, p) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
        let cert = p.parse_x509().unwrap();
        let cn = cert
            .subject()
            .iter_common_name()
            .next()
            .unwrap()
            .as_str()
            .unwrap();
        assert_eq!(cn, "samara-agent:agent-1");
        assert!(!cert.is_ca());
        assert_eq!(hex::encode(cert.raw_serial()), serial);
        assert!(
            cert.subject_alternative_name().unwrap().is_none(),
            "SAN must not be copied"
        );
        let eku = cert.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.client_auth && !eku.server_auth);
        let v = cert.validity();
        let lifetime = v.not_after.timestamp() - v.not_before.timestamp();
        assert!(lifetime <= (AGENT_CERT_LIFETIME + CLOCK_SKEW).whole_seconds());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
