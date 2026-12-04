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
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PublicKeyData,
    SerialNumber,
};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use x509_parser::extensions::GeneralName;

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
        let server_cert_pem = read(SERVER)?;
        let server_key_pem = read(SERVER_KEY)?;
        let (_, p) = x509_parser::pem::parse_x509_pem(server_cert_pem.as_bytes())
            .context("parsing server certificate")?;
        let spki = p
            .parse_x509()
            .context("parsing server certificate")?
            .public_key()
            .raw
            .to_vec();
        if spki != KeyPair::from_pem(&server_key_pem)?.subject_public_key_info() {
            bail!("{SERVER_KEY} does not match {SERVER} in {}", dir.display());
        }
        Ok(Self {
            root_pin: pin_of_pem(&root_pem)?,
            root_pem,
            intermediate_pem,
            server_cert_pem,
            server_key_pem,
            issuer,
        })
    }

    /// Whether the server certificate is valid for `host`, the host part of
    /// a URL agents connect to. Agents check the name against the
    /// enrollment URL, so a URL the certificate doesn't cover can't work.
    pub fn server_covers(&self, host: &url::Host<&str>) -> Result<bool> {
        let (_, p) = x509_parser::pem::parse_x509_pem(self.server_cert_pem.as_bytes())
            .context("parsing server certificate")?;
        let cert = p.parse_x509().context("parsing server certificate")?;
        let Some(san) = cert.subject_alternative_name()? else {
            return Ok(false);
        };
        Ok(san.value.general_names.iter().any(|n| match (n, host) {
            (GeneralName::DNSName(name), url::Host::Domain(d)) => dns_matches(name, d),
            (GeneralName::IPAddress(ip), url::Host::Ipv4(a)) => *ip == a.octets(),
            (GeneralName::IPAddress(ip), url::Host::Ipv6(a)) => *ip == a.octets(),
            _ => false,
        }))
    }

    /// The names in the server certificate, for display.
    pub fn server_names(&self) -> Result<Vec<String>> {
        names_in(&self.server_cert_pem)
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
/// Names for the server certificate must be ones agents can match: an IP
/// address or a DNS name, not absolute (trailing dot), wildcard only as a
/// whole leftmost label.
fn check_hostnames(hostnames: &[String]) -> Result<()> {
    if hostnames.is_empty() {
        bail!("at least one --hostname is required (the names agents connect to)");
    }
    for h in hostnames {
        if h.parse::<std::net::IpAddr>().is_ok() {
            continue;
        }
        let bare = h.strip_prefix("*.").unwrap_or(h);
        let ok = !bare.is_empty()
            && bare.split('.').all(|l| {
                !l.is_empty()
                    && l.len() <= 63
                    && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && !l.starts_with('-')
                    && !l.ends_with('-')
            });
        if !ok {
            bail!(
                "{h:?} is not a host name agents can match (no trailing dot; letters, digits and hyphens; wildcard only as *.name)"
            );
        }
    }
    Ok(())
}

pub fn init_dev(dir: &Path, hostnames: &[String]) -> Result<String> {
    if dir.join(ROOT).exists() {
        bail!(
            "{} already contains a PKI; refusing to overwrite",
            dir.display()
        );
    }
    check_hostnames(hostnames)?;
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

/// Replace the server TLS leaf with a new key and certificate for
/// `hostnames`, signed by the existing intermediate. The root, and so the
/// enrollment pin and every enrolled agent, is unchanged; the server picks
/// the new certificate up when restarted.
///
/// Returns the new certificate's expiry.
/// Enrolled agents keep the name they enrolled with, so a name the current
/// certificate has and the new one lacks is refused unless listed in
/// `drop`.
pub fn reissue_server(dir: &Path, hostnames: &[String], drop: &[String]) -> Result<OffsetDateTime> {
    check_hostnames(hostnames)?;
    let read = |name: &str| {
        std::fs::read_to_string(dir.join(name))
            .with_context(|| format!("reading {}", dir.join(name).display()))
    };
    let root_pem = read(ROOT)?;
    let int_pem = read(INTERMEDIATE)?;
    let int_key = KeyPair::from_pem(&read(INTERMEDIATE_KEY)?)?;
    let now = OffsetDateTime::now_utc();

    // The intermediate must be the one the pinned root signed, current, and
    // hold the key we have: otherwise the leaf would be one agents reject.
    let (_, root_p) = x509_parser::pem::parse_x509_pem(root_pem.as_bytes())?;
    let root = root_p.parse_x509()?;
    let (_, int_p) = x509_parser::pem::parse_x509_pem(int_pem.as_bytes())?;
    let int = int_p.parse_x509()?;
    int.verify_signature(Some(root.public_key()))
        .map_err(|e| anyhow::anyhow!("{INTERMEDIATE} is not signed by {ROOT}: {e}"))?;
    if int.public_key().raw != int_key.subject_public_key_info().as_slice() {
        bail!("{INTERMEDIATE_KEY} does not match {INTERMEDIATE}");
    }
    let int_until = int.validity().not_after.to_datetime();
    if !int.validity().is_valid() {
        bail!("{INTERMEDIATE} is not currently valid (expires {int_until})");
    }
    let not_after = (now + SERVER_CERT_LIFETIME).min(int_until);
    if not_after - now < Duration::days(7) {
        bail!(
            "{INTERMEDIATE} expires {int_until}; rotate it before reissuing the server certificate"
        );
    }
    let issuer = Issuer::from_ca_cert_pem(&int_pem, int_key)?;

    // A missing or unreadable old certificate has no names to keep.
    if let Ok(old) = read(SERVER) {
        let keep = |n: &str| {
            hostnames.iter().chain(drop).any(|h| {
                h.eq_ignore_ascii_case(n)
                    || matches!((h.parse::<std::net::IpAddr>(), n.parse::<std::net::IpAddr>()), (Ok(a), Ok(b)) if a == b)
            })
        };
        let lost: Vec<String> = names_in(&old)?.into_iter().filter(|n| !keep(n)).collect();
        if !lost.is_empty() {
            bail!(
                "the current certificate also covers {}: agents enrolled with those names would be cut off. \
                 Add them with --hostname, or confirm with --drop-name for each",
                lost.join(", ")
            );
        }
    }

    let key = KeyPair::generate()?;
    let mut server = CertificateParams::new(hostnames.to_vec())?;
    server.distinguished_name = dn("Samara Server");
    server.is_ca = IsCa::ExplicitNoCa;
    server.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    server.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    server.not_before = now - CLOCK_SKEW;
    server.not_after = not_after;
    server.use_authority_key_identifier_extension = true;
    let cert = server.signed_by(&key, &issuer)?;

    // Write both beside the old files, then rename over them: a crash
    // leaves either the old pair or the new key with the old certificate,
    // which the server refuses to load rather than serving a mismatch.
    let (key_new, cert_new) = (
        dir.join(format!("{SERVER_KEY}.new")),
        dir.join(format!("{SERVER}.new")),
    );
    for p in [&key_new, &cert_new] {
        match std::fs::remove_file(p) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
    }
    write_secret(&key_new, &key.serialize_pem())?;
    write_secret(&cert_new, &cert.pem())?;
    std::fs::rename(&key_new, dir.join(SERVER_KEY))?;
    std::fs::rename(&cert_new, dir.join(SERVER))?;
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    Ok(not_after)
}

/// The DNS names and IP addresses in a certificate's SAN.
fn names_in(cert_pem: &str) -> Result<Vec<String>> {
    let (_, p) =
        x509_parser::pem::parse_x509_pem(cert_pem.as_bytes()).context("parsing certificate")?;
    let cert = p.parse_x509().context("parsing certificate")?;
    let Some(san) = cert.subject_alternative_name()? else {
        return Ok(vec![]);
    };
    Ok(san
        .value
        .general_names
        .iter()
        .filter_map(|n| match n {
            GeneralName::DNSName(d) => Some(d.to_string()),
            GeneralName::IPAddress(b) => match b.len() {
                4 => Some(std::net::Ipv4Addr::from(<[u8; 4]>::try_from(*b).ok()?).to_string()),
                16 => Some(std::net::Ipv6Addr::from(<[u8; 16]>::try_from(*b).ok()?).to_string()),
                _ => None,
            },
            _ => None,
        })
        .collect())
}

/// RFC 6125 matching: case-insensitive, and a wildcard only as the whole
/// leftmost label, standing for exactly one label.
fn dns_matches(pattern: &str, host: &str) -> bool {
    // Only the host may be absolute: a certificate name ending in a dot
    // (which agents reject) is left as is, so it never matches.
    let (pattern, host) = (
        pattern.to_ascii_lowercase(),
        host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase(),
    );
    match pattern.strip_prefix("*.") {
        Some(rest) => host
            .split_once('.')
            .is_some_and(|(label, h)| !label.is_empty() && h == rest && rest.contains('.')),
        None => !pattern.contains('*') && pattern == host,
    }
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
    let mut f = opts
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    f.write_all(contents.as_bytes())?;
    f.sync_all()?;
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

    fn tmp_pki(names: &[&str]) -> (tempfile::TempDir, std::path::PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("pki");
        let names: Vec<String> = names.iter().map(|s| s.to_string()).collect();
        init_dev(&dir, &names).unwrap();
        (tmp, dir)
    }

    fn covers(pki: &Pki, host: &str) -> bool {
        let url = url::Url::parse(&format!("https://{host}/")).unwrap();
        pki.server_covers(&url.host().unwrap()).unwrap()
    }

    #[test]
    fn reissue_keeps_the_root_and_changes_the_leaf() {
        let (_tmp, dir) = tmp_pki(&["10.1.2.3"]);
        let before = Pki::load(&dir).unwrap();
        let until =
            reissue_server(&dir, &["agents.example.com".into(), "10.1.2.3".into()], &[]).unwrap();
        let after = Pki::load(&dir).unwrap();
        // Same root and intermediate, so every pin and enrolled agent still works.
        assert_eq!(before.root_pin, after.root_pin);
        assert_eq!(before.root_pem, after.root_pem);
        assert_eq!(before.intermediate_pem, after.intermediate_pem);
        assert_ne!(before.server_key_pem, after.server_key_pem, "new key");
        assert!(covers(&after, "agents.example.com") && covers(&after, "10.1.2.3"));
        assert!(!covers(&before, "agents.example.com"));
        // The leaf chains to the pinned root through the intermediate.
        let parse = |pem: &str| {
            let (_, p) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
            p.contents
        };
        let (leaf, int) = (
            parse(&after.server_cert_pem),
            parse(&after.intermediate_pem),
        );
        let (_, leaf) = x509_parser::parse_x509_certificate(&leaf).unwrap();
        let (_, int) = x509_parser::parse_x509_certificate(&int).unwrap();
        leaf.verify_signature(Some(int.public_key())).unwrap();
        let eku = leaf.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.server_auth && !eku.client_auth && !leaf.is_ca());
        assert!(until <= OffsetDateTime::now_utc() + SERVER_CERT_LIFETIME);
        assert!(!dir.join("server.pem.new").exists() && !dir.join("server.key.pem.new").exists());
        // The server can still issue agent certificates.
        let key = KeyPair::generate().unwrap();
        let csr = CertificateParams::default()
            .serialize_request(&key)
            .unwrap()
            .pem()
            .unwrap();
        after
            .issue_agent_cert(after.parse_csr(&csr).unwrap(), "a")
            .unwrap();
    }

    #[test]
    fn reissue_refuses_a_broken_pki() {
        let (_tmp, dir) = tmp_pki(&["localhost"]);
        let (_other_tmp, other) = tmp_pki(&["localhost"]);
        let original = std::fs::read(dir.join(SERVER)).unwrap();
        assert!(reissue_server(&dir, &[], &[]).is_err(), "no names");
        // An intermediate the pinned root didn't sign: agents would reject the leaf.
        std::fs::copy(other.join(ROOT), dir.join(ROOT)).unwrap();
        let e = reissue_server(&dir, &["localhost".into()], &[]).unwrap_err();
        assert!(e.to_string().contains("is not signed by"), "{e:#}");
        // The pinned root restored, but the intermediate key swapped.
        let (_t3, third) = tmp_pki(&["localhost"]);
        std::fs::copy(third.join(ROOT), dir.join(ROOT)).unwrap();
        std::fs::copy(third.join(INTERMEDIATE), dir.join(INTERMEDIATE)).unwrap();
        let e = reissue_server(&dir, &["localhost".into()], &[]).unwrap_err();
        assert!(e.to_string().contains("does not match"), "{e:#}");
        assert_eq!(
            std::fs::read(dir.join(SERVER)).unwrap(),
            original,
            "nothing written"
        );
    }

    #[test]
    fn reissue_refuses_to_drop_names_unless_told() {
        let (_tmp, dir) = tmp_pki(&["Agents.Example.com", "10.1.2.3", "::1"]);
        let original = std::fs::read(dir.join(SERVER)).unwrap();
        let e = reissue_server(&dir, &["new.example.com".into()], &[]).unwrap_err();
        let msg = e.to_string();
        assert!(
            msg.contains("Agents.Example.com") && msg.contains("10.1.2.3") && msg.contains("::1"),
            "{msg}"
        );
        assert_eq!(
            std::fs::read(dir.join(SERVER)).unwrap(),
            original,
            "nothing written"
        );
        // Kept names match regardless of case or how an address is written.
        reissue_server(
            &dir,
            &[
                "agents.example.COM".into(),
                "10.1.2.3".into(),
                "0:0::1".into(),
            ],
            &[],
        )
        .unwrap();
        // Or dropped on purpose.
        reissue_server(
            &dir,
            &["new.example.com".into()],
            &["agents.example.com".into(), "10.1.2.3".into(), "::1".into()],
        )
        .unwrap();
        let pki = Pki::load(&dir).unwrap();
        assert_eq!(
            pki.root_pin,
            pin_of_pem(&std::fs::read_to_string(dir.join(ROOT)).unwrap()).unwrap()
        );
        assert!(covers(&pki, "new.example.com") && !covers(&pki, "agents.example.com"));
    }

    #[test]
    fn names_agents_cannot_match_are_refused() {
        for bad in [
            "agents.example.com.",
            "a b.example.com",
            "*",
            "a.*.example.com",
            "*a.example.com",
            "-a.example.com",
            "a..example.com",
            "",
            "ex_ample.com",
        ] {
            assert!(check_hostnames(&[bad.into()]).is_err(), "{bad:?}");
        }
        for ok in [
            "localhost",
            "agents.example.com",
            "*.example.com",
            "10.0.0.1",
            "::1",
            "fd00::5",
            "UPPER.example.com",
        ] {
            check_hostnames(&[ok.into()]).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        let (_tmp, dir) = tmp_pki(&["localhost"]);
        assert!(
            reissue_server(&dir, &["agents.example.com.".into()], &["localhost".into()]).is_err()
        );
        // A certificate name ending in a dot never matches (webpki refuses it).
        assert!(!dns_matches("agents.example.com.", "agents.example.com"));
        assert!(!dns_matches("agents.example.com.", "agents.example.com."));
    }

    #[test]
    fn reissue_refuses_an_intermediate_about_to_expire() {
        let (_tmp, dir) = tmp_pki(&["localhost"]);
        let root_key =
            KeyPair::from_pem(&std::fs::read_to_string(dir.join(ROOT_KEY)).unwrap()).unwrap();
        let root =
            Issuer::from_ca_cert_pem(&std::fs::read_to_string(dir.join(ROOT)).unwrap(), root_key)
                .unwrap();
        let now = OffsetDateTime::now_utc();
        for (days, want) in [(3, "rotate it"), (-1, "not currently valid")] {
            let key = KeyPair::generate().unwrap();
            let mut int = ca_params("Samara Intermediate CA", 0);
            int.not_before = now - Duration::days(30);
            int.not_after = now + Duration::days(days);
            let cert = int.signed_by(&key, &root).unwrap();
            std::fs::write(dir.join(INTERMEDIATE), cert.pem()).unwrap();
            std::fs::write(dir.join(INTERMEDIATE_KEY), key.serialize_pem()).unwrap();
            let e = reissue_server(&dir, &["localhost".into()], &[]).unwrap_err();
            assert!(e.to_string().contains(want), "{days}: {e:#}");
        }
    }

    #[test]
    fn load_refuses_a_key_that_is_not_the_certificates() {
        let (_tmp, dir) = tmp_pki(&["localhost"]);
        let (_other_tmp, other) = tmp_pki(&["localhost"]);
        std::fs::copy(other.join(SERVER_KEY), dir.join(SERVER_KEY)).unwrap();
        let e = Pki::load(&dir).err().unwrap();
        assert!(e.to_string().contains("does not match"), "{e:#}");
    }

    #[test]
    fn server_names_match_like_agents_check_them() {
        let (_tmp, dir) = tmp_pki(&[
            "agents.example.com",
            "*.wild.example.com",
            "10.1.2.3",
            "::1",
            // Upper case in the certificate: agents match it anyway.
            "MiXeD.example.com",
        ]);
        let pki = Pki::load(&dir).unwrap();
        for ok in [
            "agents.example.com",
            "AGENTS.Example.COM",
            "agents.example.com.",
            "a.wild.example.com",
            "10.1.2.3",
            "[::1]",
            "mixed.example.com",
        ] {
            assert!(covers(&pki, ok), "{ok}");
        }
        for bad in [
            "example.com",
            "x.agents.example.com",
            "wild.example.com",
            "a.b.wild.example.com",
            "10.1.2.4",
            "[::2]",
            "agents.example.co",
        ] {
            assert!(!covers(&pki, bad), "{bad}");
        }
        assert!(
            !dns_matches("*.com", "example.com"),
            "no wildcard over a public suffix-like label"
        );
        assert!(
            !dns_matches("a*.example.com", "ab.example.com"),
            "partial wildcards refused"
        );
    }
}
