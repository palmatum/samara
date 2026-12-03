// SPDX-License-Identifier: AGPL-3.0-or-later
//! Agent key/certificate lifecycle.
//!
//! Agent certificates are short-lived. The service renews automatically once
//! less than a third of the lifetime remains, generating a *fresh* key pair
//! each time, over its existing mTLS channel: no re-enrollment and no admin
//! involvement. See docs/security-model.md for root/intermediate rotation.

use anyhow::{Context, Result};
use rcgen::{CertificateParams, KeyPair};
use x509_parser::pem::parse_x509_pem;

/// Generate a new key pair and a CSR for it. Returns `(key_pem, csr_pem)`.
/// The server ignores the CSR subject: identity is assigned server-side.
pub fn new_key_and_csr() -> Result<(String, String)> {
    let key = KeyPair::generate()?;
    let csr = CertificateParams::new(Vec::<String>::new())?.serialize_request(&key)?;
    Ok((key.serialize_pem(), csr.pem()?))
}

/// Validity window of the first certificate in a PEM blob, in Unix ms.
pub fn validity_ms(cert_pem: &str) -> Result<(i64, i64)> {
    let (_, pem) = parse_x509_pem(cert_pem.as_bytes()).context("parsing certificate PEM")?;
    let cert = pem.parse_x509().context("parsing certificate")?;
    let v = cert.validity();
    Ok((
        v.not_before.timestamp() * 1000,
        v.not_after.timestamp() * 1000,
    ))
}

/// True once less than a third of the certificate lifetime remains.
pub fn needs_renewal(not_before_ms: i64, not_after_ms: i64, now_ms: i64) -> bool {
    let lifetime = (not_after_ms - not_before_ms).max(0);
    now_ms >= not_after_ms - lifetime / 3
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_threshold() {
        // 30-day cert renews from day 20.
        let day = 86_400_000;
        assert!(!needs_renewal(0, 30 * day, 19 * day));
        assert!(needs_renewal(0, 30 * day, 20 * day));
        assert!(needs_renewal(0, 30 * day, 31 * day));
    }

    #[test]
    fn reads_validity() {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["x".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let (nb, na) = validity_ms(&cert.pem()).unwrap();
        assert!(na > nb);
    }
}
