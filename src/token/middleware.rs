//! Middleware source vocabulary shared by the resolver and the desktop status.
//!
//! The earlier `ProbeEvidence { associated_with_device: bool, .. }` contract was
//! removed: a caller-supplied boolean is not evidence that a PKCS#11 module
//! loaded or that the connected device is usable. Trusted evidence now comes
//! only from `embedded::worker` and is validated by
//! `embedded::resolver::validate_evidence`.
use crate::token::provider::ProviderCertificate;
use std::collections::HashSet;

pub use crate::token::embedded::resolver::MiddlewareSource;

/// USB embedded first, then DigiCore-bundled, then Windows-installed.
pub const PRIORITY: [MiddlewareSource; 3] = [
    MiddlewareSource::UsbEmbedded,
    MiddlewareSource::DigiCoreBundled,
    MiddlewareSource::SystemInstalled,
];

/// Deduplicates certificates by their actual SHA-256 fingerprint. A source is
/// never allowed to supply a certificate without a parsed DER fingerprint.
pub fn deduplicate_by_fingerprint(
    certificates: impl IntoIterator<Item = ProviderCertificate>,
) -> Vec<ProviderCertificate> {
    let mut seen = HashSet::new();
    certificates
        .into_iter()
        .filter(|certificate| {
            !certificate.fingerprint_sha256.is_empty()
                && seen.insert(certificate.fingerprint_sha256.to_ascii_lowercase())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priority_is_the_gate_order() {
        assert_eq!(
            PRIORITY,
            [
                MiddlewareSource::UsbEmbedded,
                MiddlewareSource::DigiCoreBundled,
                MiddlewareSource::SystemInstalled
            ]
        );
        assert_eq!(MiddlewareSource::UsbEmbedded.label(), "USB Embedded");
        assert_eq!(
            MiddlewareSource::SystemInstalled.label(),
            "Windows Installed"
        );
    }

    #[test]
    fn certificate_deduplication_uses_the_parsed_fingerprint() {
        let der = include_bytes!("../../tests/fixtures/ctsign/certificate.der").to_vec();
        let first = ProviderCertificate::from_der(der.clone(), None, false).unwrap();
        let second = ProviderCertificate::from_der(der, None, false).unwrap();
        let unique = deduplicate_by_fingerprint(vec![first.clone(), second, first]);
        assert_eq!(unique.len(), 1);
        assert_eq!(unique[0].fingerprint_sha256.len(), 64);
    }
}
