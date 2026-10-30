//! Certificate validation independent of card I/O.
use crate::ctsign::{certificate, model::CertificateInfo};
use x509_parser::prelude::*;

/// Parse one complete, bounded DER certificate into the existing DigiCore model.
/// Structural parsing does not establish trust, key ownership or signing ability.
pub fn parse_certificate(der: &[u8]) -> Result<CertificateInfo, &'static str> {
    if der.is_empty() || der.len() > 65536 {
        return Err("certificate size out of bounds");
    }
    let (rest, _) = X509Certificate::from_der(der).map_err(|_| "invalid X.509 DER")?;
    if !rest.is_empty() {
        return Err("trailing certificate data");
    }
    certificate::describe(der).map_err(|_| "invalid certificate fields")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_complete_fixture_and_rejects_malformed_data() {
        let der = include_bytes!("../../tests/fixtures/ctsign/certificate.der");
        let info = parse_certificate(der).unwrap();
        assert!(!info.subject.is_empty());
        assert!(!info.issuer.is_empty());
        assert!(!info.serinumber.is_empty());
        let mut trailing = der.to_vec();
        trailing.push(0);
        assert!(parse_certificate(&trailing).is_err());
        assert!(parse_certificate(&der[..der.len() / 2]).is_err());
        assert!(parse_certificate(&vec![0; 65537]).is_err());
    }
}
