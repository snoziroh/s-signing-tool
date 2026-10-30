//! Windows certificate-store provider.
//!
//! The store is the route CTSigningHub uses: the vendor CSP/minidriver registers
//! the token's certificate in `CurrentUser\My`, and Windows shows the vendor PIN
//! dialog when the private key is used. It is included only because that backend
//! is already verified in this product — it is not a new signing path.
//!
//! The provider never accepts a PIN from the application or a web page: the
//! credential is the operating system's own prompt.
use super::{
    Capabilities, CapabilityState, Credential, DeviceDescriptor, DeviceId, KeyReference,
    NativeStatus, ProviderCertificate, ProviderError, ProviderKind, ProviderSession, TokenProvider,
};
use crate::{certstore, crypto::certificate, esign::online::Algorithm};
use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering};

/// There is one per-user store, so one synthetic device represents it.
const STORE_DEVICE: &str = "current-user-my";

type Result<T> = std::result::Result<T, ProviderError>;

#[derive(Default)]
pub struct WindowsCryptoProvider;

impl WindowsCryptoProvider {
    pub fn new() -> Self {
        Self
    }

    fn ensure_device(device: &DeviceId) -> Result<()> {
        if device.provider == ProviderKind::WindowsCrypto && device.key == STORE_DEVICE {
            Ok(())
        } else {
            Err(ProviderError::DeviceNotFound)
        }
    }

    fn store_certificates() -> Result<Vec<ProviderCertificate>> {
        let certificates = certstore::personal().map_err(ProviderError::backend)?;
        let mut out = Vec::with_capacity(certificates.len());
        for certificate in certificates {
            // personal() only returns contexts that carry a private-key property.
            out.push(ProviderCertificate::from_der(
                certificate.der(),
                None,
                true,
            )?);
        }
        Ok(out)
    }
}

impl TokenProvider for WindowsCryptoProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::WindowsCrypto
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::windows_store()
    }

    fn discover(&self) -> Result<Vec<DeviceDescriptor>> {
        let count = certstore::personal().map_err(ProviderError::backend)?.len();
        Ok(vec![DeviceDescriptor {
            id: DeviceId::new(ProviderKind::WindowsCrypto, STORE_DEVICE),
            label: "Windows certificate store".into(),
            reader: None,
            atr_hex: None,
            slot: None,
            module: None,
            present: true,
            states: vec![
                CapabilityState::DeviceDetected,
                CapabilityState::VendorMiddlewareAvailable,
            ],
            native: NativeStatus::not_evaluated(
                "the Windows store is the vendor CSP/KSP route, not the native protocol",
            ),
            metadata: json!({ "certificates": count, "store": "CurrentUser\\My" }),
        }])
    }

    fn certificates(&self, device: &DeviceId) -> Result<Vec<ProviderCertificate>> {
        Self::ensure_device(device)?;
        Self::store_certificates()
    }

    fn associate_key(
        &self,
        device: &DeviceId,
        certificate: &ProviderCertificate,
    ) -> Result<KeyReference> {
        Self::ensure_device(device)?;
        let found = Self::store_certificates()?
            .iter()
            .any(|candidate| candidate.fingerprint_sha256 == certificate.fingerprint_sha256);
        if !found {
            return Err(ProviderError::CertificateUnavailable);
        }
        Ok(KeyReference {
            certificate_sha256: certificate.fingerprint_sha256.clone(),
            key_id: None,
            association_verified: true,
        })
    }

    fn open_session(
        &self,
        device: &DeviceId,
        credential: Credential,
    ) -> Result<Box<dyn ProviderSession>> {
        Self::ensure_device(device)?;
        // Reject an application PIN before touching the store: this provider must
        // never take a PIN from the app or a web page, only Windows' own prompt.
        if credential.pin().is_some() {
            return Err(ProviderError::AuthenticationUnsupported);
        }
        let certificates = certstore::personal().map_err(ProviderError::backend)?;
        Ok(Box::new(WindowsSession {
            certificates,
            closed: AtomicBool::new(false),
        }))
    }

    fn is_present(&self, device: &DeviceId) -> Result<bool> {
        if device.provider != ProviderKind::WindowsCrypto || device.key != STORE_DEVICE {
            return Ok(false);
        }
        Ok(certstore::personal().is_ok())
    }

    fn available(&self) -> bool {
        certstore::personal().is_ok()
    }
}

struct WindowsSession {
    certificates: Vec<certstore::StoreCert>,
    closed: AtomicBool,
}

impl WindowsSession {
    fn ensure_open(&self) -> Result<()> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(ProviderError::DeviceRemoved);
        }
        Ok(())
    }
}

impl ProviderSession for WindowsSession {
    fn certificates(&mut self) -> Result<Vec<ProviderCertificate>> {
        self.ensure_open()?;
        let mut out = Vec::with_capacity(self.certificates.len());
        for certificate in &self.certificates {
            out.push(ProviderCertificate::from_der(
                certificate.der(),
                None,
                true,
            )?);
        }
        Ok(out)
    }

    fn sign_digest(
        &mut self,
        key: &KeyReference,
        digest: &[u8],
        algorithm: Algorithm,
        expected_sha256: &str,
    ) -> Result<Vec<u8>> {
        self.ensure_open()?;
        if key.certificate_sha256 != expected_sha256 {
            return Err(ProviderError::CertificateChanged);
        }
        let certificate = self
            .certificates
            .iter()
            .find(|certificate| {
                certificate::summary(&certificate.der())
                    .ok()
                    .and_then(|summary| summary["fingerprint_sha256"].as_str().map(str::to_owned))
                    .as_deref()
                    == Some(expected_sha256)
            })
            .ok_or(ProviderError::CertificateUnavailable)?;
        let der = certificate.der();
        if certificate::summary(&der)
            .ok()
            .and_then(|summary| summary["currently_valid"].as_bool())
            != Some(true)
        {
            return Err(ProviderError::CertificateUnavailable);
        }
        let signature = certificate
            .sign_digest(digest, algorithm)
            .map_err(ProviderError::backend)?;
        certificate::verify_rsa_digest(&der, digest, &signature, algorithm)
            .map_err(ProviderError::backend)?;
        Ok(signature)
    }

    fn close(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
        self.certificates.clear();
    }
}

impl Drop for WindowsSession {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_store_is_discovered_as_a_vendor_backed_path() {
        let provider = WindowsCryptoProvider::new();
        let devices = provider.discover().expect("read-only store discovery");
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].id.key, STORE_DEVICE);
        assert_eq!(
            devices[0].states,
            vec![
                CapabilityState::DeviceDetected,
                CapabilityState::VendorMiddlewareAvailable
            ]
        );
        assert!(!devices[0].native.evaluated);
        assert!(!devices[0].has_state(CapabilityState::NativeCertificateAvailable));
    }

    #[test]
    fn an_application_pin_is_rejected_before_the_store_is_touched() {
        let provider = WindowsCryptoProvider::new();
        let device = DeviceId::new(ProviderKind::WindowsCrypto, STORE_DEVICE);
        let pin = Credential::Pin(zeroize::Zeroizing::new("123456".to_string()));
        assert_eq!(
            provider.open_session(&device, pin).err().unwrap(),
            ProviderError::AuthenticationUnsupported
        );
    }

    #[test]
    fn foreign_devices_are_refused() {
        let provider = WindowsCryptoProvider::new();
        let device = DeviceId::new(ProviderKind::NativePcsc, "reader");
        assert_eq!(
            provider.certificates(&device).unwrap_err(),
            ProviderError::DeviceNotFound
        );
        assert!(!provider.is_present(&device).unwrap());
    }

    #[test]
    fn the_os_dialog_credential_opens_a_session_without_a_pin() {
        let provider = WindowsCryptoProvider::new();
        let device = DeviceId::new(ProviderKind::WindowsCrypto, STORE_DEVICE);
        let session = provider.open_session(&device, Credential::OsDialog);
        assert!(session.is_ok());
    }
}
