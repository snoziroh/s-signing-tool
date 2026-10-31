//! Vendor PKCS#11 provider — the compatibility reference.
//!
//! This adapter only *composes* the already-verified pieces: module discovery
//! from `token::discovery`, certificate enumeration from `token::pkcs11`, the
//! isolated module worker for untrusted vendor DLLs, and the existing
//! `pkcs11::sign_digest` for signing. No cryptographic operation is
//! re-implemented here.
use super::{
    Capabilities, Credential, DeviceDescriptor, DeviceId, KeyReference, NativeStatus,
    ProviderCertificate, ProviderError, ProviderKind, ProviderSession, TokenProvider,
};
use crate::token::{discovery, pkcs11};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};
use zeroize::Zeroizing;

const DEVICE_SEPARATOR: char = '\u{1f}';

type Result<T> = std::result::Result<T, ProviderError>;

pub struct VendorPkcs11Provider {
    modules: Vec<PathBuf>,
}

impl VendorPkcs11Provider {
    /// Modules installed on this host, discovered without loading them.
    pub fn discovered() -> Self {
        Self::with_modules(discovery::modules())
    }

    pub fn with_modules(modules: Vec<PathBuf>) -> Self {
        Self { modules }
    }

    pub fn modules(&self) -> &[PathBuf] {
        &self.modules
    }

    fn device_key(module: &Path, slot: u64) -> String {
        format!("{}{DEVICE_SEPARATOR}{slot}", module.display())
    }

    fn split_device(device: &DeviceId) -> Result<(PathBuf, u64)> {
        if device.provider != ProviderKind::VendorPkcs11 {
            return Err(ProviderError::DeviceNotFound);
        }
        let (module, slot) = device
            .key
            .rsplit_once(DEVICE_SEPARATOR)
            .ok_or(ProviderError::DeviceNotFound)?;
        let slot = slot.parse().map_err(|_| ProviderError::DeviceNotFound)?;
        let module = PathBuf::from(module);
        if !module.is_file() {
            return Err(ProviderError::DeviceRemoved);
        }
        Ok((module, slot))
    }

    fn context(module: &Path) -> Result<cryptoki::context::Pkcs11> {
        if crate::token::embedded::is_embedded_path(module) {
            return Err(ProviderError::Backend {
                message: "embedded middleware must be loaded in an isolated worker".into(),
            });
        }
        pkcs11::open(module).map_err(|error| ProviderError::Backend {
            message: format!("{}: {error}", module.display()),
        })
    }

    fn slot(context: &cryptoki::context::Pkcs11, slot_id: u64) -> Result<cryptoki::slot::Slot> {
        context
            .get_slots_with_token()
            .map_err(ProviderError::backend)?
            .into_iter()
            .find(|slot| slot.id() == slot_id)
            .ok_or(ProviderError::DeviceRemoved)
    }
}

impl TokenProvider for VendorPkcs11Provider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::VendorPkcs11
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::vendor_pkcs11()
    }

    fn discover(&self) -> Result<Vec<DeviceDescriptor>> {
        let mut devices = Vec::new();
        let mut first_error = None;
        for module in &self.modules {
            match discovery::tokens_for(module) {
                Ok(Value::Array(tokens)) => {
                    for token in tokens {
                        let Some(slot) = token["slot"].as_u64() else {
                            continue;
                        };
                        let label = ["model", "label", "manufacturer"]
                            .iter()
                            .find_map(|key| {
                                token[*key]
                                    .as_str()
                                    .filter(|value| !value.trim().is_empty())
                                    .map(str::to_owned)
                            })
                            .unwrap_or_else(|| "PKCS#11 token".to_owned());
                        let mut metadata = token.clone();
                        if let Some(object) = metadata.as_object_mut() {
                            object.insert("module".into(), json!(module.display().to_string()));
                        }
                        devices.push(DeviceDescriptor {
                            id: DeviceId::new(
                                ProviderKind::VendorPkcs11,
                                Self::device_key(module, slot),
                            ),
                            label,
                            reader: None,
                            atr_hex: None,
                            slot: Some(slot),
                            module: Some(module.clone()),
                            present: true,
                            states: vec![
                                super::CapabilityState::DeviceDetected,
                                super::CapabilityState::VendorMiddlewareAvailable,
                            ],
                            native: NativeStatus::not_evaluated(
                                "native access is decided by the PC/SC provider",
                            ),
                            metadata,
                        });
                    }
                }
                Ok(_) => {
                    first_error.get_or_insert_with(|| ProviderError::Backend {
                        message: format!("{}: invalid token inventory", module.display()),
                    });
                }
                Err(error) => {
                    first_error.get_or_insert_with(|| ProviderError::Backend {
                        message: format!("{}: {error}", module.display()),
                    });
                }
            }
        }
        // Some middleware can be broken while others work; only a total failure
        // is an error, so the UI can still list the working tokens.
        match (devices.is_empty(), first_error) {
            (true, Some(error)) => Err(error),
            _ => Ok(devices),
        }
    }

    fn certificates(&self, device: &DeviceId) -> Result<Vec<ProviderCertificate>> {
        let (module, slot) = Self::split_device(device)?;
        let inventory =
            discovery::certificates_for(&module, slot).map_err(ProviderError::backend)?;
        parse_certificates(&inventory)
    }

    fn associate_key(
        &self,
        device: &DeviceId,
        certificate: &ProviderCertificate,
    ) -> Result<KeyReference> {
        let (module, slot) = Self::split_device(device)?;
        let key_id = certificate
            .key_id
            .clone()
            .ok_or(ProviderError::KeyUnavailable)?;
        let context = Self::context(&module)?;
        Self::slot(&context, slot)?;
        let verified =
            pkcs11::private_key_visible(&context, slot, &key_id).map_err(ProviderError::backend)?;
        Ok(KeyReference {
            certificate_sha256: certificate.fingerprint_sha256.clone(),
            key_id: Some(key_id),
            association_verified: verified,
        })
    }

    fn open_session(
        &self,
        device: &DeviceId,
        credential: Credential,
    ) -> Result<Box<dyn ProviderSession>> {
        // Credential policy is checked before any middleware or device access.
        if matches!(credential, Credential::OsDialog) {
            // A PKCS#11 middleware cannot show an OS PIN dialog through this API.
            return Err(ProviderError::AuthenticationUnsupported);
        }
        let (module, slot_id) = Self::split_device(device)?;
        let context = Self::context(&module)?;
        let slot = Self::slot(&context, slot_id)?;
        let info = context
            .get_token_info(slot)
            .map_err(ProviderError::backend)?;
        if info.user_pin_locked() {
            return Err(ProviderError::PinLocked);
        }
        let login_required = info.login_required();
        let pin = match credential {
            Credential::Pin(pin) => Some(pin),
            Credential::None => None,
            Credential::OsDialog => unreachable!("rejected above"),
        };
        if login_required && pin.is_none() && !info.protected_authentication_path() {
            return Err(ProviderError::AuthenticationRequired);
        }
        Ok(Box::new(VendorSession {
            context,
            slot: slot_id,
            pin,
            closed: AtomicBool::new(false),
        }))
    }

    fn is_present(&self, device: &DeviceId) -> Result<bool> {
        let Ok((module, slot_id)) = Self::split_device(device) else {
            return Ok(false);
        };
        let Ok(context) = Self::context(&module) else {
            return Ok(false);
        };
        Ok(Self::slot(&context, slot_id).is_ok())
    }

    fn available(&self) -> bool {
        !self.modules.is_empty()
    }
}

impl VendorPkcs11Provider {
    /// `available()` only means "modules were discovered". Device selection must
    /// use this stronger check: at least one module actually returned a token
    /// certificate through the isolated probe. An unrelated DLL is not enough.
    pub fn verified_usable(&self) -> bool {
        let Ok(devices) = self.discover() else {
            return false;
        };
        devices.iter().any(|device| {
            self.certificates(&device.id)
                .map(|certificates| !certificates.is_empty())
                .unwrap_or(false)
        })
    }
}

struct VendorSession {
    context: cryptoki::context::Pkcs11,
    slot: u64,
    pin: Option<Zeroizing<String>>,
    closed: AtomicBool,
}

impl VendorSession {
    fn ensure_open(&self) -> Result<()> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(ProviderError::DeviceRemoved);
        }
        Ok(())
    }
}

impl ProviderSession for VendorSession {
    fn certificates(&mut self) -> Result<Vec<ProviderCertificate>> {
        self.ensure_open()?;
        let snapshot =
            pkcs11::certificates(&self.context, self.slot).map_err(ProviderError::backend)?;
        parse_certificates(&snapshot)
    }

    fn sign_digest(
        &mut self,
        key: &KeyReference,
        digest: &[u8],
        algorithm: crate::esign::online::Algorithm,
        expected_sha256: &str,
    ) -> Result<Vec<u8>> {
        self.ensure_open()?;
        if key.certificate_sha256 != expected_sha256 {
            return Err(ProviderError::CertificateChanged);
        }
        let key_id = key.key_id.as_deref().ok_or(ProviderError::KeyUnavailable)?;
        let pin = self
            .pin
            .as_ref()
            .map(|pin| cryptoki::types::AuthPin::new(pin.as_str().into()));
        let signature = pkcs11::sign_digest(
            &self.context,
            self.slot,
            key_id,
            pin,
            digest,
            algorithm,
            expected_sha256,
        )
        .map_err(map_signing_error)?;
        Ok(signature)
    }

    fn close(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
        self.pin = None;
    }
}

impl Drop for VendorSession {
    fn drop(&mut self) {
        self.close();
    }
}

fn map_signing_error(error: Box<dyn std::error::Error>) -> ProviderError {
    let text = error.to_string();
    let upper = text.to_ascii_uppercase();
    if upper.contains("PIN_INCORRECT") || upper.contains("PIN INCORRECT") {
        return ProviderError::AuthenticationRequired;
    }
    if upper.contains("PIN_LOCKED")
        || upper.contains("PIN IS LOCKED")
        || text.contains("PIN bị khóa")
    {
        return ProviderError::PinLocked;
    }
    if upper.contains("PIN_REQUIRED") || upper.contains("PIN IS REQUIRED") {
        return ProviderError::AuthenticationRequired;
    }
    if upper.contains("CERTIFICATE CHANGED") || upper.contains("CERTIFICATE_CHANGED") {
        return ProviderError::CertificateChanged;
    }
    if upper.contains("DEVICE_REMOVED") || upper.contains("DEVICE REMOVED") {
        return ProviderError::DeviceRemoved;
    }
    ProviderError::Backend { message: text }
}

/// Parses the JSON inventory shared by the isolated probe and `pkcs11`.
fn parse_certificates(inventory: &Value) -> Result<Vec<ProviderCertificate>> {
    let entries = inventory
        .as_array()
        .ok_or_else(|| ProviderError::backend("invalid certificate inventory"))?;
    let mut certificates = Vec::new();
    for entry in entries {
        let encoded = entry["certificate_der_base64"]
            .as_str()
            .ok_or(ProviderError::CertificateUnavailable)?;
        let der = STANDARD.decode(encoded).map_err(ProviderError::backend)?;
        let key_id = entry["id_hex"]
            .as_str()
            .and_then(|hex| pkcs11::decode_hex(hex).ok());
        certificates.push(ProviderCertificate::from_der(der, key_id, false)?);
    }
    Ok(certificates)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::provider::{AuthenticationCapability, SigningCapability};

    #[test]
    fn an_empty_module_list_is_available_but_yields_no_devices() {
        let provider = VendorPkcs11Provider::with_modules(Vec::new());
        assert!(!provider.available());
        assert_eq!(provider.kind(), ProviderKind::VendorPkcs11);
        assert_eq!(
            provider.capabilities().authentication,
            AuthenticationCapability::AppPin
        );
        assert_eq!(
            provider.capabilities().signing,
            SigningCapability::RawRsaDigest
        );
        assert!(provider.discover().unwrap().is_empty());
    }

    #[test]
    fn foreign_device_ids_are_refused_before_any_middleware_call() {
        let provider = VendorPkcs11Provider::with_modules(Vec::new());
        let device = DeviceId::new(ProviderKind::NativePcsc, "reader");
        assert_eq!(
            provider.certificates(&device).unwrap_err(),
            ProviderError::DeviceNotFound
        );
        assert!(!provider.is_present(&device).unwrap());
        let removed = DeviceId::new(ProviderKind::VendorPkcs11, "no-separator");
        assert_eq!(
            provider.certificates(&removed).unwrap_err(),
            ProviderError::DeviceNotFound
        );
    }

    #[test]
    fn a_session_rejects_an_os_dialog_and_a_missing_module() {
        let provider = VendorPkcs11Provider::with_modules(Vec::new());
        let device = DeviceId::new(
            ProviderKind::VendorPkcs11,
            VendorPkcs11Provider::device_key(Path::new("absent.dll"), 1),
        );
        assert_eq!(
            provider
                .open_session(&device, Credential::OsDialog)
                .err()
                .unwrap(),
            ProviderError::AuthenticationUnsupported
        );
        assert_eq!(
            provider
                .open_session(&device, Credential::None)
                .err()
                .unwrap(),
            ProviderError::DeviceRemoved
        );
    }

    #[test]
    fn signing_error_mapping_preserves_lock_and_pin_states() {
        let locked: Box<dyn std::error::Error> = "PKCS#11: CKR_PIN_LOCKED".into();
        assert_eq!(map_signing_error(locked), ProviderError::PinLocked);
        let wrong: Box<dyn std::error::Error> = "CKR_PIN_INCORRECT".into();
        assert_eq!(
            map_signing_error(wrong),
            ProviderError::AuthenticationRequired
        );
        let other: Box<dyn std::error::Error> = "something else".into();
        assert!(matches!(
            map_signing_error(other),
            ProviderError::Backend { .. }
        ));
    }

    #[test]
    fn certificate_inventory_parsing_requires_valid_der() {
        let invalid = json!([{ "certificate_der_base64": STANDARD.encode([1, 2, 3]) }]);
        assert!(parse_certificates(&invalid).is_err());
        let fixture = include_bytes!("../../../tests/fixtures/ctsign/certificate.der");
        let valid = json!([{
            "id_hex": "01ab",
            "certificate_der_base64": STANDARD.encode(fixture),
        }]);
        let parsed = parse_certificates(&valid).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].key_id, Some(vec![0x01, 0xab]));
        assert_eq!(parsed[0].der, fixture);
    }
}
