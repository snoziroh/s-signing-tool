//! Unified token-provider contract (milestone 6).
//!
//! `TokenProvider` is the single interface the product uses to talk to a token.
//! Three implementations exist, and each one reports only what it can actually
//! do on this host:
//!
//! * [`vendor::VendorPkcs11Provider`] — the existing vendor PKCS#11 middleware
//!   (discovery, certificates, CKA_ID key association, PIN login, RSA signing).
//! * [`windows::WindowsCryptoProvider`] — the Windows certificate store backed by
//!   the vendor CSP/KSP (the compatibility route CTSigningHub also uses).
//! * [`native::NativePcscProvider`] — PC/SC only. It reports readers and ATRs and
//!   refuses certificate access until a vendor-confirmed device profile and
//!   legitimate SCP01 credentials exist. It has no PIN path and can never sign.
//!
//! Nothing here re-implements signing: the vendor provider delegates to
//! `token::pkcs11`, the Windows provider to `token::windows_store` and the native
//! provider to the already-tested `token::feitian` adapter, which itself refuses
//! to run without a confirmed profile.
use crate::esign::online::Algorithm;
use crate::token::feitian::NativeUnavailable;
use serde::Serialize;
use std::{fmt, path::PathBuf};
use zeroize::Zeroizing;

pub mod native;
pub mod registry;
pub mod vendor;
#[cfg(windows)]
pub mod windows;

type Result<T> = std::result::Result<T, ProviderError>;

/// Which implementation serves a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    VendorPkcs11,
    NativePcsc,
    WindowsCrypto,
}

impl ProviderKind {
    pub const ALL: [Self; 3] = [Self::VendorPkcs11, Self::NativePcsc, Self::WindowsCrypto];

    pub fn label(self) -> &'static str {
        match self {
            Self::VendorPkcs11 => "vendor PKCS#11",
            Self::NativePcsc => "native PC/SC",
            Self::WindowsCrypto => "Windows certificate store",
        }
    }
}

/// Capability states a connected device is allowed to report.
///
/// These are *verified* states only: `NATIVE_CERTIFICATE_AVAILABLE` requires a
/// certificate DER actually read through the native provider, and
/// `NATIVE_SIGNING_AVAILABLE` requires a completed native signature. Nothing in
/// the current tree can produce either, so no device may report them yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CapabilityState {
    DeviceDetected,
    ProtocolCandidate,
    NativeProtocolConfirmed,
    NativeCertificateAvailable,
    NativeSigningAvailable,
    VendorMiddlewareAvailable,
    MiddlewareRequired,
    UnsupportedDevice,
}

impl CapabilityState {
    pub fn label(self) -> &'static str {
        match self {
            Self::DeviceDetected => "PC/SC detected",
            Self::ProtocolCandidate => "protocol candidate",
            Self::NativeProtocolConfirmed => "native protocol confirmed",
            Self::NativeCertificateAvailable => "native certificates available",
            Self::NativeSigningAvailable => "native signing available",
            Self::VendorMiddlewareAvailable => "vendor middleware available",
            Self::MiddlewareRequired => "middleware required",
            Self::UnsupportedDevice => "unsupported device",
        }
    }
}

/// Why native certificate access is not available. Mirrors the adapter's own
/// refusal reasons so the UI never has to guess.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeBlocker {
    AtrNotMatched,
    ApplicationUnconfirmed,
    SecureMessagingUnknown,
    CredentialsUnavailable,
    LayoutUnverified,
    UnsupportedFirmware,
    NativeOnlyPolicy,
}

impl NativeBlocker {
    pub fn from_unavailable(reason: &NativeUnavailable) -> Self {
        match reason {
            NativeUnavailable::AtrNotMatched => Self::AtrNotMatched,
            NativeUnavailable::ApplicationUnconfirmed => Self::ApplicationUnconfirmed,
            NativeUnavailable::SecureMessagingUnknown => Self::SecureMessagingUnknown,
            NativeUnavailable::CredentialsUnavailable => Self::CredentialsUnavailable,
            NativeUnavailable::LayoutUnverified => Self::LayoutUnverified,
            NativeUnavailable::UnsupportedFirmware(_) => Self::UnsupportedFirmware,
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::AtrNotMatched => "the card is not a confirmed native device profile",
            Self::ApplicationUnconfirmed => "the card application identifier is not confirmed",
            Self::SecureMessagingUnknown => "the card secure-messaging policy is not confirmed",
            Self::CredentialsUnavailable => "no legitimate secure-channel credentials",
            Self::LayoutUnverified => "the certificate layout is not confirmed",
            Self::UnsupportedFirmware => "the firmware is not supported by the native adapter",
            Self::NativeOnlyPolicy => "native-only policy forbids vendor fallback",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NativeStatus {
    /// Whether native access was actually evaluated for this device. A vendor
    /// device is `evaluated: false` until the PC/SC provider sees the reader.
    pub evaluated: bool,
    /// `Some` means native certificate access is blocked for this reason.
    pub blocker: Option<NativeBlocker>,
    pub detail: String,
}

impl NativeStatus {
    pub fn available(detail: impl Into<String>) -> Self {
        Self {
            evaluated: true,
            blocker: None,
            detail: detail.into(),
        }
    }

    pub fn unavailable(blocker: NativeBlocker) -> Self {
        Self::with_detail(blocker, blocker.message())
    }

    pub fn with_detail(blocker: NativeBlocker, detail: impl Into<String>) -> Self {
        Self {
            evaluated: true,
            blocker: Some(blocker),
            detail: detail.into(),
        }
    }

    /// Native access was not evaluated by this provider.
    pub fn not_evaluated(detail: impl Into<String>) -> Self {
        Self {
            evaluated: false,
            blocker: None,
            detail: detail.into(),
        }
    }

    /// Native certificate access is proven available. `evaluated` is required:
    /// an unevaluated device is never "available".
    pub fn is_available(&self) -> bool {
        self.evaluated && self.blocker.is_none()
    }
}

/// A provider-scoped device identity. `key` is stable while the device is
/// connected but must not be treated as a fingerprint of the hardware.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct DeviceId {
    pub provider: ProviderKind,
    pub key: String,
}

impl DeviceId {
    pub fn new(provider: ProviderKind, key: impl Into<String>) -> Self {
        Self {
            provider,
            key: key.into(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceDescriptor {
    pub id: DeviceId,
    pub label: String,
    pub reader: Option<String>,
    pub atr_hex: Option<String>,
    pub slot: Option<u64>,
    pub module: Option<PathBuf>,
    pub present: bool,
    pub states: Vec<CapabilityState>,
    pub native: NativeStatus,
    /// Provider-specific inventory (token label, manufacturer, PIN flags) kept
    /// for the existing desktop UI contract.
    pub metadata: serde_json::Value,
}

impl DeviceDescriptor {
    pub fn has_state(&self, state: CapabilityState) -> bool {
        self.states.contains(&state)
    }
}

/// One certificate as a provider exposes it. `der` stays in memory only; the UI
/// receives its own DTOs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderCertificate {
    pub fingerprint_sha256: String,
    pub serial: String,
    pub subject: String,
    pub der: Vec<u8>,
    /// The key handle this provider associates with the certificate. Vendor
    /// providers use CKA_ID; the Windows store identifies the key by certificate.
    pub key_id: Option<Vec<u8>>,
    /// True only when the association was observed (a private-key property or a
    /// matching private-key object), not merely assumed.
    pub has_private_key: bool,
}

impl ProviderCertificate {
    pub fn from_der(der: Vec<u8>, key_id: Option<Vec<u8>>, has_private_key: bool) -> Result<Self> {
        let summary =
            crate::crypto::certificate::summary(&der).map_err(|error| ProviderError::Backend {
                message: format!("invalid certificate: {error}"),
            })?;
        let text = |key: &str| summary[key].as_str().unwrap_or_default().to_owned();
        Ok(Self {
            fingerprint_sha256: text("fingerprint_sha256"),
            serial: text("serial_decimal"),
            subject: text("subject"),
            der,
            key_id,
            has_private_key,
        })
    }
}

/// A certificate-to-key association. `association_verified` is false when the
/// token hides its private-key objects before login (the association is then by
/// CKA_ID only and is confirmed when the device is actually opened).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyReference {
    pub certificate_sha256: String,
    pub key_id: Option<Vec<u8>>,
    pub association_verified: bool,
}

/// Credentials accepted by a provider.
///
/// A PIN never arrives here from a web request: the desktop prompt supplies it
/// directly to the provider that needs it. The native provider rejects every
/// variant, because it has no authentication mechanism at all.
pub enum Credential {
    None,
    Pin(Zeroizing<String>),
    /// Ask the operating system or the vendor CSP for the PIN.
    OsDialog,
}

impl Credential {
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    pub fn pin(&self) -> Option<&str> {
        match self {
            Self::Pin(pin) => Some(pin.as_str()),
            _ => None,
        }
    }
}

impl fmt::Debug for Credential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => formatter.write_str("Credential::None"),
            Self::Pin(_) => formatter.write_str("Credential::Pin(<redacted>)"),
            Self::OsDialog => formatter.write_str("Credential::OsDialog"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthenticationCapability {
    None,
    AppPin,
    OsPrompt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SigningCapability {
    None,
    /// Signs a prepared RSA PKCS#1 v1.5 digest; hashing stays in the caller.
    RawRsaDigest,
}

/// What a provider can do on this host, statically and verifiably.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Capabilities {
    pub discovery: bool,
    pub certificate_enumeration: bool,
    pub key_association: bool,
    pub authentication: AuthenticationCapability,
    pub signing: SigningCapability,
    pub session_lifecycle: bool,
    pub removal_detection: bool,
}

impl Capabilities {
    pub fn native_pcsc() -> Self {
        Self {
            discovery: true,
            certificate_enumeration: false,
            key_association: false,
            authentication: AuthenticationCapability::None,
            signing: SigningCapability::None,
            session_lifecycle: false,
            removal_detection: true,
        }
    }

    pub fn vendor_pkcs11() -> Self {
        Self {
            discovery: true,
            certificate_enumeration: true,
            key_association: true,
            authentication: AuthenticationCapability::AppPin,
            signing: SigningCapability::RawRsaDigest,
            session_lifecycle: true,
            removal_detection: true,
        }
    }

    pub fn windows_store() -> Self {
        Self {
            discovery: true,
            certificate_enumeration: true,
            key_association: true,
            authentication: AuthenticationCapability::OsPrompt,
            signing: SigningCapability::RawRsaDigest,
            session_lifecycle: true,
            removal_detection: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum ProviderError {
    DeviceNotFound,
    DeviceRemoved,
    MiddlewareMissing,
    NativeUnavailable { reason: NativeBlocker },
    CertificateUnavailable,
    KeyUnavailable,
    AuthenticationRequired,
    AuthenticationUnsupported,
    PinLocked,
    UnsupportedAlgorithm,
    CertificateChanged,
    Backend { message: String },
}

impl ProviderError {
    pub fn backend(error: impl fmt::Display) -> Self {
        Self::Backend {
            message: error.to_string(),
        }
    }
}

impl fmt::Display for ProviderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeviceNotFound => formatter.write_str("device not found"),
            Self::DeviceRemoved => formatter.write_str("device removed"),
            Self::MiddlewareMissing => formatter.write_str("no vendor PKCS#11 middleware"),
            Self::NativeUnavailable { reason } => formatter.write_str(reason.message()),
            Self::CertificateUnavailable => formatter.write_str("certificate unavailable"),
            Self::KeyUnavailable => formatter.write_str("private key unavailable"),
            Self::AuthenticationRequired => formatter.write_str("authentication required"),
            Self::AuthenticationUnsupported => {
                formatter.write_str("authentication is not supported by this provider")
            }
            Self::PinLocked => formatter.write_str("token PIN is locked"),
            Self::UnsupportedAlgorithm => formatter.write_str("unsupported signing algorithm"),
            Self::CertificateChanged => formatter.write_str("certificate changed"),
            Self::Backend { message } => formatter.write_str(message),
        }
    }
}

impl std::error::Error for ProviderError {}

/// The unified provider interface.
///
/// Implementations must return [`ProviderError::NativeUnavailable`] (or another
/// typed refusal) for operations they do not implement instead of pretending
/// success. That is what keeps `MIDDLEWARE_REQUIRED` honest.
pub trait TokenProvider: Send + Sync {
    fn kind(&self) -> ProviderKind;
    fn capabilities(&self) -> Capabilities;

    /// Devices this provider can currently see. Discovery never authenticates
    /// and never sends a command that changes card state.
    fn discover(&self) -> Result<Vec<DeviceDescriptor>>;

    fn certificates(&self, device: &DeviceId) -> Result<Vec<ProviderCertificate>>;

    /// Associates a certificate with the key that would sign for it.
    fn associate_key(
        &self,
        device: &DeviceId,
        certificate: &ProviderCertificate,
    ) -> Result<KeyReference>;

    /// Opens a signing session. The session must be closed (or dropped) when the
    /// request ends; implementations zeroise credentials on close.
    fn open_session(
        &self,
        device: &DeviceId,
        credential: Credential,
    ) -> Result<Box<dyn ProviderSession>>;

    /// Re-checks presence so the UI can show a removed device instead of keeping
    /// a stale certificate list.
    fn is_present(&self, device: &DeviceId) -> Result<bool>;

    /// Whether the provider is usable at all on this host (middleware installed,
    /// certificate store readable). Cheap: no card command.
    fn available(&self) -> bool;
}

/// A signing session. Holds whatever the provider needs for one approval.
pub trait ProviderSession: Send {
    fn certificates(&mut self) -> Result<Vec<ProviderCertificate>>;

    /// Signs a prepared digest and verifies it against the selected certificate
    /// before returning. `expected_sha256` guards against a changed certificate.
    fn sign_digest(
        &mut self,
        key: &KeyReference,
        digest: &[u8],
        algorithm: Algorithm,
        expected_sha256: &str,
    ) -> Result<Vec<u8>>;

    fn close(&mut self);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_provider_advertises_no_certificate_or_signing_capability() {
        let capabilities = Capabilities::native_pcsc();
        assert!(capabilities.discovery);
        assert!(!capabilities.certificate_enumeration);
        assert!(!capabilities.key_association);
        assert!(!capabilities.session_lifecycle);
        assert_eq!(capabilities.authentication, AuthenticationCapability::None);
        assert_eq!(capabilities.signing, SigningCapability::None);
    }

    #[test]
    fn credentials_never_render_their_pin() {
        let credential = Credential::Pin(Zeroizing::new("123456".to_string()));
        let debug = format!("{credential:?}");
        assert!(!debug.contains("123456"), "{debug}");
        assert_eq!(credential.pin(), Some("123456"));
        assert!(Credential::None.is_none());
    }

    #[test]
    fn certificate_parsing_rejects_non_certificates() {
        let error = ProviderCertificate::from_der(vec![0, 1, 2], None, false).unwrap_err();
        assert!(matches!(error, ProviderError::Backend { .. }));
    }

    #[test]
    fn capability_state_names_match_the_gate_vocabulary() {
        assert_eq!(
            serde_json::to_string(&CapabilityState::MiddlewareRequired).unwrap(),
            "\"MIDDLEWARE_REQUIRED\""
        );
        assert_eq!(
            serde_json::to_string(&CapabilityState::NativeCertificateAvailable).unwrap(),
            "\"NATIVE_CERTIFICATE_AVAILABLE\""
        );
        assert_eq!(
            NativeBlocker::from_unavailable(&NativeUnavailable::CredentialsUnavailable),
            NativeBlocker::CredentialsUnavailable
        );
    }
}
