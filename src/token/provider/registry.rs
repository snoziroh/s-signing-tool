//! Token compatibility registry and capability-based provider selection.
//!
//! Selection is driven by *verified* capabilities, not CA brand names. A device
//! may report `DEVICE_DETECTED` and `PROTOCOL_CANDIDATE` while being unable to
//! read a single certificate; the registry never promotes those states.
//!
//! The FPT ePass2003Auto is the reference case: PC/SC detects it, its ATR is a
//! protocol candidate, and the vendor PKCS#11 middleware serves it. Native
//! certificate access is unavailable until a vendor-confirmed profile and
//! legitimate SCP01 credentials exist, so it is classified
//! `VENDOR_MIDDLEWARE_AVAILABLE` + `MIDDLEWARE_REQUIRED`, never
//! `NATIVE_CERTIFICATE_AVAILABLE`.
use super::{
    Capabilities, CapabilityState, DeviceDescriptor, NativeBlocker, ProviderKind, TokenProvider,
    native::NativePcscProvider, vendor::VendorPkcs11Provider,
};
use serde::Serialize;

/// A token family this build has evidence about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownFamily {
    pub name: &'static str,
    /// The vendor middleware has been shown to serve this family.
    pub vendor_compatible: bool,
    /// Why the native path is not usable for this family today.
    pub native_blocker: NativeBlocker,
    pub note: &'static str,
}

/// Looks a card up by its masked ATR. Only families with recorded evidence are
/// listed; an unknown ATR is not assumed to be compatible with anything.
pub fn family_for_atr(atr: &[u8]) -> Option<KnownFamily> {
    crate::token::native::epass_atr_candidate(atr).then_some(KnownFamily {
        name: "Feitian ePass2003 / FTCOS (FPT-CA)",
        vendor_compatible: true,
        native_blocker: NativeBlocker::ApplicationUnconfirmed,
        note: "PC/SC detected; vendor PKCS#11 path verified. Native certificate access \
               requires the vendor application identifier, secure-messaging policy, \
               certificate layout and legitimate SCP01 credentials.",
    })
}

/// Whether vendor fallback is allowed. Native-only diagnostics must never fall
/// back silently; the flag is the only switch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelectionPolicy {
    native_only: bool,
}

impl SelectionPolicy {
    /// Ordinary product operation: native when verified, otherwise the vendor
    /// PKCS#11 path — visibly, never silently.
    pub fn product() -> Self {
        Self { native_only: false }
    }

    /// Feature flag for native-only diagnostics.
    pub fn native_only() -> Self {
        Self { native_only: true }
    }

    /// Feature flag for native-only diagnostics.
    ///
    /// The compiled-in `native-only` feature makes it the default for a
    /// diagnostic package; `DIGICORE_ALLOW_VENDOR_FALLBACK=1` is the only escape
    /// hatch and must be set deliberately. In a normal build the runtime
    /// `DIGICORE_NATIVE_ONLY=1` enables the same policy for a test session.
    pub fn from_env() -> Self {
        #[cfg(feature = "native-only")]
        {
            if std::env::var("DIGICORE_ALLOW_VENDOR_FALLBACK").as_deref() != Ok("1") {
                return Self::native_only();
            }
        }
        match std::env::var("DIGICORE_NATIVE_ONLY").as_deref() {
            Ok("1") => Self::native_only(),
            _ => Self::product(),
        }
    }

    pub fn is_native_only(self) -> bool {
        self.native_only
    }

    pub fn allows_vendor_fallback(self) -> bool {
        !self.native_only
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceAssessment {
    pub reader: String,
    pub atr_hex: Option<String>,
    /// Known family name, when the ATR is one this build has evidence for.
    pub family: Option<String>,
    pub states: Vec<CapabilityState>,
    pub native_blocker: Option<NativeBlocker>,
    pub native_detail: String,
    /// Providers that may serve this device under the current policy. Empty is a
    /// valid answer: it means "nothing may sign with this device right now".
    pub usable: Vec<ProviderKind>,
    pub selected: Option<ProviderKind>,
    /// True when the selection is the vendor middleware because native access is
    /// not available. Always visible to the UI, never silent.
    pub fallback_used: bool,
    /// Set when policy forbids the only route that exists.
    pub policy_refusal: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderAvailability {
    pub provider: ProviderKind,
    pub available: bool,
    pub detail: String,
    pub capabilities: Capabilities,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnifiedStatus {
    pub native_only: bool,
    pub providers: Vec<ProviderAvailability>,
    pub readers: Vec<DeviceAssessment>,
    pub errors: Vec<String>,
}

/// Classifies every present card and records which provider policy chooses.
pub fn assess(
    devices: &[DeviceDescriptor],
    vendor_available: bool,
    policy: SelectionPolicy,
) -> Vec<DeviceAssessment> {
    devices
        .iter()
        .map(|device| {
            let atr = device
                .atr_hex
                .as_deref()
                .and_then(|hex| hex::decode(hex).ok());
            let family = atr.as_deref().and_then(family_for_atr);
            // A native state only counts when the provider actually evaluated it.
            let native_ready = device.native.is_available()
                && device.has_state(CapabilityState::NativeCertificateAvailable);

            let mut states = device.states.clone();
            if vendor_available {
                states.push(CapabilityState::VendorMiddlewareAvailable);
            }
            if !native_ready {
                states.push(CapabilityState::MiddlewareRequired);
            } else {
                states.push(CapabilityState::NativeProtocolConfirmed);
                states.push(CapabilityState::NativeCertificateAvailable);
                if device.has_state(CapabilityState::NativeSigningAvailable) {
                    states.push(CapabilityState::NativeSigningAvailable);
                }
            }
            if !native_ready && !vendor_available {
                states.push(CapabilityState::UnsupportedDevice);
            }
            states.sort();
            states.dedup();

            let mut usable = Vec::new();
            if native_ready {
                usable.push(ProviderKind::NativePcsc);
            }
            if vendor_available && policy.allows_vendor_fallback() {
                usable.push(ProviderKind::VendorPkcs11);
            }
            let selected = usable.first().copied();
            let fallback_used = selected == Some(ProviderKind::VendorPkcs11) && !native_ready;
            let policy_refusal = if policy.is_native_only() && !native_ready {
                Some(match &device.native.blocker {
                    Some(blocker) => format!(
                        "native-only diagnostics: vendor fallback is disabled and native \
                         certificate access is unavailable ({})",
                        blocker.message()
                    ),
                    None => "native-only diagnostics: native certificate access is not proven"
                        .to_owned(),
                })
            } else {
                None
            };
            DeviceAssessment {
                reader: device
                    .reader
                    .clone()
                    .unwrap_or_else(|| device.label.clone()),
                atr_hex: device.atr_hex.clone(),
                family: family.map(|family| family.name.to_owned()),
                states,
                native_blocker: device.native.blocker,
                native_detail: device.native.detail.clone(),
                usable,
                selected,
                fallback_used,
                policy_refusal,
            }
        })
        .collect()
}

/// Scans the available providers and classifies what is connected.
///
/// This is the function the desktop status command uses. It performs discovery
/// only: no authentication, no APDU, no signing.
pub fn unified_status(policy: SelectionPolicy) -> UnifiedStatus {
    let native = NativePcscProvider::new();
    let vendor = VendorPkcs11Provider::discovered();
    let windows = windows_provider();
    let mut errors = Vec::new();

    let (devices, native_detail, native_failed) = match native.discover() {
        Ok(devices) => {
            let detail = format!("PC/SC: {} card(s) present", devices.len());
            (devices, detail, false)
        }
        Err(error) => {
            errors.push(format!("PC/SC discovery failed: {error}"));
            (Vec::new(), format!("PC/SC discovery failed: {error}"), true)
        }
    };
    // `available()` would only prove that DLLs were discovered. Selection
    // requires actual device-compatible certificate enumeration through worker
    // evidence; otherwise the UI must not call the vendor source usable.
    let vendor_available = vendor.verified_usable();
    let mut providers = vec![
        ProviderAvailability {
            provider: ProviderKind::NativePcsc,
            available: !native_failed,
            detail: native_detail,
            capabilities: native.capabilities(),
        },
        ProviderAvailability {
            provider: ProviderKind::VendorPkcs11,
            available: vendor_available,
            detail: if vendor_available {
                format!(
                    "{} PKCS#11 module(s) discovered; device certificates verified",
                    vendor.modules().len()
                )
            } else {
                format!(
                    "{} PKCS#11 module(s) discovered; no device-compatible certificate verified",
                    vendor.modules().len()
                )
            },
            capabilities: vendor.capabilities(),
        },
    ];
    match &windows {
        Some(provider) => providers.push(ProviderAvailability {
            provider: ProviderKind::WindowsCrypto,
            available: provider.0,
            detail: provider.1.clone(),
            capabilities: super::Capabilities::windows_store(),
        }),
        None => providers.push(ProviderAvailability {
            provider: ProviderKind::WindowsCrypto,
            available: false,
            detail: "the Windows certificate store exists only on Windows".into(),
            capabilities: super::Capabilities::windows_store(),
        }),
    }
    // Keep the advertised order stable for the UI.
    providers.sort_by_key(|provider| provider.provider);

    UnifiedStatus {
        native_only: policy.is_native_only(),
        providers,
        readers: assess(&devices, vendor_available, policy),
        errors,
    }
}

/// `(available, detail)` for the Windows store provider, or `None` off Windows.
fn windows_provider() -> Option<(bool, String)> {
    #[cfg(windows)]
    {
        let provider = super::windows::WindowsCryptoProvider::new();
        let available = provider.available();
        Some((
            available,
            if available {
                "CurrentUser\\My enumerates read-only".into()
            } else {
                "the Windows certificate store could not be read".into()
            },
        ))
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::provider::{DeviceId, NativeStatus};

    const EPASS_ATR: &str = "3B9F958131FE9F006646530510523971DF00001500006D";

    fn native_device(
        atr_hex: &str,
        states: Vec<CapabilityState>,
        native: NativeStatus,
    ) -> DeviceDescriptor {
        DeviceDescriptor {
            id: DeviceId::new(ProviderKind::NativePcsc, "FT ePass2003Auto 0"),
            label: "FTCOS/ePass2003 ATR candidate".into(),
            reader: Some("FT ePass2003Auto 0".into()),
            atr_hex: Some(atr_hex.into()),
            slot: None,
            module: None,
            present: true,
            states,
            native,
            metadata: serde_json::Value::Null,
        }
    }

    fn epass() -> DeviceDescriptor {
        native_device(
            EPASS_ATR,
            vec![
                CapabilityState::DeviceDetected,
                CapabilityState::ProtocolCandidate,
            ],
            NativeStatus::unavailable(NativeBlocker::ApplicationUnconfirmed),
        )
    }

    #[test]
    fn fpt_epass2003_is_pcsc_detected_and_vendor_compatible_but_not_native_capable() {
        let assessments = assess(&[epass()], true, SelectionPolicy::product());
        let assessment = &assessments[0];
        assert!(assessment.states.contains(&CapabilityState::DeviceDetected));
        assert!(
            assessment
                .states
                .contains(&CapabilityState::ProtocolCandidate)
        );
        assert!(
            assessment
                .states
                .contains(&CapabilityState::VendorMiddlewareAvailable)
        );
        assert!(
            assessment
                .states
                .contains(&CapabilityState::MiddlewareRequired)
        );
        assert!(
            !assessment
                .states
                .contains(&CapabilityState::NativeCertificateAvailable)
        );
        assert!(
            !assessment
                .states
                .contains(&CapabilityState::NativeSigningAvailable)
        );
        assert_eq!(assessment.selected, Some(ProviderKind::VendorPkcs11));
        assert!(assessment.fallback_used);
        assert_eq!(
            assessment.family.as_deref(),
            Some("Feitian ePass2003 / FTCOS (FPT-CA)")
        );
        assert!(assessment.policy_refusal.is_none());
    }

    #[test]
    fn native_only_never_falls_back_to_the_vendor_provider() {
        let assessments = assess(&[epass()], true, SelectionPolicy::native_only());
        let assessment = &assessments[0];
        assert!(assessment.usable.is_empty());
        assert_eq!(assessment.selected, None);
        assert!(!assessment.fallback_used);
        let refusal = assessment.policy_refusal.as_deref().unwrap_or_default();
        assert!(refusal.contains("fallback is disabled"), "{refusal}");
        // The vendor path is still visible as installed, but not chosen.
        assert!(
            assessment
                .states
                .contains(&CapabilityState::VendorMiddlewareAvailable)
        );
        assert!(
            assessment
                .states
                .contains(&CapabilityState::MiddlewareRequired)
        );
    }

    #[test]
    fn a_device_without_any_route_is_unsupported() {
        let device = native_device(
            "3B8F8001804F0CA000000306030001000000006A",
            vec![CapabilityState::DeviceDetected],
            NativeStatus::unavailable(NativeBlocker::AtrNotMatched),
        );
        let assessment = &assess(&[device], false, SelectionPolicy::product())[0];
        assert!(
            assessment
                .states
                .contains(&CapabilityState::UnsupportedDevice)
        );
        assert!(assessment.usable.is_empty());
        assert_eq!(assessment.selected, None);
        assert!(assessment.family.is_none());
    }

    #[test]
    fn a_verified_native_device_is_preferred_over_the_vendor_path() {
        let device = native_device(
            EPASS_ATR,
            vec![
                CapabilityState::DeviceDetected,
                CapabilityState::ProtocolCandidate,
                CapabilityState::NativeProtocolConfirmed,
                CapabilityState::NativeCertificateAvailable,
                CapabilityState::NativeSigningAvailable,
            ],
            NativeStatus::available("vendor-confirmed profile"),
        );
        let assessment = &assess(&[device], true, SelectionPolicy::product())[0];
        assert_eq!(assessment.selected, Some(ProviderKind::NativePcsc));
        assert!(!assessment.fallback_used);
        assert!(
            assessment
                .states
                .contains(&CapabilityState::NativeCertificateAvailable)
        );
        assert!(
            assessment
                .states
                .contains(&CapabilityState::NativeSigningAvailable)
        );
    }

    #[test]
    fn an_unevaluated_native_status_can_never_be_promoted() {
        let device = native_device(
            EPASS_ATR,
            vec![CapabilityState::DeviceDetected],
            NativeStatus::not_evaluated("vendor device"),
        );
        let assessment = &assess(&[device], true, SelectionPolicy::product())[0];
        assert_eq!(assessment.selected, Some(ProviderKind::VendorPkcs11));
        assert!(assessment.fallback_used);
    }

    #[test]
    fn the_flag_is_the_only_way_to_enable_native_only() {
        assert!(!SelectionPolicy::product().is_native_only());
        assert!(SelectionPolicy::native_only().is_native_only());
        assert!(SelectionPolicy::product().allows_vendor_fallback());
        assert!(!SelectionPolicy::native_only().allows_vendor_fallback());
    }

    #[test]
    fn assessments_serialize_with_gate_vocabulary() {
        let value =
            serde_json::to_value(&assess(&[epass()], true, SelectionPolicy::product())[0]).unwrap();
        assert_eq!(value["fallbackUsed"], true);
        assert_eq!(value["states"][0], "DEVICE_DETECTED");
        assert!(
            value["states"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("MIDDLEWARE_REQUIRED"))
        );
    }
}
