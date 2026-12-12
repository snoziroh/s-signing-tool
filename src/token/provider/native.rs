//! Native PC/SC provider.
//!
//! This provider is intentionally *discovery-only*. It reports the reader, the
//! ATR and whether the card is a protocol candidate for the verified Feitian
//! profile. It refuses certificate enumeration, key association, sessions and
//! signing with a typed reason, because the legitimate SCP01 credentials and the
//! vendor-confirmed application profile do not exist yet (gates G5/G6).
//!
//! It has no PIN path: [`Credential`] is rejected before any card command, and
//! no APDU is sent by this module at all. Certificate access only becomes
//! possible through `token::feitian::FeitianAdapter`, which requires a confirmed
//! profile and caller-supplied credentials.
use super::{
    Capabilities, CapabilityState, Credential, DeviceDescriptor, DeviceId, KeyReference,
    NativeBlocker, NativeStatus, ProviderCertificate, ProviderError, ProviderKind, ProviderSession,
    TokenProvider,
};
use crate::token::native;
use serde_json::json;

type Result<T> = std::result::Result<T, ProviderError>;

#[derive(Default)]
pub struct NativePcscProvider;

impl NativePcscProvider {
    pub fn new() -> Self {
        Self
    }

    /// The refusal reason for a present card, derived from the same masked ATR
    /// comparison the discovery layer uses.
    fn native_status(atr: Option<&[u8]>) -> NativeStatus {
        match atr {
            Some(atr) if native::epass_atr_candidate(atr) => NativeStatus::with_detail(
                NativeBlocker::ApplicationUnconfirmed,
                "ATR matches the verified Feitian/ePass2003 family, but the application \
                 identifier, secure-messaging policy, certificate layout and legitimate \
                 SCP01 credentials are not available. No APDU is sent.",
            ),
            Some(_) => NativeStatus::unavailable(NativeBlocker::AtrNotMatched),
            None => NativeStatus::unavailable(NativeBlocker::AtrNotMatched),
        }
    }

    fn descriptor(device: &native::Device) -> DeviceDescriptor {
        let atr = device
            .atr_hex
            .as_deref()
            .and_then(|hex| hex::decode(hex).ok());
        let candidate = device.candidate.is_some();
        let mut states = vec![CapabilityState::DeviceDetected];
        if candidate {
            states.push(CapabilityState::ProtocolCandidate);
        }
        DeviceDescriptor {
            id: DeviceId::new(ProviderKind::NativePcsc, device.reader.clone()),
            label: device.candidate.unwrap_or("PC/SC smart card").to_owned(),
            reader: Some(device.reader.clone()),
            atr_hex: device.atr_hex.clone(),
            slot: None,
            module: None,
            present: device.card_present,
            states,
            native: Self::native_status(atr.as_deref()),
            metadata: json!({
                "reader": device.reader,
                "protocol": device.protocol,
                "candidate": device.candidate,
                "connection_error": device.connection_error,
            }),
        }
    }

    fn device(&self, id: &DeviceId) -> Result<DeviceDescriptor> {
        if id.provider != ProviderKind::NativePcsc {
            return Err(ProviderError::DeviceNotFound);
        }
        let devices = match native::discover_devices() {
            Ok(devices) => devices,
            // With no PC/SC service there is no reader, so the device is gone.
            Err(error) if native::service_unavailable(&error) => {
                return Err(ProviderError::DeviceRemoved);
            }
            Err(error) => {
                return Err(ProviderError::Backend {
                    message: format!("PC/SC: {error}"),
                });
            }
        };
        devices
            .iter()
            .filter(|device| device.card_present)
            .map(Self::descriptor)
            .find(|device| device.id.key == id.key)
            .ok_or(ProviderError::DeviceRemoved)
    }

    fn refusal(status: &NativeStatus) -> ProviderError {
        ProviderError::NativeUnavailable {
            reason: status
                .blocker
                .unwrap_or(NativeBlocker::CredentialsUnavailable),
        }
    }
}

impl TokenProvider for NativePcscProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::NativePcsc
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::native_pcsc()
    }

    fn discover(&self) -> Result<Vec<DeviceDescriptor>> {
        let devices = native::discover_devices().map_err(|error| ProviderError::Backend {
            message: format!("PC/SC: {error}"),
        })?;
        Ok(devices
            .iter()
            .filter(|device| device.card_present)
            .map(Self::descriptor)
            .collect())
    }

    fn certificates(&self, device: &DeviceId) -> Result<Vec<ProviderCertificate>> {
        // No certificate can be read natively yet. Returning an empty list would
        // look like "this card has no certificates", which would be a lie.
        let device = self.device(device)?;
        Err(Self::refusal(&device.native))
    }

    fn associate_key(
        &self,
        device: &DeviceId,
        _certificate: &ProviderCertificate,
    ) -> Result<KeyReference> {
        let device = self.device(device)?;
        Err(Self::refusal(&device.native))
    }

    fn open_session(
        &self,
        device: &DeviceId,
        credential: Credential,
    ) -> Result<Box<dyn ProviderSession>> {
        // Presence is checked before the credential, so a removed reader is
        // reported as removed rather than as an authentication problem.
        self.device(device)?;
        // Reject credentials before doing anything else: this provider must never
        // accept a PIN, from the desktop prompt or anywhere else.
        if !credential.is_none() {
            return Err(ProviderError::AuthenticationUnsupported);
        }
        Err(ProviderError::NativeUnavailable {
            reason: NativeBlocker::CredentialsUnavailable,
        })
    }

    fn is_present(&self, device: &DeviceId) -> Result<bool> {
        if device.provider != ProviderKind::NativePcsc {
            return Ok(false);
        }
        let key = device.key.clone();
        Ok(self
            .discover()
            .map(|devices| devices.iter().any(|device| device.id.key == key))
            .unwrap_or(false))
    }

    fn available(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor_for(atr_hex: Option<&str>, candidate: bool) -> DeviceDescriptor {
        let device = native::Device {
            reader: "FT ePass2003Auto 0".into(),
            card_present: true,
            atr_hex: atr_hex.map(str::to_owned),
            protocol: Some("T1".into()),
            candidate: candidate.then_some("FTCOS/ePass2003 ATR candidate"),
            state: "DEVICE_DETECTED",
            connection_error: None,
        };
        NativePcscProvider::descriptor(&device)
    }

    #[test]
    fn a_candidate_card_reports_pcsc_and_protocol_only() {
        let device = descriptor_for(Some("3B9F958131FE9F006646530510523971DF00001500006D"), true);
        assert_eq!(
            device.states,
            vec![
                CapabilityState::DeviceDetected,
                CapabilityState::ProtocolCandidate
            ]
        );
        assert!(!device.has_state(CapabilityState::NativeCertificateAvailable));
        assert_eq!(
            device.native.blocker,
            Some(NativeBlocker::ApplicationUnconfirmed)
        );
        assert!(!device.native.is_available());
    }

    #[test]
    fn certificate_access_is_refused_with_a_reason_not_an_empty_list() {
        let provider = NativePcscProvider::new();
        let fake = DeviceId::new(ProviderKind::NativePcsc, "not-plugged");
        // The refusal must be typed even when the reader is gone.
        assert_eq!(
            provider.certificates(&fake).unwrap_err(),
            ProviderError::DeviceRemoved
        );
        assert_eq!(
            provider
                .open_session(&fake, Credential::None)
                .err()
                .unwrap(),
            ProviderError::DeviceRemoved
        );
    }

    #[test]
    fn a_foreign_device_id_is_never_treated_as_native() {
        let provider = NativePcscProvider::new();
        let vendor = DeviceId::new(ProviderKind::VendorPkcs11, "module|1");
        assert_eq!(
            provider.certificates(&vendor).unwrap_err(),
            ProviderError::DeviceNotFound
        );
        assert!(!provider.is_present(&vendor).unwrap());
    }

    #[test]
    fn capabilities_claim_no_signing() {
        let capabilities = NativePcscProvider::new().capabilities();
        assert!(!capabilities.certificate_enumeration);
        assert!(!capabilities.key_association);
        assert!(!capabilities.session_lifecycle);
        assert_eq!(capabilities.signing, super::super::SigningCapability::None);
    }

    #[test]
    fn an_unknown_atr_is_not_a_candidate() {
        let device = descriptor_for(Some("3B8F8001804F0CA000000306030001000000006A"), false);
        assert_eq!(device.states, vec![CapabilityState::DeviceDetected]);
        assert_eq!(device.native.blocker, Some(NativeBlocker::AtrNotMatched));
    }
}
