//! PC/SC-only discovery. ATR matches are hints, never permission to send APDUs.
use pcsc::{Context, Error, Protocols, ReaderState, Scope, ShareMode, State};
use serde::Serialize;
use std::time::Duration;

#[derive(Debug, Serialize)]
pub struct Device {
    pub reader: String,
    pub card_present: bool,
    pub atr_hex: Option<String>,
    pub protocol: Option<String>,
    pub candidate: Option<&'static str>,
    pub state: &'static str,
    pub connection_error: Option<String>,
}

// OpenSC's public ePass2003 ATR mask, used for classification only.
pub(crate) fn epass_atr_candidate(atr: &[u8]) -> bool {
    const VALUE: [u8; 23] = [
        0x3b, 0x9f, 0x95, 0x81, 0x31, 0xfe, 0x9f, 0, 0x66, 0x46, 0x53, 5, 0, 0, 0, 0x71, 0xdf, 0,
        0, 0, 0, 0, 0,
    ];
    const MASK: [u8; 23] = [
        255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 0, 0, 0, 255, 255, 255, 255, 0,
        0, 0, 0,
    ];
    atr.len() == VALUE.len()
        && atr
            .iter()
            .zip(VALUE)
            .zip(MASK)
            .all(|((&a, v), m)| a & m == v & m)
}

/// No vendor module, APDU, authentication, or persistent card changes.
/// True when PC/SC itself is not running. Windows stops the Smart Card
/// service when no reader is attached, and Linux has no pcscd until a reader
/// appears, so this means that no reader is there.
pub fn service_unavailable(error: &Error) -> bool {
    matches!(error, Error::NoService | Error::ServiceStopped)
}

pub fn discover_devices() -> Result<Vec<Device>, Error> {
    let ctx = Context::establish(Scope::User)?;
    let names = match ctx.list_readers_owned() {
        Ok(names) => names,
        Err(Error::NoReadersAvailable) => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut states: Vec<_> = names
        .iter()
        .map(|name| ReaderState::new(name.clone(), State::UNAWARE))
        .collect();
    if !states.is_empty() {
        ctx.get_status_change(Duration::ZERO, &mut states)?;
    }
    let mut devices = Vec::new();
    for (name, state) in names.iter().zip(states.iter()) {
        let present = state.event_state().contains(State::PRESENT);
        let mut atr = state.atr().to_vec();
        let mut protocol = None;
        let mut connection_error = None;
        if present {
            match ctx.connect(name, ShareMode::Shared, Protocols::ANY) {
                Ok(card) => match card.status2_owned() {
                    Ok(status) => {
                        atr = status.atr().to_vec();
                        protocol = status.protocol2().map(|p| format!("{p:?}"));
                    }
                    Err(error) => connection_error = Some(error.to_string()),
                },
                Err(error) => connection_error = Some(error.to_string()),
            }
        }
        let candidate = epass_atr_candidate(&atr).then_some("FTCOS/ePass2003 ATR candidate");
        devices.push(Device {
            reader: name.to_string_lossy().into_owned(),
            card_present: present,
            atr_hex: (!atr.is_empty()).then(|| hex::encode_upper(&atr)),
            protocol,
            candidate,
            state: if present {
                "DEVICE_DETECTED"
            } else {
                "NO_CARD"
            },
            connection_error,
        });
    }
    Ok(devices)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn atr_is_only_a_masked_candidate() {
        let atr = hex::decode("3B9F958131FE9F006646530510523971DF00001500006D").unwrap();
        assert!(epass_atr_candidate(&atr));
        assert!(!epass_atr_candidate(&atr[..22]));
        let mut other = atr;
        other[10] ^= 1;
        assert!(!epass_atr_candidate(&other));
    }
}
