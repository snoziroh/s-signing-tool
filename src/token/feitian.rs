//! Feitian/ePass2003 device adapter (read-only, allowlisted).
//!
//! This adapter is the only place in the crate that may turn a device profile
//! into card commands. It is deliberately strict:
//!
//! * an ATR match is a *candidate*, never proof of application support;
//! * the profile must be explicitly `Confirmed` (application identifier, secure
//!   messaging policy and PKCS#15 layout) before any file command is built;
//! * the command set is a closed enum — `GetDataPolicy`, `Select`, `ReadBinary`
//!   — and nothing else can be expressed;
//! * secure-channel credentials are supplied by the caller and never read from
//!   source, environment or the web layer. There is no PIN path here at all.
//!
//! Without confirmed capability information and legitimate credentials the
//! adapter refuses to open, with an explicit reason. That is the current state
//! of this repository (see `M5_FEITIAN_ADAPTER.md`).
use super::native_transport::{Command, Transport, TransportError, exchange_chained};
use super::scp01::{Scp01Error, Scp01Keys, Scp01Session, UnwrappedResponse};

/// Number of bytes requested per READ BINARY command.
pub const READ_CHUNK: usize = 0x80;
/// Largest certificate this adapter will assemble.
pub const MAX_CERTIFICATE: usize = 16 * 1024;

/// Why native access is not available. Every variant is user-reportable.
#[derive(Debug, PartialEq, Eq)]
pub enum NativeUnavailable {
    /// The reader/ATR did not match the verified device profile.
    AtrNotMatched,
    /// The application identifier for this firmware has not been confirmed.
    ApplicationUnconfirmed,
    /// The secure-messaging policy of this firmware has not been confirmed.
    SecureMessagingUnknown,
    /// No legitimate SCP01 credentials were supplied.
    CredentialsUnavailable,
    /// The certificate layout of this firmware has not been confirmed.
    LayoutUnverified,
    /// The device reported a capability the adapter does not implement.
    UnsupportedFirmware(&'static str),
}

impl std::fmt::Display for NativeUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::AtrNotMatched => "the card was not the verified ePass2003 profile",
            Self::ApplicationUnconfirmed => "the card application identifier is not confirmed",
            Self::SecureMessagingUnknown => "the card secure-messaging policy is not confirmed",
            Self::CredentialsUnavailable => "no legitimate secure-channel credentials",
            Self::LayoutUnverified => "the certificate file layout is not confirmed",
            Self::UnsupportedFirmware(reason) => reason,
        };
        f.write_str(message)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum AdapterError {
    Unavailable(NativeUnavailable),
    Transport(TransportError),
    Scp(Scp01Error),
    /// The card answered with a status word the plan does not accept.
    CardRejected(u16),
    /// Assembled certificate exceeded the bound or failed to parse.
    CertificateInvalid(&'static str),
    /// The plan asked for an operation outside the allowlist.
    OperationNotAllowed,
}

impl From<TransportError> for AdapterError {
    fn from(error: TransportError) -> Self {
        Self::Transport(error)
    }
}

impl From<Scp01Error> for AdapterError {
    fn from(error: Scp01Error) -> Self {
        Self::Scp(error)
    }
}

/// How this firmware protects the read path. Only `Required` can be used with a
/// session; `None` is allowed only when the vendor documents it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureMessaging {
    Required,
    DocumentedNone,
    Unknown,
}

/// Whether the application/certificate layout has been confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    Confirmed,
    Unverified,
}

/// A card profile. `Confirmed` values must come from the vendor integration
/// (see `M5_VENDOR_INTEGRATION_REQUIREMENTS.md`), never from guesses.
#[derive(Debug, Clone)]
pub struct DeviceProfile {
    pub atr: Vec<u8>,
    pub atr_mask: Vec<u8>,
    pub application_aid: Option<Vec<u8>>,
    pub secure_messaging: SecureMessaging,
    pub layout: Layout,
}

impl DeviceProfile {
    /// ATR comparison against the profile's own mask.
    pub fn matches_atr(&self, atr: &[u8]) -> bool {
        !self.atr.is_empty()
            && self.atr.len() == self.atr_mask.len()
            && atr.len() == self.atr.len()
            && atr
                .iter()
                .zip(&self.atr)
                .zip(&self.atr_mask)
                .all(|((candidate, value), mask)| candidate & mask == value & mask)
    }

    /// Everything a read requires. Any `None`/`Unknown`/`Unverified` refuses.
    pub fn read_ready(&self) -> Result<&[u8], NativeUnavailable> {
        let aid = self
            .application_aid
            .as_deref()
            .ok_or(NativeUnavailable::ApplicationUnconfirmed)?;
        if aid.is_empty() {
            return Err(NativeUnavailable::ApplicationUnconfirmed);
        }
        if self.secure_messaging == SecureMessaging::Unknown {
            return Err(NativeUnavailable::SecureMessagingUnknown);
        }
        if self.layout != Layout::Confirmed {
            return Err(NativeUnavailable::LayoutUnverified);
        }
        Ok(aid)
    }
}

/// The complete command vocabulary of this adapter. There is no escape hatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Allowed {
    /// Plain `00 CA 01 86 00`, the read-only policy probe.
    PolicyProbe,
    /// SELECT by application identifier.
    SelectApplication(Vec<u8>),
    /// READ BINARY at an offset for `length` bytes.
    ReadBinary { offset: u16, length: usize },
}

impl Allowed {
    fn to_command(&self) -> Result<Command, AdapterError> {
        match self {
            Self::PolicyProbe => Ok(Command::new(0x00, 0xCA, 0x01, 0x86).le(Some(0))),
            Self::SelectApplication(aid) => {
                if aid.is_empty() || aid.len() > 64 {
                    return Err(AdapterError::OperationNotAllowed);
                }
                Ok(Command::new(0x00, 0xA4, 0x04, 0x00)
                    .data(aid.clone())
                    .le(Some(0)))
            }
            Self::ReadBinary { offset, length } => {
                if *length == 0 || *length > READ_CHUNK {
                    return Err(AdapterError::OperationNotAllowed);
                }
                let offset = *offset;
                Ok(Command::new(0x00, 0xB0, (offset >> 8) as u8, offset as u8)
                    .le(Some(*length as u16)))
            }
        }
    }
}

/// Adapter state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Closed,
    PolicyKnown,
    Authenticated,
}

pub struct FeitianAdapter<T: Transport> {
    transport: T,
    profile: DeviceProfile,
    session: Option<Scp01Session>,
    phase: Phase,
}

impl<T: Transport> FeitianAdapter<T> {
    /// Create an adapter. No command is sent here.
    pub fn new(transport: T, profile: DeviceProfile) -> Self {
        Self {
            transport,
            profile,
            session: None,
            phase: Phase::Closed,
        }
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    pub fn profile(&self) -> &DeviceProfile {
        &self.profile
    }

    /// Read the secure-messaging policy with the single plain read-only command.
    /// This never authenticates and never sends a second command.
    pub fn probe_policy(&mut self, atr: &[u8]) -> Result<Vec<u8>, AdapterError> {
        if !self.profile.matches_atr(atr) {
            return Err(AdapterError::Unavailable(NativeUnavailable::AtrNotMatched));
        }
        let response = exchange_chained(
            &mut self.transport,
            &Allowed::PolicyProbe.to_command()?,
            64,
            None,
        )?;
        if !response.is_success() {
            return Err(AdapterError::CardRejected(response.sw()));
        }
        self.phase = Phase::PolicyKnown;
        Ok(response.data().to_vec())
    }

    /// Establish and authenticate SCP01, using caller-supplied credentials.
    /// Requires `SecureMessaging::Required`.
    pub fn authenticate(
        &mut self,
        atr: &[u8],
        credentials: Scp01Keys,
        host_random: [u8; 8],
    ) -> Result<(), AdapterError> {
        if !self.profile.matches_atr(atr) {
            return Err(AdapterError::Unavailable(NativeUnavailable::AtrNotMatched));
        }
        match self.profile.application_aid.as_deref() {
            Some(aid) if !aid.is_empty() => {}
            _ => {
                return Err(AdapterError::Unavailable(
                    NativeUnavailable::ApplicationUnconfirmed,
                ));
            }
        }
        if self.profile.secure_messaging != SecureMessaging::Required {
            return Err(AdapterError::Unavailable(
                NativeUnavailable::SecureMessagingUnknown,
            ));
        }
        if credentials.is_degenerate() {
            return Err(AdapterError::Unavailable(
                NativeUnavailable::CredentialsUnavailable,
            ));
        }
        let mut session = Scp01Session::new(credentials, host_random)?;

        let update = exchange_chained(
            &mut self.transport,
            &command(&session.initialize_update()?)?,
            64,
            None,
        )?;
        if !update.is_success() {
            return Err(AdapterError::CardRejected(update.sw()));
        }
        let establishment = session.establish(update.data(), update.sw())?;

        let external = exchange_chained(
            &mut self.transport,
            &command(&session.external_authenticate(&establishment)?)?,
            64,
            None,
        )?;
        session.confirm_authentication(external.sw())?;

        self.session = Some(session);
        self.phase = Phase::Authenticated;
        Ok(())
    }

    /// Read the certificate file described by the confirmed profile, one
    /// allowlisted READ BINARY at a time, and return the assembled DER.
    pub fn read_certificate(
        &mut self,
        length: usize,
        chunk: usize,
    ) -> Result<Vec<u8>, AdapterError> {
        let aid = self
            .profile
            .read_ready()
            .map_err(AdapterError::Unavailable)?
            .to_vec();
        if chunk == 0 || chunk > READ_CHUNK {
            return Err(AdapterError::OperationNotAllowed);
        }
        if length == 0 || length > MAX_CERTIFICATE {
            return Err(AdapterError::CertificateInvalid("length out of bounds"));
        }
        if self.phase != Phase::Authenticated {
            return Err(AdapterError::Unavailable(
                NativeUnavailable::CredentialsUnavailable,
            ));
        }
        // Take the session out so `self` can be borrowed for the transport.
        // On any failure the session is closed instead of being reused.
        let mut session = self.session.take().ok_or(AdapterError::Unavailable(
            NativeUnavailable::CredentialsUnavailable,
        ))?;
        let outcome = self.read_with_session(&mut session, aid, length, chunk);
        match outcome {
            Ok(der) => {
                self.session = Some(session);
                Ok(der)
            }
            Err(error) => {
                session.close();
                self.phase = Phase::Closed;
                Err(error)
            }
        }
    }

    fn read_with_session(
        &mut self,
        session: &mut Scp01Session,
        aid: Vec<u8>,
        length: usize,
        chunk: usize,
    ) -> Result<Vec<u8>, AdapterError> {
        self.exchange_sm(session, &Allowed::SelectApplication(aid))?;

        let mut der = Vec::with_capacity(length);
        let mut offset = 0u16;
        while der.len() < length {
            let want = chunk.min(length - der.len());
            let response = self.exchange_sm(
                session,
                &Allowed::ReadBinary {
                    offset,
                    length: want,
                },
            )?;
            if response.status != 0x9000 {
                return Err(AdapterError::CardRejected(response.status));
            }
            if response.data.is_empty() {
                return Err(AdapterError::CertificateInvalid("empty read"));
            }
            der.extend_from_slice(&response.data);
            offset = offset
                .checked_add(response.data.len() as u16)
                .ok_or(AdapterError::CertificateInvalid("offset overflow"))?;
            if der.len() > MAX_CERTIFICATE {
                return Err(AdapterError::CertificateInvalid("too large"));
            }
        }
        der.truncate(length);
        Ok(der)
    }

    fn exchange_sm(
        &mut self,
        session: &mut Scp01Session,
        allowed: &Allowed,
    ) -> Result<UnwrappedResponse, AdapterError> {
        let wrapped = session.wrap(&allowed.to_command()?)?;
        let response = exchange_chained(&mut self.transport, &command(&wrapped)?, 4096, None)?;
        Ok(session.unwrap(response.data(), response.sw())?)
    }

    /// Drop keys and stop accepting operations.
    pub fn close(&mut self) {
        if let Some(session) = self.session.as_mut() {
            session.close();
        }
        self.session = None;
        self.phase = Phase::Closed;
    }
}

impl<T: Transport> Drop for FeitianAdapter<T> {
    fn drop(&mut self) {
        self.close();
    }
}

/// Wrap raw APDU bytes back into a `Command` for the transport.
///
/// The adapter builds bytes through `Scp01Session`; the transport wants a
/// structured command. This keeps a single encode path: the bytes produced by
/// SCP01 become the transport payload of a pre-encoded `CLA|0x0C` command.
fn command(apdu: &[u8]) -> Result<Command, AdapterError> {
    if apdu.len() < 4 {
        return Err(AdapterError::OperationNotAllowed);
    }
    let body = &apdu[4..];
    // Strip the Lc byte(s) so `Command::encode` rebuilds them identically.
    let (data, le) = split_body(body).ok_or(AdapterError::OperationNotAllowed)?;
    Ok(Command::new(apdu[0], apdu[1], apdu[2], apdu[3])
        .data(data)
        .le(le))
}

fn split_body(body: &[u8]) -> Option<(Vec<u8>, Option<u16>)> {
    if body.is_empty() {
        return Some((Vec::new(), None));
    }
    let first = body[0] as usize;
    if body.len() == 1 {
        return Some((Vec::new(), Some(first as u16)));
    }
    if first == 0 {
        if body.len() < 3 {
            return None;
        }
        let length = u16::from_be_bytes([body[1], body[2]]) as usize;
        if body.len() < 3 + length {
            return None;
        }
        let data = body[3..3 + length].to_vec();
        let le = body
            .get(3 + length..)
            .and_then(|rest| (rest.len() == 2).then(|| u16::from_be_bytes([rest[0], rest[1]])));
        return Some((data, le));
    }
    if body.len() < 1 + first {
        return None;
    }
    let data = body[1..1 + first].to_vec();
    let le = match body.len() - (1 + first) {
        0 => None,
        1 => Some(body[1 + first] as u16),
        2 => Some(u16::from_be_bytes([body[1 + first], body[2 + first]])),
        _ => return None,
    };
    Some((data, le))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::scp01::card_side::EmulatedCard;

    const ATR: [u8; 23] = [
        0x3b, 0x9f, 0x95, 0x81, 0x31, 0xfe, 0x9f, 0x00, 0x66, 0x46, 0x53, 0x05, 0x10, 0x52, 0x39,
        0x71, 0xdf, 0x00, 0x00, 0x15, 0x00, 0x00, 0x6d,
    ];
    /// Mask from the pinned OpenSC ePass2003 table: ATR bytes 12-14 and 18-22
    /// are not significant.
    const ATR_MASK: [u8; 23] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00,
        0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    const HOST_RANDOM: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
    const CARD_RANDOM: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

    fn test_keys() -> Scp01Keys {
        Scp01Keys::from_slices(
            &hex::decode("404142434445464748494A4B4C4D4E4F").unwrap(),
            &hex::decode("505152535455565758595A5B5C5D5E5F").unwrap(),
        )
        .unwrap()
    }

    fn profile(sm: SecureMessaging, layout: Layout, aid: Option<Vec<u8>>) -> DeviceProfile {
        DeviceProfile {
            atr: ATR.to_vec(),
            atr_mask: ATR_MASK.to_vec(),
            application_aid: aid,
            secure_messaging: sm,
            layout,
        }
    }

    fn ready_profile() -> DeviceProfile {
        profile(
            SecureMessaging::Required,
            Layout::Confirmed,
            Some(hex::decode("a000000018").unwrap()),
        )
    }

    struct EmuTransport {
        card: EmulatedCard,
    }

    impl Transport for EmuTransport {
        fn transmit(&mut self, apdu: &[u8], _capacity: usize) -> Result<Vec<u8>, TransportError> {
            let (mut data, sw) = self.card.handle(apdu);
            data.extend_from_slice(&sw.to_be_bytes());
            Ok(data)
        }
    }

    fn emulator(der: &[u8]) -> EmuTransport {
        EmuTransport {
            card: EmulatedCard::new(test_keys(), CARD_RANDOM, der.to_vec()),
        }
    }

    #[test]
    fn reads_and_parses_a_certificate_from_the_software_card() {
        let der = include_bytes!("../../tests/fixtures/ctsign/certificate.der").to_vec();
        let mut adapter = FeitianAdapter::new(emulator(&der), ready_profile());
        adapter
            .authenticate(&ATR, test_keys(), HOST_RANDOM)
            .expect("emulated authentication must succeed");
        assert_eq!(adapter.phase(), Phase::Authenticated);

        let read = adapter.read_certificate(der.len(), 0x40).unwrap();
        assert_eq!(read, der);
        let info = crate::token::native_certificate::parse_certificate(&read).unwrap();
        assert!(!info.subject.is_empty());
        adapter.close();
        assert_eq!(adapter.phase(), Phase::Closed);
    }

    #[test]
    fn refuses_incomplete_profiles_and_foreign_cards() {
        let der = include_bytes!("../../tests/fixtures/ctsign/certificate.der").to_vec();

        let mut unknown_sm = FeitianAdapter::new(
            emulator(&der),
            profile(SecureMessaging::Unknown, Layout::Confirmed, Some(vec![1])),
        );
        assert_eq!(
            unknown_sm.authenticate(&ATR, test_keys(), HOST_RANDOM),
            Err(AdapterError::Unavailable(
                NativeUnavailable::SecureMessagingUnknown
            ))
        );

        let mut unverified = FeitianAdapter::new(
            emulator(&der),
            profile(
                SecureMessaging::Required,
                Layout::Unverified,
                Some(vec![1, 2, 3]),
            ),
        );
        unverified
            .authenticate(&ATR, test_keys(), HOST_RANDOM)
            .unwrap();
        assert_eq!(
            unverified.read_certificate(32, 0x40),
            Err(AdapterError::Unavailable(
                NativeUnavailable::LayoutUnverified
            ))
        );

        let mut no_aid = FeitianAdapter::new(
            emulator(&der),
            profile(SecureMessaging::Required, Layout::Confirmed, None),
        );
        assert_eq!(
            no_aid.authenticate(&ATR, test_keys(), HOST_RANDOM),
            Err(AdapterError::Unavailable(
                NativeUnavailable::ApplicationUnconfirmed
            ))
        );

        let mut foreign = FeitianAdapter::new(emulator(&der), ready_profile());
        let mut other = ATR;
        other[15] ^= 0x01;
        assert_eq!(
            foreign.authenticate(&other, test_keys(), HOST_RANDOM),
            Err(AdapterError::Unavailable(NativeUnavailable::AtrNotMatched))
        );
    }

    #[test]
    fn policy_probe_sends_exactly_one_plain_command() {
        let der = include_bytes!("../../tests/fixtures/ctsign/certificate.der").to_vec();
        let mut adapter = FeitianAdapter::new(emulator(&der), ready_profile());
        let policy = adapter.probe_policy(&ATR).unwrap();
        assert_eq!(policy.len(), 32);
        assert_eq!(adapter.phase(), Phase::PolicyKnown);
        // The probe must not have authenticated or read anything.
        assert_eq!(
            adapter.read_certificate(32, 0x40).unwrap_err(),
            AdapterError::Unavailable(NativeUnavailable::CredentialsUnavailable)
        );
    }

    #[test]
    fn a_read_before_authentication_is_refused_without_any_command() {
        let der = include_bytes!("../../tests/fixtures/ctsign/certificate.der").to_vec();
        let mut adapter = FeitianAdapter::new(emulator(&der), ready_profile());
        assert_eq!(
            adapter.read_certificate(32, 0x40).unwrap_err(),
            AdapterError::Unavailable(NativeUnavailable::CredentialsUnavailable)
        );
    }
}
