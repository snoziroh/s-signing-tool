//! Bounded APDU transport primitives: ISO 7816 command encoding, response
//! parsing, response chaining and typed PC/SC errors.
//!
//! No command is constructed here beyond what a caller explicitly supplies, and
//! no caller in this crate can send an arbitrary APDU: the device adapter owns a
//! closed allowlist and is the only producer of `Command` values.
//!
//! Timeouts: `SCardTransmit` is a synchronous call that cannot be cancelled
//! portably. The deadline below is checked *around* the call only; it is not a
//! hard timeout and must not be described as enforced cancellation.
use std::time::{Duration, Instant};

/// Largest short-form data field (Lc fits in one byte).
pub const MAX_SHORT_DATA: usize = 255;
/// Largest response this crate will buffer from one command.
pub const MAX_RESPONSE: usize = 16 * 1024;
/// Default receive capacity for a single exchange.
pub const DEFAULT_RESPONSE_CAPACITY: usize = 4096;
/// Upper bound on `61xx` continuation rounds for one logical command.
pub const MAX_CHAIN_ROUNDS: usize = 16;

#[derive(Debug, PartialEq, Eq)]
pub enum TransportError {
    /// Command could not be encoded (bad field, oversized data).
    InvalidCommand,
    /// Card returned more data than the caller's bound allows.
    ResponseTooLarge,
    /// Card returned fewer than two bytes, so no status word exists.
    TruncatedResponse,
    /// Too many `61xx` continuations; the card is not making progress.
    ChainingLimit,
    /// The card left the reader.
    Removed,
    /// Another application holds the card exclusively.
    Busy,
    /// Operation was cancelled before dispatch.
    Cancelled,
    /// Deadline elapsed before or after dispatch (not a hard timeout).
    Timeout,
    /// Card was reset or a transaction aborted.
    Reset,
    /// Feature not supported by this transport or this card.
    Unsupported(&'static str),
    /// Underlying PC/SC failure that has no more specific mapping.
    Pcsc,
}

impl From<pcsc::Error> for TransportError {
    fn from(error: pcsc::Error) -> Self {
        match error {
            pcsc::Error::RemovedCard
            | pcsc::Error::NoSmartcard
            | pcsc::Error::ReaderUnavailable => Self::Removed,
            pcsc::Error::SharingViolation => Self::Busy,
            pcsc::Error::Cancelled
            | pcsc::Error::SystemCancelled
            | pcsc::Error::CancelledByUser => Self::Cancelled,
            pcsc::Error::Timeout => Self::Timeout,
            pcsc::Error::ResetCard => Self::Reset,
            _ => Self::Pcsc,
        }
    }
}

/// ISO 7816-3/4 command cases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Case {
    One,
    TwoShort,
    ThreeShort,
    FourShort,
    TwoExtended,
    ThreeExtended,
    FourExtended,
}

/// A plain (unwrapped) APDU. Field values are validated by `encode`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub cla: u8,
    pub ins: u8,
    pub p1: u8,
    pub p2: u8,
    pub data: Vec<u8>,
    pub le: Option<u16>,
}

impl Command {
    pub fn new(cla: u8, ins: u8, p1: u8, p2: u8) -> Self {
        Self {
            cla,
            ins,
            p1,
            p2,
            data: Vec::new(),
            le: None,
        }
    }

    pub fn data(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.data = data.into();
        self
    }

    pub fn le(mut self, le: Option<u16>) -> Self {
        self.le = le;
        self
    }

    /// Header only, as used when the command is wrapped into a secure-messaging
    /// envelope (the envelope supplies its own length byte).
    pub fn header(&self) -> [u8; 4] {
        [self.cla, self.ins, self.p1, self.p2]
    }

    pub fn case(&self) -> Result<Case, TransportError> {
        if self.data.len() > 0xFFFF {
            return Err(TransportError::InvalidCommand);
        }
        match (self.data.is_empty(), self.le.is_some()) {
            (true, false) => Ok(Case::One),
            (true, true) => Ok(if self.extended_for(true)? {
                Case::TwoExtended
            } else {
                Case::TwoShort
            }),
            (false, false) => Ok(if self.extended_for(false)? {
                Case::ThreeExtended
            } else {
                Case::ThreeShort
            }),
            (false, true) => Ok(if self.extended_for(true)? {
                Case::FourExtended
            } else {
                Case::FourShort
            }),
        }
    }

    fn extended_for(&self, with_le: bool) -> Result<bool, TransportError> {
        let data = self.data.len();
        if data > MAX_SHORT_DATA {
            return Ok(true);
        }
        // `Le` in 1-255 keeps the short form; 256 must be encoded as extended.
        if with_le
            && let Some(le) = self.le
            && le > 0xFF
        {
            return Ok(true);
        }
        Ok(false)
    }

    /// Encode the command in the shortest legal ISO 7816 form.
    ///
    /// `Le = 0` is encoded as `00`, meaning "256 bytes" in short form; callers
    /// that want "no Le" must leave `le` as `None`.
    pub fn encode(&self) -> Result<Vec<u8>, TransportError> {
        let case = self.case()?;
        let mut out = Vec::with_capacity(4 + 3 + self.data.len() + 2);
        out.extend_from_slice(&self.header());
        let le = self.le;
        match case {
            Case::One => {}
            Case::TwoShort => out.push(le.unwrap_or(0) as u8),
            Case::ThreeShort => {
                out.push(self.data.len() as u8);
                out.extend_from_slice(&self.data);
            }
            Case::FourShort => {
                out.push(self.data.len() as u8);
                out.extend_from_slice(&self.data);
                out.push(le.unwrap_or(0) as u8);
            }
            Case::TwoExtended => {
                out.push(0);
                out.extend_from_slice(&le.unwrap_or(0).to_be_bytes());
            }
            Case::ThreeExtended => {
                out.push(0);
                out.extend_from_slice(&(self.data.len() as u16).to_be_bytes());
                out.extend_from_slice(&self.data);
            }
            Case::FourExtended => {
                out.push(0);
                out.extend_from_slice(&(self.data.len() as u16).to_be_bytes());
                out.extend_from_slice(&self.data);
                if le != Some(0) {
                    out.extend_from_slice(&le.unwrap_or(0).to_be_bytes());
                }
            }
        }
        Ok(out)
    }

    /// Build a GET RESPONSE command (`00 C0 00 00 Le`) used for `61xx`.
    pub fn get_response(le: u8) -> Self {
        Self::new(0, 0xC0, 0, 0).le(Some(le as u16))
    }
}

/// A response with its status word separated from the data field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    data: Vec<u8>,
    sw: u16,
}

impl Response {
    pub fn new(data: Vec<u8>, sw: u16) -> Self {
        Self { data, sw }
    }

    pub fn parse(bytes: &[u8], capacity: usize) -> Result<Self, TransportError> {
        if bytes.len() > capacity || bytes.len() > MAX_RESPONSE {
            return Err(TransportError::ResponseTooLarge);
        }
        if bytes.len() < 2 {
            return Err(TransportError::TruncatedResponse);
        }
        let split = bytes.len() - 2;
        Ok(Self {
            data: bytes[..split].to_vec(),
            sw: u16::from_be_bytes([bytes[split], bytes[split + 1]]),
        })
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    pub fn into_data(self) -> Vec<u8> {
        self.data
    }

    pub fn sw(&self) -> u16 {
        self.sw
    }

    pub fn sw1(&self) -> u8 {
        (self.sw >> 8) as u8
    }

    pub fn sw2(&self) -> u8 {
        self.sw as u8
    }

    pub fn is_success(&self) -> bool {
        self.sw == 0x9000
    }

    /// `61xx`: more response bytes are available.
    pub fn more_available(&self) -> Option<u8> {
        (self.sw1() == 0x61).then(|| self.sw2())
    }

    /// `6Cxx`: wrong Le, the card reports the correct value.
    pub fn correct_le(&self) -> Option<u8> {
        (self.sw1() == 0x6C).then(|| self.sw2())
    }
}

/// Anything that can carry one APDU to a card.
pub trait Transport {
    /// Transmit `apdu`, buffering at most `capacity` response bytes.
    fn transmit(&mut self, apdu: &[u8], capacity: usize) -> Result<Vec<u8>, TransportError>;
}

/// PC/SC transport owning one `Card` handle. Dropping it releases the card.
pub struct PcscTransport {
    card: pcsc::Card,
}

impl PcscTransport {
    pub fn new(card: pcsc::Card) -> Self {
        Self { card }
    }

    pub fn card(&self) -> &pcsc::Card {
        &self.card
    }
}

impl Transport for PcscTransport {
    fn transmit(&mut self, apdu: &[u8], capacity: usize) -> Result<Vec<u8>, TransportError> {
        if apdu.len() < 4 || !(2..=MAX_RESPONSE).contains(&capacity) {
            return Err(TransportError::InvalidCommand);
        }
        let mut buffer = vec![0u8; capacity];
        let received = self
            .card
            .transmit(apdu, &mut buffer)
            .map_err(TransportError::from)?;
        if received.len() > capacity {
            return Err(TransportError::ResponseTooLarge);
        }
        Ok(received.to_vec())
    }
}

/// Deadline wrapper. Checks before dispatch and after completion; it never
/// interrupts `SCardTransmit` and therefore is not a hard timeout.
pub struct Deadline {
    at: Instant,
}

impl Deadline {
    pub fn after(timeout: Duration) -> Self {
        Self {
            at: Instant::now() + timeout,
        }
    }

    pub fn check(&self) -> Result<(), TransportError> {
        if Instant::now() >= self.at {
            Err(TransportError::Timeout)
        } else {
            Ok(())
        }
    }
}

/// Send one command and follow `61xx` continuations, up to `MAX_CHAIN_ROUNDS`.
///
/// `6Cxx` is returned to the caller unchanged: only a protocol layer that knows
/// the intended Le may legally re-issue the command with the corrected length.
pub fn exchange_chained<T: Transport + ?Sized>(
    transport: &mut T,
    command: &Command,
    capacity: usize,
    deadline: Option<&Deadline>,
) -> Result<Response, TransportError> {
    if let Some(deadline) = deadline {
        deadline.check()?;
    }
    let first = transport.transmit(&command.encode()?, capacity)?;
    let mut response = Response::parse(&first, capacity)?;
    let mut collected = response.data().to_vec();
    let mut rounds = 0;
    while let Some(le) = response.more_available() {
        rounds += 1;
        if rounds > MAX_CHAIN_ROUNDS {
            return Err(TransportError::ChainingLimit);
        }
        if let Some(deadline) = deadline {
            deadline.check()?;
        }
        let next = transport.transmit(&Command::get_response(le).encode()?, capacity)?;
        let next = Response::parse(&next, capacity)?;
        if collected.len() + next.data.len() > capacity {
            return Err(TransportError::ResponseTooLarge);
        }
        collected.extend_from_slice(&next.data);
        response = next;
    }
    if let Some(deadline) = deadline {
        deadline.check()?;
    }
    Ok(Response::new(collected, response.sw))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[test]
    fn encodes_every_case_in_the_shortest_form() {
        let one = Command::new(0x00, 0x84, 0, 0).encode().unwrap();
        assert_eq!(one, [0x00, 0x84, 0, 0]);

        let two = Command::new(0x00, 0xCA, 0x01, 0x86)
            .le(Some(0))
            .encode()
            .unwrap();
        assert_eq!(two, [0x00, 0xCA, 0x01, 0x86, 0x00]);

        let three = Command::new(0x00, 0xA4, 0, 0)
            .data(vec![0x01, 0x02])
            .encode()
            .unwrap();
        assert_eq!(three, [0x00, 0xA4, 0, 0, 0x02, 0x01, 0x02]);

        let four = Command::new(0x0C, 0xB0, 0, 0)
            .data(vec![0xAA; 3])
            .le(Some(0x10))
            .encode()
            .unwrap();
        assert_eq!(four, [0x0C, 0xB0, 0, 0, 0x03, 0xAA, 0xAA, 0xAA, 0x10]);
    }

    #[test]
    fn encodes_extended_lengths_and_rejects_oversized_data() {
        let ext = Command::new(0x00, 0xA4, 0, 0)
            .data(vec![0x11; 256])
            .le(Some(0x0100))
            .encode()
            .unwrap();
        assert_eq!(&ext[..7], &[0x00, 0xA4, 0, 0, 0x00, 0x01, 0x00]);
        assert_eq!(ext.len(), 4 + 3 + 256 + 2);
        assert_eq!(&ext[ext.len() - 2..], &[0x01, 0x00]);

        let huge = Command::new(0x00, 0xA4, 0, 0).data(vec![0u8; 0x10000]);
        assert_eq!(huge.encode(), Err(TransportError::InvalidCommand));
        assert!(matches!(
            Command::new(0x00, 0xA4, 0, 0).data(vec![0; 256]).case(),
            Ok(Case::ThreeExtended)
        ));
    }

    #[test]
    fn parses_status_words_and_their_meaning() {
        assert_eq!(
            Response::parse(&[0x01], 16).unwrap_err(),
            TransportError::TruncatedResponse
        );
        let ok = Response::parse(&[0xAA, 0xBB, 0x90, 0x00], 16).unwrap();
        assert_eq!(ok.data(), &[0xAA, 0xBB]);
        assert_eq!(ok.sw(), 0x9000);
        assert!(ok.is_success());
        assert_eq!(ok.more_available(), None);

        let more = Response::parse(&[0x61, 0x20], 16).unwrap();
        assert_eq!(more.more_available(), Some(0x20));
        let wrong_le = Response::parse(&[0x6C, 0x40], 16).unwrap();
        assert_eq!(wrong_le.correct_le(), Some(0x40));
        assert_eq!(wrong_le.more_available(), None);
    }

    #[test]
    fn enforces_the_caller_buffer_bound() {
        let bytes = vec![0u8; 40];
        assert_eq!(
            Response::parse(&bytes, 32).unwrap_err(),
            TransportError::ResponseTooLarge
        );
        assert!(Response::parse(&bytes, 40).is_ok());
        assert_eq!(
            Response::parse(&vec![0u8; MAX_RESPONSE + 1], MAX_RESPONSE + 1).unwrap_err(),
            TransportError::ResponseTooLarge
        );
    }

    struct Mock {
        replies: VecDeque<Vec<u8>>,
        sent: Vec<Vec<u8>>,
    }

    impl Transport for Mock {
        fn transmit(&mut self, apdu: &[u8], _capacity: usize) -> Result<Vec<u8>, TransportError> {
            self.sent.push(apdu.to_vec());
            self.replies
                .pop_front()
                .ok_or(TransportError::ResponseTooLarge)
        }
    }

    #[test]
    fn follows_sixty_one_chaining_and_reports_the_final_status() {
        let mut transport = Mock {
            replies: VecDeque::from(vec![
                vec![0xAA, 0x61, 0x02],
                vec![0xBB, 0x61, 0x01],
                vec![0xCC, 0x90, 0x00],
            ]),
            sent: Vec::new(),
        };
        let response =
            exchange_chained(&mut transport, &Command::new(0, 0xB0, 0, 0), 64, None).unwrap();
        assert_eq!(response.data(), &[0xAA, 0xBB, 0xCC]);
        assert!(response.is_success());
        assert_eq!(transport.sent.len(), 3);
        assert_eq!(transport.sent[1], [0x00, 0xC0, 0, 0, 0x02]);
        assert_eq!(transport.sent[2], [0x00, 0xC0, 0, 0, 0x01]);
    }

    #[test]
    fn chaining_stops_at_the_round_limit_and_respects_the_capacity() {
        let mut endless = Mock {
            replies: VecDeque::from(vec![vec![0x61, 0x01]; MAX_CHAIN_ROUNDS + 2]),
            sent: Vec::new(),
        };
        assert_eq!(
            exchange_chained(&mut endless, &Command::new(0, 0xB0, 0, 0), 64, None).unwrap_err(),
            TransportError::ChainingLimit
        );

        let mut big = Mock {
            replies: VecDeque::from(vec![vec![0u8; 40]]),
            sent: Vec::new(),
        };
        assert_eq!(
            exchange_chained(&mut big, &Command::new(0, 0xB0, 0, 0), 16, None).unwrap_err(),
            TransportError::ResponseTooLarge
        );
    }

    #[test]
    fn maps_pcsc_failures_and_honours_the_deadline_before_dispatch() {
        assert_eq!(
            TransportError::from(pcsc::Error::RemovedCard),
            TransportError::Removed
        );
        assert_eq!(
            TransportError::from(pcsc::Error::SharingViolation),
            TransportError::Busy
        );
        assert_eq!(
            TransportError::from(pcsc::Error::ResetCard),
            TransportError::Reset
        );
        let expired = Deadline::after(Duration::from_secs(0));
        let mut transport = Mock {
            replies: VecDeque::new(),
            sent: Vec::new(),
        };
        assert_eq!(
            exchange_chained(
                &mut transport,
                &Command::new(0, 0xB0, 0, 0),
                16,
                Some(&expired)
            )
            .unwrap_err(),
            TransportError::Timeout
        );
        assert!(transport.sent.is_empty(), "no dispatch after the deadline");
    }
}
