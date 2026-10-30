//! SCP01 secure-messaging foundation for the FTCOS/ePass2003 family.
//!
//! This module is deliberately **independent of any card, reader or vendor DLL**:
//! it turns plain APDUs into SCP01-wrapped APDUs, checks MACs, and owns the
//! session state machine. It never generates, guesses or stores authentication
//! keys â€” callers must supply legitimate key material obtained through an
//! authorised integration (see `M5_VENDOR_INTEGRATION_REQUIREMENTS.md`).
//!
//! # Variant and parameters (explicit)
//!
//! The implementation follows the pinned OpenSC `epass2003` driver
//! (`src/libopensc/card-epass2003.c`) for the **non-FIPS 2-key 3DES** profile:
//!
//! * session keys: 16-byte 2-key 3DES (`K1||K2`, used as `K1,K2,K1`), derived by
//!   single-block 3DES-ECB over a 16-byte derivation block built from the card
//!   and host randoms;
//! * card cryptogram: 3DES-CBC(S-ENC, IV=0) over `R_host â€– R_card â€– 0x80 â€– 0â€¦`,
//!   truncated to the last block, compared with the card's cryptogram;
//! * host cryptogram: the same construction over `R_card â€– R_host â€– 0x80 â€– 0â€¦`,
//!   sent in EXTERNAL AUTHENTICATE;
//! * EXTERNAL AUTHENTICATE MAC: 3DES-CBC(S-MAC, IV=0) over
//!   `84 82 03 00 10 â€– host_cryptogram â€– 80 00 00`, last block;
//! * command MAC: ISO 9797-1 algorithm 3 ("retail") with `K1 = S-MAC[0..8]`,
//!   `K2 = S-MAC[8..16]`, chained through an 8-byte ICV that is incremented for
//!   every command;
//! * command envelope: `CLA|0x0C`, TLVs `87` (encrypted data), `97` (Le) and
//!   `8E` (MAC), 2-key 3DES-CBC data encryption with IV=0.
//!
//! Everything firmware-specific â€” the application AID, the file layout and the
//! meaning of each file â€” is **out of scope here** and remains unverified.
//!
//! # What is verified
//!
//! The cryptographic primitives and the envelope are checked against vectors
//! produced by an independent implementation (Windows CNG/.NET 3DES) and by a
//! software card emulator in `#[cfg(test)]`. See `M5_SCP01_TEST_REPORT.md` for
//! the exact split between verified and firmware-specific behaviour.
use super::native_transport::Command;
use des::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use des::{Des, TdesEde2};
use zeroize::Zeroizing;

/// SCP01 block size for the 3DES profile.
pub const BLOCK: usize = 8;
/// Bit mask marking an APDU as secure-messaging wrapped.
pub const SM_CLA_MASK: u8 = 0x0C;
/// Tag carrying encrypted data in a wrapped command.
pub const TAG_DATA: u8 = 0x87;
/// Tag carrying the status word inside a wrapped response.
pub const TAG_STATUS: u8 = 0x99;
/// Tag carrying the MAC.
pub const TAG_MAC: u8 = 0x8E;
/// Separator byte that precedes encrypted data inside TLV `87`.
pub const DATA_SEPARATOR: u8 = 0x01;
/// ISO 7816 padding byte.
pub const PAD: u8 = 0x80;
/// Hard cap on any wrapped message this module will build or parse.
pub const MAX_MESSAGE: usize = 8192;

#[derive(Debug, PartialEq, Eq)]
pub enum Scp01Error {
    /// Key material has the wrong length or an invalid shape.
    InvalidKeys,
    /// The session is not in a state that permits this operation.
    InvalidState,
    /// The card cryptogram did not match: the card does not share our keys.
    CardCryptogramMismatch,
    /// The EXTERNAL AUTHENTICATE status word was not `9000`.
    AuthenticationRejected(u16),
    /// A MAC did not verify. Never treated as recoverable within a session.
    MacMismatch,
    /// The message was too short, too long, or its TLVs were inconsistent.
    MalformedMessage,
    /// The caller asked for more data than the bounded buffer allows.
    TooLarge,
    /// A response was replayed or out of sequence.
    Replay,
    /// The session was closed (or never established) and must not be reused.
    Closed,
    /// Feature outside the supported profile.
    Unsupported(&'static str),
}

/// Long-term SCP01 key material. Dropped memory is zeroised.
pub struct Scp01Keys {
    enc: Zeroizing<[u8; 16]>,
    mac: Zeroizing<[u8; 16]>,
}

impl Scp01Keys {
    /// Build key material from exactly 16 bytes per key (2-key 3DES).
    pub fn new(enc: [u8; 16], mac: [u8; 16]) -> Self {
        Self {
            enc: Zeroizing::new(enc),
            mac: Zeroizing::new(mac),
        }
    }

    /// Build from slices so callers cannot accidentally pass the wrong length.
    pub fn from_slices(enc: &[u8], mac: &[u8]) -> Result<Self, Scp01Error> {
        let enc: [u8; 16] = enc.try_into().map_err(|_| Scp01Error::InvalidKeys)?;
        let mac: [u8; 16] = mac.try_into().map_err(|_| Scp01Error::InvalidKeys)?;
        Ok(Self::new(enc, mac))
    }

    /// True when both halves are all-zero. Such material is never legitimate;
    /// the adapter refuses it so a misconfiguration cannot look like a session.
    pub fn is_degenerate(&self) -> bool {
        self.enc.iter().all(|b| *b == 0) || self.mac.iter().all(|b| *b == 0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// INITIALIZE UPDATE sent, waiting for the card's challenge.
    AwaitingCardChallenge,
    /// Challenges processed, waiting for the card to accept EXTERNAL AUTHENTICATE.
    AwaitingAuthentication,
    /// Both sides authenticated; wrapping and unwrapping are permitted.
    Authenticated,
    /// Session destroyed; no further use is legal.
    Closed,
}

/// Result of processing the card's INITIALIZE UPDATE response.
///
/// The host cryptogram is secret-derived: never log or persist it.
#[derive(Debug)]
pub struct Establishment {
    pub host_cryptogram: [u8; 8],
}

/// Data and true status word recovered from a wrapped response.
#[derive(Debug)]
pub struct UnwrappedResponse {
    pub data: Vec<u8>,
    pub status: u16,
}

/// One SCP01 host session. Not `Clone`, not `Send`-optional: it owns secrets.
pub struct Scp01Session {
    keys: Scp01Keys,
    host_random: [u8; 8],
    state: State,
    sk_enc: Zeroizing<[u8; 16]>,
    sk_mac: Zeroizing<[u8; 16]>,
    /// 8-byte MAC chaining value; laid out in a 16-byte buffer like the
    /// reference implementation, incremented from the low byte.
    icv: [u8; 16],
    /// Commands wrapped so far, for sequence reporting and overflow checks.
    sequence: u64,
    /// True once the response to the most recent command has been consumed.
    response_taken: bool,
    /// The MAC of the last command we sent, so a response cannot be replayed
    /// against a different command.
    last_command_mac: [u8; 8],
}

impl Scp01Session {
    /// Create a session with legitimate key material and a host random.
    pub fn new(keys: Scp01Keys, host_random: [u8; 8]) -> Result<Self, Scp01Error> {
        if keys.is_degenerate() {
            return Err(Scp01Error::InvalidKeys);
        }
        Ok(Self {
            keys,
            host_random,
            state: State::AwaitingCardChallenge,
            sk_enc: Zeroizing::new([0u8; 16]),
            sk_mac: Zeroizing::new([0u8; 16]),
            icv: [0u8; 16],
            sequence: 0,
            response_taken: true,
            last_command_mac: [0u8; 8],
        })
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// Number of commands wrapped in this session.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// INITIALIZE UPDATE: `80 50 00 00 08 â€– R_host`. No key is sent.
    pub fn initialize_update(&self) -> Result<Vec<u8>, Scp01Error> {
        if self.state != State::AwaitingCardChallenge {
            return Err(Scp01Error::InvalidState);
        }
        let command = Command::new(0x80, 0x50, 0x00, 0x00)
            .data(self.host_random.to_vec())
            .le(Some(0));
        command.encode().map_err(|_| Scp01Error::MalformedMessage)
    }

    /// Process the 28-byte INITIALIZE UPDATE data field (status word excluded):
    /// derive S-ENC/S-MAC, verify the card cryptogram, and compute the host
    /// cryptogram for EXTERNAL AUTHENTICATE.
    pub fn establish(
        &mut self,
        card_response: &[u8],
        card_status: u16,
    ) -> Result<Establishment, Scp01Error> {
        if self.state != State::AwaitingCardChallenge {
            return Err(Scp01Error::InvalidState);
        }
        if card_status != 0x9000 {
            self.close();
            return Err(Scp01Error::AuthenticationRejected(card_status));
        }
        if card_response.len() != 28 {
            self.close();
            return Err(Scp01Error::MalformedMessage);
        }
        let card = card_response;
        // Derivation block: card[16..20] â€– R_h[0..4] â€– card[12..16] â€– R_h[4..8].
        let mut derivation = [0u8; 16];
        derivation[0..4].copy_from_slice(&card[16..20]);
        derivation[4..8].copy_from_slice(&self.host_random[0..4]);
        derivation[8..12].copy_from_slice(&card[12..16]);
        derivation[12..16].copy_from_slice(&self.host_random[4..8]);
        *self.sk_enc = tdes2_ecb_encrypt_16(&self.keys.enc, &derivation);
        *self.sk_mac = tdes2_ecb_encrypt_16(&self.keys.mac, &derivation);

        let card_random: [u8; 8] = card[12..20].try_into().expect("checked length");

        // The card proves knowledge of the keys by returning this value.
        let card_cryptogram = cryptogram(
            &self.sk_enc,
            &self.host_random,
            &card_random,
            Order::HostFirst,
        );
        if card_cryptogram != card[20..28] {
            self.close();
            return Err(Scp01Error::CardCryptogramMismatch);
        }

        let host_cryptogram = cryptogram(
            &self.sk_enc,
            &self.host_random,
            &card_random,
            Order::CardFirst,
        );

        // EXTERNAL AUTHENTICATE carries host cryptogram â€– MAC; the ICV starts here.
        let mut mac_input = [0u8; 16];
        mac_input[0..5].copy_from_slice(&[0x84, 0x82, 0x03, 0x00, 0x10]);
        mac_input[5..13].copy_from_slice(&host_cryptogram);
        mac_input[13..16].copy_from_slice(&[PAD, 0x00, 0x00]);
        let block = tdes2_encrypt_block(&self.sk_mac, &mac_input);
        self.icv[0..8].copy_from_slice(&block[0..8]);
        // The envelope MAC is the last block of the same CBC computation.
        let mut chain = [0u8; 16];
        chain[0..8].copy_from_slice(&block);
        let second = tdes2_encrypt_block_cbc_step(&self.sk_mac, &chain[0..8], &mac_input[8..16]);
        self.icv[0..8].copy_from_slice(&second);

        self.state = State::AwaitingAuthentication;
        Ok(Establishment { host_cryptogram })
    }

    /// EXTERNAL AUTHENTICATE built from the cryptogram returned by `establish`.
    pub fn external_authenticate(
        &self,
        establishment: &Establishment,
    ) -> Result<Vec<u8>, Scp01Error> {
        if self.state != State::AwaitingAuthentication {
            return Err(Scp01Error::InvalidState);
        }
        let mut data = Vec::with_capacity(16);
        data.extend_from_slice(&establishment.host_cryptogram);
        data.extend_from_slice(&self.icv[0..8]);
        Command::new(0x84, 0x82, 0x03, 0x00)
            .data(data)
            .encode()
            .map_err(|_| Scp01Error::MalformedMessage)
    }

    /// Confirm the card accepted EXTERNAL AUTHENTICATE.
    pub fn confirm_authentication(&mut self, status: u16) -> Result<(), Scp01Error> {
        if self.state != State::AwaitingAuthentication {
            return Err(Scp01Error::InvalidState);
        }
        if status != 0x9000 {
            self.close();
            return Err(Scp01Error::AuthenticationRejected(status));
        }
        self.state = State::Authenticated;
        Ok(())
    }

    /// Wrap one plain command into the SCP01 envelope. Increments the ICV.
    pub fn wrap(&mut self, command: &Command) -> Result<Vec<u8>, Scp01Error> {
        self.require_authenticated()?;
        if command.data.len() > MAX_MESSAGE / 2 {
            return Err(Scp01Error::TooLarge);
        }
        let cla = command.cla | SM_CLA_MASK;

        // Data TLV: 87 | len | 01 | ciphertext.
        let mut data_tlv = Vec::new();
        if !command.data.is_empty() {
            let padded = pad_iso7816(&command.data);
            let cipher = tdes2_cbc_encrypt(&self.sk_enc, &padded);
            let value_len = 1 + cipher.len();
            data_tlv.push(TAG_DATA);
            if value_len > 0x7E {
                data_tlv.push(0x82);
                data_tlv.extend_from_slice(&(value_len as u16).to_be_bytes());
            } else {
                data_tlv.push(value_len as u8);
            }
            data_tlv.push(DATA_SEPARATOR);
            data_tlv.extend_from_slice(&cipher);
        }

        // Le TLV: 97 | len | Le.
        let mut le_tlv = Vec::new();
        if let Some(le) = command.le {
            le_tlv.push(0x97);
            if le > 0x7F {
                le_tlv.push(2);
                le_tlv.extend_from_slice(&le.to_be_bytes());
            } else {
                le_tlv.push(1);
                le_tlv.push(le as u8);
            }
        }

        let lc = data_tlv.len() + le_tlv.len() + 10;
        // A wrapped command above 255 bytes needs the extended-Lc' envelope.
        // Its MAC framing is not verified for this firmware, so it is refused
        // rather than guessed.
        if lc > 0xFF {
            return Err(Scp01Error::Unsupported("extended Lc' wrapping"));
        }

        // MAC input: header(4) â€– Lc'(1) â€– 0x80 padding(3) â€– TLVs â€– 0x80 padding,
        // so the first block is exactly 8 bytes, as in the reference.
        let header = vec![cla, command.ins, command.p1, command.p2, lc as u8];
        let mut mac_input = header.clone();
        mac_input.extend_from_slice(&[PAD, 0x00, 0x00]);
        mac_input.extend_from_slice(&data_tlv);
        mac_input.extend_from_slice(&le_tlv);
        let padded = pad_iso7816(&mac_input);

        self.advance_icv()?;
        let mac = retail_mac(&self.sk_mac, &self.icv[0..8], &padded);

        let mut out = Vec::with_capacity(5 + lc + 1);
        out.extend_from_slice(&header);
        out.extend_from_slice(&data_tlv);
        out.extend_from_slice(&le_tlv);
        out.push(TAG_MAC);
        out.push(8);
        out.extend_from_slice(&mac);
        if command.le.is_some() {
            out.push(0x00);
        }

        self.last_command_mac = mac;
        self.response_taken = false;
        self.sequence += 1;
        Ok(out)
    }

    /// Unwrap a wrapped response: verify MAC and inner status, then decrypt.
    ///
    /// The response must belong to the most recent `wrap`; a repeat is rejected
    /// as a replay. A non-`9000` outer status word means the card rejected the
    /// wrapped command before secure messaging; there is no payload then, and
    /// the status is returned unchanged without claiming MAC verification.
    pub fn unwrap(
        &mut self,
        response: &[u8],
        outer_status: u16,
    ) -> Result<UnwrappedResponse, Scp01Error> {
        self.require_authenticated()?;
        if self.response_taken {
            return Err(Scp01Error::Replay);
        }
        self.response_taken = true;
        if response.len() > MAX_MESSAGE {
            return Err(Scp01Error::TooLarge);
        }
        if outer_status != 0x9000 {
            return Ok(UnwrappedResponse {
                data: Vec::new(),
                status: outer_status,
            });
        }

        // Locate the MAC TLV; everything before it is MAC-protected.
        let (mac_offset, mac) = find_mac_tlv(response)?;
        let protected = &response[..mac_offset];
        let padded = pad_iso7816(protected);
        let expected = retail_mac(&self.sk_mac, &self.icv[0..8], &padded);
        if !constant_time_eq(&expected, mac) {
            self.close();
            return Err(Scp01Error::MacMismatch);
        }

        let status = match find_tlv(protected, TAG_STATUS)? {
            Some(tlv) if tlv.len() == 2 => u16::from_be_bytes([tlv[0], tlv[1]]),
            Some(_) => return Err(Scp01Error::MalformedMessage),
            None => outer_status,
        };

        let data = match find_tlv(protected, TAG_DATA)? {
            None => Vec::new(),
            Some(tlv) => {
                if tlv.len() < 2 || tlv[0] != DATA_SEPARATOR {
                    return Err(Scp01Error::MalformedMessage);
                }
                let plain = tdes2_cbc_decrypt(&self.sk_enc, &tlv[1..]);
                let plain = unpad_iso7816(&plain)?;
                if plain.len() > MAX_MESSAGE {
                    return Err(Scp01Error::TooLarge);
                }
                plain
            }
        };
        Ok(UnwrappedResponse { data, status })
    }

    /// Destroy the session: keys, ICV and chaining state are zeroised and no
    /// further operation is accepted.
    pub fn close(&mut self) {
        self.state = State::Closed;
        self.sk_enc.fill(0);
        self.sk_mac.fill(0);
        self.icv.fill(0);
        self.host_random.fill(0);
        self.last_command_mac.fill(0);
        self.sequence = 0;
        self.response_taken = true;
    }

    fn require_authenticated(&self) -> Result<(), Scp01Error> {
        match self.state {
            State::Authenticated => Ok(()),
            State::Closed => Err(Scp01Error::Closed),
            _ => Err(Scp01Error::InvalidState),
        }
    }

    /// Increment the 8-byte ICV; overflow destroys the session.
    fn advance_icv(&mut self) -> Result<(), Scp01Error> {
        for i in (0..8).rev() {
            if self.icv[i] == 0xFF {
                self.icv[i] = 0;
            } else {
                self.icv[i] += 1;
                return Ok(());
            }
        }
        self.close();
        Err(Scp01Error::Replay)
    }
}

impl Drop for Scp01Session {
    fn drop(&mut self) {
        self.close();
    }
}

#[derive(Clone, Copy)]
enum Order {
    HostFirst,
    CardFirst,
}

/// 3DES-CBC over `first â€– second â€– 0x80 â€– 0â€¦`; the last block is the cryptogram.
fn cryptogram(sk_enc: &[u8; 16], host: &[u8; 8], card: &[u8; 8], order: Order) -> [u8; 8] {
    let mut message = [0u8; 24];
    match order {
        Order::HostFirst => {
            message[0..8].copy_from_slice(host);
            message[8..16].copy_from_slice(card);
        }
        Order::CardFirst => {
            message[0..8].copy_from_slice(card);
            message[8..16].copy_from_slice(host);
        }
    }
    message[16] = PAD;
    let cipher = tdes2_cbc_encrypt(sk_enc, &message);
    cipher[16..24].try_into().expect("16+8 is the last block")
}

pub(crate) fn pad_iso7816(data: &[u8]) -> Vec<u8> {
    let mut padded = Vec::with_capacity(data.len() + BLOCK);
    padded.extend_from_slice(data);
    padded.push(PAD);
    while padded.len() % BLOCK != 0 {
        padded.push(0x00);
    }
    padded
}

fn unpad_iso7816(data: &[u8]) -> Result<Vec<u8>, Scp01Error> {
    let Some(position) = data.iter().rposition(|b| *b == PAD) else {
        return Err(Scp01Error::MalformedMessage);
    };
    // Only zero padding may follow the 0x80 marker.
    if data[position + 1..].iter().any(|b| *b != 0x00) {
        return Err(Scp01Error::MalformedMessage);
    }
    Ok(data[..position].to_vec())
}

fn find_tlv(message: &[u8], tag: u8) -> Result<Option<&[u8]>, Scp01Error> {
    let mut index = 0;
    while index < message.len() {
        let current = message[index];
        index += 1;
        if index >= message.len() {
            return Err(Scp01Error::MalformedMessage);
        }
        let mut length = message[index] as usize;
        index += 1;
        if length == 0x82 {
            if index + 2 > message.len() {
                return Err(Scp01Error::MalformedMessage);
            }
            length = u16::from_be_bytes([message[index], message[index + 1]]) as usize;
            index += 2;
        } else if length == 0x81 {
            if index + 1 > message.len() {
                return Err(Scp01Error::MalformedMessage);
            }
            length = message[index] as usize;
            index += 1;
        } else if length > 0x7F {
            return Err(Scp01Error::MalformedMessage);
        }
        if index + length > message.len() {
            return Err(Scp01Error::MalformedMessage);
        }
        if current == tag {
            return Ok(Some(&message[index..index + length]));
        }
        index += length;
    }
    Ok(None)
}

/// Returns (offset of the MAC TLV, MAC bytes).
fn find_mac_tlv(message: &[u8]) -> Result<(usize, &[u8]), Scp01Error> {
    let mut index = 0;
    while index < message.len() {
        let start = index;
        let tag = message[index];
        index += 1;
        if index >= message.len() {
            return Err(Scp01Error::MalformedMessage);
        }
        let mut length = message[index] as usize;
        index += 1;
        if length == 0x82 {
            if index + 2 > message.len() {
                return Err(Scp01Error::MalformedMessage);
            }
            length = u16::from_be_bytes([message[index], message[index + 1]]) as usize;
            index += 2;
        } else if length > 0x7F {
            return Err(Scp01Error::MalformedMessage);
        }
        if index + length > message.len() {
            return Err(Scp01Error::MalformedMessage);
        }
        if tag == TAG_MAC {
            if length != 8 {
                return Err(Scp01Error::MalformedMessage);
            }
            return Ok((start, &message[index..index + length]));
        }
        index += length;
    }
    Err(Scp01Error::MalformedMessage)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut difference = 0u8;
    for (x, y) in a.iter().zip(b) {
        difference |= x ^ y;
    }
    difference == 0
}

/// 3DES-ECB over exactly one 16-byte block pair (two independent blocks).
fn tdes2_ecb_encrypt_16(key: &[u8; 16], data: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&tdes2_encrypt_block(key, &data[0..8]));
    out[8..16].copy_from_slice(&tdes2_encrypt_block(key, &data[8..16]));
    out
}

fn tdes2_cipher(key: &[u8; 16]) -> TdesEde2 {
    TdesEde2::new_from_slice(key).expect("16-byte 2-key 3DES key")
}

fn tdes2_encrypt_block(key: &[u8; 16], block: &[u8]) -> [u8; 8] {
    let cipher = tdes2_cipher(key);
    let mut buffer = des::cipher::Block::<TdesEde2>::default();
    buffer.copy_from_slice(&block[..8]);
    cipher.encrypt_block(&mut buffer);
    let mut out = [0u8; 8];
    out.copy_from_slice(&buffer);
    out
}

/// One CBC step: encrypt `block` chained from `previous`.
fn tdes2_encrypt_block_cbc_step(key: &[u8; 16], previous: &[u8], block: &[u8]) -> [u8; 8] {
    let mut xor = [0u8; 8];
    for i in 0..8 {
        xor[i] = block[i] ^ previous[i];
    }
    tdes2_encrypt_block(key, &xor)
}

fn tdes2_decrypt_block(key: &[u8; 16], block: &[u8]) -> [u8; 8] {
    let cipher = tdes2_cipher(key);
    let mut buffer = des::cipher::Block::<TdesEde2>::default();
    buffer.copy_from_slice(&block[..8]);
    cipher.decrypt_block(&mut buffer);
    let mut out = [0u8; 8];
    out.copy_from_slice(&buffer);
    out
}

pub(crate) fn tdes2_cbc_encrypt(key: &[u8; 16], data: &[u8]) -> Vec<u8> {
    assert_eq!(data.len() % BLOCK, 0, "CBC input must be block aligned");
    let mut previous = [0u8; 8];
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.as_chunks::<BLOCK>().0 {
        let block = tdes2_encrypt_block_cbc_step(key, &previous, chunk);
        out.extend_from_slice(&block);
        previous = block;
    }
    out
}

pub(crate) fn tdes2_cbc_decrypt(key: &[u8; 16], data: &[u8]) -> Vec<u8> {
    assert_eq!(data.len() % BLOCK, 0, "CBC input must be block aligned");
    let mut previous = [0u8; 8];
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.as_chunks::<BLOCK>().0 {
        let plain = tdes2_decrypt_block(key, chunk);
        for i in 0..8 {
            out.push(plain[i] ^ previous[i]);
        }
        previous.copy_from_slice(chunk);
    }
    out
}

fn des_encrypt_block(key: &[u8], block: &[u8]) -> [u8; 8] {
    let cipher = Des::new_from_slice(&key[..8]).expect("8-byte DES key");
    let mut buffer = des::cipher::Block::<Des>::default();
    buffer.copy_from_slice(&block[..8]);
    cipher.encrypt_block(&mut buffer);
    let mut out = [0u8; 8];
    out.copy_from_slice(&buffer);
    out
}

fn des_decrypt_block(key: &[u8], block: &[u8]) -> [u8; 8] {
    let cipher = Des::new_from_slice(&key[..8]).expect("8-byte DES key");
    let mut buffer = des::cipher::Block::<Des>::default();
    buffer.copy_from_slice(&block[..8]);
    cipher.decrypt_block(&mut buffer);
    let mut out = [0u8; 8];
    out.copy_from_slice(&buffer);
    out
}

fn des_cbc_encrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
    let mut previous: [u8; 8] = iv[..8].try_into().expect("8-byte IV");
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.as_chunks::<BLOCK>().0 {
        let mut xor = [0u8; 8];
        for i in 0..8 {
            xor[i] = chunk[i] ^ previous[i];
        }
        let block = des_encrypt_block(key, &xor);
        out.extend_from_slice(&block);
        previous = block;
    }
    out
}

/// ISO 9797-1 algorithm 3 over already-padded data, chained from `icv`.
pub(crate) fn retail_mac(sk_mac: &[u8; 16], icv: &[u8], padded: &[u8]) -> [u8; 8] {
    let cbc = des_cbc_encrypt(&sk_mac[0..8], icv, padded);
    let last = &cbc[cbc.len() - 8..];
    let intermediate = des_decrypt_block(&sk_mac[8..16], last);
    des_encrypt_block(&sk_mac[0..8], &intermediate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::native_transport::Command;

    /// Published GP test keys, used only as test vectors. They are not
    /// credentials for any token and the adapter refuses them by policy.
    fn test_keys() -> Scp01Keys {
        Scp01Keys::from_slices(
            &hex::decode("404142434445464748494A4B4C4D4E4F").unwrap(),
            &hex::decode("505152535455565758595A5B5C5D5E5F").unwrap(),
        )
        .unwrap()
    }

    const HOST_RANDOM: [u8; 8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    const CARD_RANDOM: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

    /// 28-byte INITIALIZE UPDATE data field with a chosen card cryptogram.
    fn card_update(card_cryptogram: [u8; 8]) -> Vec<u8> {
        let mut response = vec![0u8; 28];
        response[12..20].copy_from_slice(&CARD_RANDOM);
        response[20..28].copy_from_slice(&card_cryptogram);
        response
    }

    /// Independent .NET/CNG 3DES implementation produced these values from the
    /// same published test keys; see M5_SCP01_TEST_REPORT.md.
    const V_SK_ENC: &str = "6a8bbc3e0a1f2381d2ca748c6caa2d3f";
    const V_SK_MAC: &str = "8b80dcc6976b791ccf08b1711a38c8c2";
    const V_CARD_CRYPTOGRAM: &str = "1acffd8a33dc7004";
    const V_HOST_CRYPTOGRAM: &str = "05757f5b4d19d6c4";
    const V_EXT_AUTH_MAC: &str = "6e50c570551acb21";
    const V_GETDATA_APDU: &str = "0cca01860d9701008e08e25116c442e7b7f700";
    const V_SELECT_APDU: &str = "0ca400001887090108eca85c55bb89ed9701008e0802b77ad1c7376e3f00";

    fn authenticated_session() -> Scp01Session {
        let mut session = Scp01Session::new(test_keys(), HOST_RANDOM).unwrap();
        let cryptogram: [u8; 8] = hex::decode(V_CARD_CRYPTOGRAM).unwrap().try_into().unwrap();
        session.establish(&card_update(cryptogram), 0x9000).unwrap();
        session.confirm_authentication(0x9000).unwrap();
        session
    }

    /// Build a card-side wrapped response using the session's derived keys.
    fn card_response(session: &Scp01Session, data: &[u8], status: u16) -> Vec<u8> {
        let mut out = Vec::new();
        if !data.is_empty() {
            let cipher = tdes2_cbc_encrypt(&session.sk_enc, &pad_iso7816(data));
            out.push(TAG_DATA);
            out.push((1 + cipher.len()) as u8);
            out.push(DATA_SEPARATOR);
            out.extend_from_slice(&cipher);
        }
        out.push(TAG_STATUS);
        out.push(2);
        out.extend_from_slice(&status.to_be_bytes());
        let mac = retail_mac(&session.sk_mac, &session.icv[0..8], &pad_iso7816(&out));
        out.push(TAG_MAC);
        out.push(8);
        out.extend_from_slice(&mac);
        out
    }

    #[test]
    fn independent_vectors_cover_key_derivation_cryptograms_and_macs() {
        let mut session = Scp01Session::new(test_keys(), HOST_RANDOM).unwrap();
        let card_cryptogram: [u8; 8] = hex::decode(V_CARD_CRYPTOGRAM).unwrap().try_into().unwrap();
        let establishment = session
            .establish(&card_update(card_cryptogram), 0x9000)
            .unwrap();

        assert_eq!(hex::encode(*session.sk_enc), V_SK_ENC);
        assert_eq!(hex::encode(*session.sk_mac), V_SK_MAC);
        assert_eq!(
            hex::encode(establishment.host_cryptogram),
            V_HOST_CRYPTOGRAM
        );
        assert_eq!(hex::encode(&session.icv[0..8]), V_EXT_AUTH_MAC);

        let apdu = session.external_authenticate(&establishment).unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(&hex::decode("8482030010").unwrap());
        expected.extend_from_slice(&establishment.host_cryptogram);
        expected.extend_from_slice(&hex::decode(V_EXT_AUTH_MAC).unwrap());
        assert_eq!(hex::encode(&apdu), hex::encode(&expected));
    }

    #[test]
    fn independent_vectors_cover_wrapped_commands_and_icv_chaining() {
        let mut session = authenticated_session();
        let get_data = Command::new(0x00, 0xCA, 0x01, 0x86).le(Some(0));
        assert_eq!(
            hex::encode(session.wrap(&get_data).unwrap()),
            V_GETDATA_APDU
        );

        // Second command: the ICV has advanced, so both the ciphertext and MAC
        // must match the chained vector.
        let select = Command::new(0x00, 0xA4, 0x00, 0x00)
            .data(hex::decode("a000000018").unwrap())
            .le(Some(0));
        assert_eq!(hex::encode(session.wrap(&select).unwrap()), V_SELECT_APDU);
        assert_eq!(session.sequence(), 2);
    }

    #[test]
    fn wrapped_responses_round_trip_and_report_the_inner_status() {
        let mut session = authenticated_session();
        session
            .wrap(&Command::new(0, 0xB0, 0, 0).le(Some(0x40)))
            .unwrap();
        let payload = hex::decode("3082010a0201").unwrap();
        let response = card_response(&session, &payload, 0x9000);
        let unwrapped = session.unwrap(&response, 0x9000).unwrap();
        assert_eq!(unwrapped.data, payload);
        assert_eq!(unwrapped.status, 0x9000);

        // A wrapped error status is reported without being treated as success.
        session
            .wrap(&Command::new(0, 0xB0, 0, 0).le(Some(0x40)))
            .unwrap();
        let failure = card_response(&session, &[], 0x6A82);
        let unwrapped = session.unwrap(&failure, 0x9000).unwrap();
        assert_eq!(unwrapped.status, 0x6A82);
        assert!(unwrapped.data.is_empty());
    }

    #[test]
    fn a_wrong_card_cryptogram_aborts_and_destroys_the_session() {
        let mut session = Scp01Session::new(test_keys(), HOST_RANDOM).unwrap();
        let wrong: [u8; 8] = [0xAA; 8];
        assert_eq!(
            session.establish(&card_update(wrong), 0x9000).unwrap_err(),
            Scp01Error::CardCryptogramMismatch
        );
        assert_eq!(session.state(), State::Closed);
        assert_eq!(
            session.initialize_update().unwrap_err(),
            Scp01Error::InvalidState
        );
    }

    #[test]
    fn a_tampered_response_mac_is_rejected_and_closes_the_session() {
        let mut session = authenticated_session();
        session
            .wrap(&Command::new(0, 0xB0, 0, 0).le(Some(0x40)))
            .unwrap();
        let mut response = card_response(&session, b"certificate", 0x9000);
        let mac_position = response.len() - 8;
        response[mac_position] ^= 0x01;
        assert_eq!(
            session.unwrap(&response, 0x9000).unwrap_err(),
            Scp01Error::MacMismatch
        );
        assert_eq!(session.state(), State::Closed);
    }

    #[test]
    fn replayed_and_truncated_responses_are_rejected() {
        let mut session = authenticated_session();
        session
            .wrap(&Command::new(0, 0xB0, 0, 0).le(Some(0x10)))
            .unwrap();
        let response = card_response(&session, b"data", 0x9000);
        assert!(session.unwrap(&response, 0x9000).is_ok());
        // Same bytes again: the response for this command was already consumed.
        assert_eq!(
            session.unwrap(&response, 0x9000).unwrap_err(),
            Scp01Error::Replay
        );

        let mut session = authenticated_session();
        session
            .wrap(&Command::new(0, 0xB0, 0, 0).le(Some(0x10)))
            .unwrap();
        assert_eq!(
            session.unwrap(&[0x87, 0x01], 0x9000).unwrap_err(),
            Scp01Error::MalformedMessage
        );
        let mut session = authenticated_session();
        session
            .wrap(&Command::new(0, 0xB0, 0, 0).le(Some(0x10)))
            .unwrap();
        assert_eq!(
            session.unwrap(&[0x8E, 0x08, 1, 2, 3], 0x9000).unwrap_err(),
            Scp01Error::MalformedMessage
        );
    }

    #[test]
    fn state_machine_refuses_operations_out_of_order() {
        let mut session = Scp01Session::new(test_keys(), HOST_RANDOM).unwrap();
        assert_eq!(
            session.wrap(&Command::new(0, 0xB0, 0, 0)).unwrap_err(),
            Scp01Error::InvalidState
        );
        assert_eq!(
            session.unwrap(&[], 0x9000).unwrap_err(),
            Scp01Error::InvalidState
        );
        let cryptogram: [u8; 8] = hex::decode(V_CARD_CRYPTOGRAM).unwrap().try_into().unwrap();
        let establishment = session.establish(&card_update(cryptogram), 0x9000).unwrap();
        // Not yet authenticated: still refused.
        assert_eq!(
            session.wrap(&Command::new(0, 0xB0, 0, 0)).unwrap_err(),
            Scp01Error::InvalidState
        );
        // The EXTERNAL AUTHENTICATE frame is only valid before confirmation.
        assert!(session.external_authenticate(&establishment).is_ok());
        session.confirm_authentication(0x9000).unwrap();
        assert_eq!(session.state(), State::Authenticated);
    }

    #[test]
    fn a_rejected_authentication_or_bad_status_closes_the_session() {
        let mut session = Scp01Session::new(test_keys(), HOST_RANDOM).unwrap();
        let cryptogram: [u8; 8] = hex::decode(V_CARD_CRYPTOGRAM).unwrap().try_into().unwrap();
        session.establish(&card_update(cryptogram), 0x9000).unwrap();
        assert_eq!(
            session.confirm_authentication(0x6982).unwrap_err(),
            Scp01Error::AuthenticationRejected(0x6982)
        );
        assert_eq!(session.state(), State::Closed);

        // A non-9000 outer status is surfaced without claiming MAC verification.
        let mut session = authenticated_session();
        session
            .wrap(&Command::new(0, 0xB0, 0, 0).le(Some(1)))
            .unwrap();
        let unwrapped = session.unwrap(&[], 0x6988).unwrap();
        assert_eq!(unwrapped.status, 0x6988);
        assert!(unwrapped.data.is_empty());
    }

    #[test]
    fn oversized_and_extended_wrapping_is_refused_rather_than_guessed() {
        let mut session = authenticated_session();
        let big = Command::new(0, 0xA4, 0, 0).data(vec![0u8; 250]);
        assert_eq!(
            session.wrap(&big).unwrap_err(),
            Scp01Error::Unsupported("extended Lc' wrapping")
        );
    }

    #[test]
    fn teardown_zeroises_secrets_and_refuses_reuse() {
        let mut session = authenticated_session();
        session.close();
        assert_eq!(session.state(), State::Closed);
        assert!(session.sk_enc.iter().all(|b| *b == 0));
        assert!(session.sk_mac.iter().all(|b| *b == 0));
        assert_eq!(
            session.wrap(&Command::new(0, 0xB0, 0, 0)).unwrap_err(),
            Scp01Error::Closed
        );
        assert_eq!(
            session.initialize_update().unwrap_err(),
            Scp01Error::InvalidState
        );
    }

    #[test]
    fn host_and_software_card_agree_on_the_handshake() {
        use super::card_side::EmulatedCard;
        let mut card = EmulatedCard::new(test_keys(), CARD_RANDOM, vec![]);
        let mut host = Scp01Session::new(test_keys(), HOST_RANDOM).unwrap();
        let (update, sw) = card.handle(&host.initialize_update().unwrap());
        assert_eq!(sw, 0x9000);
        let establishment = host.establish(&update, sw).unwrap();
        let external = host.external_authenticate(&establishment).unwrap();
        let (_, sw) = card.handle(&external);
        assert_eq!(sw, 0x9000, "card rejected EXTERNAL AUTHENTICATE");
        host.confirm_authentication(sw).unwrap();
    }

    #[test]
    fn degenerate_keys_are_refused() {
        let zero = Scp01Keys::new([0u8; 16], [0u8; 16]);
        assert!(Scp01Session::new(zero, HOST_RANDOM).is_err());
        let mixed = Scp01Keys::new([1u8; 16], [0u8; 16]);
        assert!(Scp01Session::new(mixed, HOST_RANDOM).is_err());
        assert!(Scp01Keys::from_slices(&[0u8; 15], &[0u8; 16]).is_err());
    }
}

/// Software card companion for the adapter tests. Compiled only under `cfg(test)`
/// so it can never reach a production binary or a real reader.
#[cfg(test)]
pub(crate) mod card_side {
    use super::*;

    pub struct EmulatedCard {
        keys: Scp01Keys,
        card_random: [u8; 8],
        sk_enc: [u8; 16],
        sk_mac: [u8; 16],
        icv: [u8; 8],
        authenticated: bool,
        /// Bytes returned by READ BINARY.
        pub file: Vec<u8>,
        /// Payload returned by GET DATA 0x86.
        pub policy: Vec<u8>,
        pub commands: u32,
    }

    impl EmulatedCard {
        pub fn new(keys: Scp01Keys, card_random: [u8; 8], file: Vec<u8>) -> Self {
            Self {
                keys,
                card_random,
                sk_enc: [0; 16],
                sk_mac: [0; 16],
                icv: [0; 8],
                authenticated: false,
                file,
                policy: vec![0u8; 32],
                commands: 0,
            }
        }

        pub fn handle(&mut self, apdu: &[u8]) -> (Vec<u8>, u16) {
            if apdu.len() < 4 {
                return (Vec::new(), 0x6700);
            }
            match (apdu[0], apdu[1]) {
                (0x80, 0x50) => self.initialize_update(apdu),
                (0x84, 0x82) => self.external_authenticate(apdu),
                (cla, _) if cla & SM_CLA_MASK == SM_CLA_MASK => self.wrapped(apdu),
                (0x00, 0xCA) if apdu[2] == 0x01 && apdu[3] == 0x86 => (self.policy.clone(), 0x9000),
                _ => (Vec::new(), 0x6D00),
            }
        }

        fn initialize_update(&mut self, apdu: &[u8]) -> (Vec<u8>, u16) {
            if apdu.len() < 13 {
                return (Vec::new(), 0x6700);
            }
            let host_random: [u8; 8] = apdu[5..13].try_into().expect("checked");
            let mut derivation = [0u8; 16];
            derivation[0..4].copy_from_slice(&self.card_random[4..8]);
            derivation[4..8].copy_from_slice(&host_random[0..4]);
            derivation[8..12].copy_from_slice(&self.card_random[0..4]);
            derivation[12..16].copy_from_slice(&host_random[4..8]);
            self.sk_enc = tdes2_ecb_encrypt_16(&self.keys.enc, &derivation);
            self.sk_mac = tdes2_ecb_encrypt_16(&self.keys.mac, &derivation);

            let card_cryptogram = cryptogram(
                &self.sk_enc,
                &host_random,
                &self.card_random,
                Order::HostFirst,
            );
            let host_cryptogram = cryptogram(
                &self.sk_enc,
                &host_random,
                &self.card_random,
                Order::CardFirst,
            );

            let mut mac_input = [0u8; 16];
            mac_input[0..5].copy_from_slice(&[0x84, 0x82, 0x03, 0x00, 0x10]);
            mac_input[5..13].copy_from_slice(&host_cryptogram);
            mac_input[13..16].copy_from_slice(&[PAD, 0x00, 0x00]);
            let cbc = tdes2_cbc_encrypt(&self.sk_mac, &mac_input);
            self.icv.copy_from_slice(&cbc[8..16]);

            let mut response = vec![0u8; 28];
            response[12..20].copy_from_slice(&self.card_random);
            response[20..28].copy_from_slice(&card_cryptogram);
            (response, 0x9000)
        }

        fn external_authenticate(&mut self, apdu: &[u8]) -> (Vec<u8>, u16) {
            if apdu.len() != 21 || apdu[4] != 16 {
                return (Vec::new(), 0x6700);
            }
            // The MAC over the EXTERNAL AUTHENTICATE data must match our ICV.
            let mut expected_input = [0u8; 16];
            expected_input[0..5].copy_from_slice(&[0x84, 0x82, 0x03, 0x00, 0x10]);
            expected_input[5..13].copy_from_slice(&apdu[5..13]);
            expected_input[13..16].copy_from_slice(&[PAD, 0x00, 0x00]);
            let cbc = tdes2_cbc_encrypt(&self.sk_mac, &expected_input);
            if cbc[8..16] != apdu[13..21] {
                return (Vec::new(), 0x6988);
            }
            self.authenticated = true;
            (Vec::new(), 0x9000)
        }

        fn wrapped(&mut self, apdu: &[u8]) -> (Vec<u8>, u16) {
            if !self.authenticated {
                return (Vec::new(), 0x6982);
            }
            let Some((lc_len, lc)) = command_length(apdu) else {
                return (Vec::new(), 0x6700);
            };
            let body_start = 4 + lc_len;
            if apdu.len() < body_start + lc {
                return (Vec::new(), 0x6700);
            }
            let body = &apdu[body_start..body_start + lc];
            // Increment before verifying, exactly like the host does.
            increment(&mut self.icv);
            let (mac_offset, mac) = match find_mac_tlv(body) {
                Ok(found) => found,
                Err(_) => return (Vec::new(), 0x6988),
            };
            // SCP01 covers the modified header and Lc', not just the TLVs.
            let mut mac_input = Vec::with_capacity(8 + mac_offset);
            mac_input.extend_from_slice(&apdu[0..5]);
            mac_input.extend_from_slice(&[PAD, 0x00, 0x00]);
            mac_input.extend_from_slice(&body[..mac_offset]);
            let expected = retail_mac(&self.sk_mac, &self.icv, &pad_iso7816(&mac_input));
            if expected != mac {
                return (Vec::new(), 0x6988);
            }
            self.commands += 1;

            let plain = match find_tlv(&body[..mac_offset], TAG_DATA) {
                Ok(Some(tlv)) if tlv.len() >= 2 && tlv[0] == DATA_SEPARATOR => {
                    let padded = tdes2_cbc_decrypt(&self.sk_enc, &tlv[1..]);
                    unpad_iso7816(&padded).unwrap_or_default()
                }
                _ => Vec::new(),
            };

            // The requested length travels in the wrapped Le TLV (0x97).
            let requested = match find_tlv(&body[..mac_offset], 0x97) {
                Ok(Some([single])) => *single as usize,
                Ok(Some(two)) if two.len() == 2 => u16::from_be_bytes([two[0], two[1]]) as usize,
                _ => 0x100,
            };
            let _ = &plain;
            let (data, status) = match apdu[1] {
                0xA4 => (Vec::new(), 0x9000),
                0xB0 => {
                    let offset = u16::from_be_bytes([apdu[2], apdu[3]]) as usize;
                    let want = if requested == 0 { 0x100 } else { requested };
                    let start = offset.min(self.file.len());
                    let end = (start + want).min(self.file.len());
                    (self.file[start..end].to_vec(), 0x9000)
                }
                _ => (Vec::new(), 0x6D00),
            };
            (self.wrap_response(&data, status), 0x9000)
        }

        fn wrap_response(&self, data: &[u8], status: u16) -> Vec<u8> {
            let mut out = Vec::new();
            if !data.is_empty() {
                let cipher = tdes2_cbc_encrypt(&self.sk_enc, &pad_iso7816(data));
                out.push(TAG_DATA);
                out.push((1 + cipher.len()) as u8);
                out.push(DATA_SEPARATOR);
                out.extend_from_slice(&cipher);
            }
            out.push(TAG_STATUS);
            out.push(2);
            out.extend_from_slice(&status.to_be_bytes());
            let mac = retail_mac(&self.sk_mac, &self.icv, &pad_iso7816(&out));
            out.push(TAG_MAC);
            out.push(8);
            out.extend_from_slice(&mac);
            out
        }
    }

    fn increment(icv: &mut [u8; 8]) {
        for i in (0..8).rev() {
            if icv[i] == 0xFF {
                icv[i] = 0;
            } else {
                icv[i] += 1;
                return;
            }
        }
    }

    fn command_length(apdu: &[u8]) -> Option<(usize, usize)> {
        let first = *apdu.get(4)? as usize;
        if first == 0 && apdu.len() >= 7 {
            let long = u16::from_be_bytes([apdu[5], apdu[6]]) as usize;
            return Some((3, long));
        }
        Some((1, first))
    }
}
