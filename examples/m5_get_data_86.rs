//! M5 hardware diagnostic — ONE plain read-only command, disabled by default.
//!
//! Sends exactly `00 CA 01 86 00` (GET DATA, tag 0x86) once and prints the status
//! word, the response length and the two policy bytes that OpenSC's ePass2003
//! driver uses to decide whether plain APDUs are allowed. It never sends
//! INITIALIZE UPDATE, never sends EXTERNAL AUTHENTICATE, never tries a key or a
//! PIN, and never continues to another operation.
//!
//! A successful response only tells us what the card reports about its own
//! policy. It does **not** grant permission to read certificates and does not
//! prove that secure-channel credentials are unnecessary.
//!
//! Exactly one ePass2003 reader must be present: an ambiguous match is refused
//! rather than guessed. Response contents are never printed (only status word,
//! length and the two policy bytes), and the card is released with `LeaveCard`
//! so the default `Drop` reset cannot occur.
//!
//! Usage (requires explicit approval every time):
//!   cargo run --example m5_get_data_86 -- --i-approve-read-only-86
//!
//! Exit codes: 0 sent and interpreted, 2 not approved, 1 transport error.
use pcsc::{Context, Disposition, Protocols, ReaderState, Scope, ShareMode, State};
use std::io::{self, Write};
use std::time::Duration;

/// The only command this binary can send.
const APPROVED_COMMAND: [u8; 5] = [0x00, 0xCA, 0x01, 0x86, 0x00];
const APPROVAL_FLAG: &str = "--i-approve-read-only-86";
const APPROVAL_PHRASE: &str = "SEND 00CA0186";
/// Reader name fragment verified in M1–M4 on this hardware.
const READER_MATCH: &str = "ePass2003Auto";

fn main() {
    let approved_flag = std::env::args().any(|arg| arg == APPROVAL_FLAG);
    println!("DigiCore M5 read-only diagnostic");
    println!("Command : 00 CA 01 86 00  (GET DATA, tag 0x86, plain CLA)");
    println!("Purpose : read the card's own secure-messaging policy indicator");
    println!("Sends   : this single command, once");
    println!("Never   : INITIALIZE UPDATE, EXTERNAL AUTHENTICATE, PIN, keys, writes");
    println!();
    if !approved_flag {
        println!("Refusing to run: this diagnostic is disabled by default.");
        println!("Re-run with {APPROVAL_FLAG} after reviewing what it sends.");
        std::process::exit(2);
    }
    print!("Type exactly '{APPROVAL_PHRASE}' to proceed: ");
    let _ = io::stdout().flush();
    let mut line = String::new();
    if io::stdin().read_line(&mut line).is_err() || line.trim() != APPROVAL_PHRASE {
        println!("Approval phrase did not match; nothing was sent.");
        std::process::exit(2);
    }

    match run() {
        Ok(()) => {}
        Err(error) => {
            eprintln!("diagnostic failed: {error}");
            std::process::exit(1);
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let context = Context::establish(Scope::User)?;
    let mut states: Vec<ReaderState> = context
        .list_readers_owned()?
        .iter()
        .map(|name| ReaderState::new(name.clone(), State::UNAWARE))
        .collect();
    if states.is_empty() {
        return Err("no PC/SC readers".into());
    }
    context.get_status_change(Duration::from_millis(500), &mut states)?;

    let target = states
        .iter()
        .filter(|state| {
            state.name().to_string_lossy().contains(READER_MATCH)
                && state.event_state().contains(State::PRESENT)
        })
        .collect::<Vec<_>>();
    // More than one matching reader means the operator's approved target is
    // ambiguous: refuse instead of guessing which card receives the command.
    if target.len() > 1 {
        return Err(format!(
            "{} readers match '{READER_MATCH}'; remove the ambiguity and re-run",
            target.len()
        )
        .into());
    }
    let target = target
        .first()
        .copied()
        .ok_or("the verified ePass2003 reader is not present")?;
    let reader_name = target.name().to_string_lossy().into_owned();
    println!("Reader  : {reader_name}");

    let card = context.connect(target.name(), ShareMode::Shared, Protocols::ANY)?;
    let mut buffer = [0u8; 260];
    let received = card.transmit(&APPROVED_COMMAND, &mut buffer)?;
    if received.len() < 2 {
        return Err("response shorter than a status word".into());
    }
    let split = received.len() - 2;
    let data = &received[..split];
    let sw = u16::from_be_bytes([received[split], received[split + 1]]);
    println!("Status  : {sw:04X}");
    println!("Data    : {} bytes (contents are not printed)", data.len());
    if data.len() > 16 {
        println!("Byte 14 : {:02X}", data[14]);
        println!("Byte 16 : {:02X}", data[16]);
        let plain_hint = data[14] == 0x84 && data[16] == 0x00;
        println!(
            "Policy  : {}",
            if plain_hint {
                "card reports the SM_PLAIN condition used by OpenSC (data[14]==0x84 && data[16]==0x00)"
            } else {
                "SM_PLAIN condition not reported; the driver would establish SCP01"
            }
        );
        println!();
        println!("Limitation: this is the card's own reported indicator. It does NOT");
        println!("authorise certificate access and does NOT prove that secure-channel");
        println!("credentials are unnecessary. Gate G4 remains blocked either way until");
        println!("legitimate credentials and a verified application layout exist.");
    } else {
        println!("Response too short to carry the policy indicator; nothing inferred.");
    }
    // Explicit, checked teardown with LeaveCard: `Drop` would reset the card.
    // No second command is ever sent.
    if let Err((_card, error)) = card.disconnect(Disposition::LeaveCard) {
        return Err(format!("card disconnect failed: {error}").into());
    }
    drop(context);
    println!("Disconnected cleanly (card left as found); no other command was sent.");
    Ok(())
}
