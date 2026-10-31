//! Read-only USB token scan for the reference machine.
//!
//! `cargo run --example usb_token_scan`
//!
//! Prints the tokens the desktop app would show, and the setup packages found
//! on each token's own volume. Nothing is executed: a setup package is only
//! listed. The middleware path runs only for a pinned profile, as it does in
//! the app, and no PIN is requested or used.
use digicore_signing::token::embedded::{middleware_status, readerless_tokens};

fn main() {
    println!("readerless tokens: {:?}", readerless_tokens());
    let statuses = middleware_status();
    if statuses.is_empty() {
        println!("no token found: no PC/SC reader and no USB volume with a setup package");
        return;
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&statuses).unwrap_or_default()
    );
}
