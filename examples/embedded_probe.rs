//! Hardware/offline vertical-slice probe for the USB-embedded path.
//!
//! `cargo run --example embedded_probe -- "FT ePass2003Auto 0"`
//! prints the verified PnP topology and the full resolver report. No PIN is
//! requested and no signature is produced.
use digicore_signing::token::embedded::{
    ResolveOptions, discover_topology, resolve, scan_installer,
};

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let topology = discover_topology();
    println!(
        "topology: {}",
        serde_json::to_string_pretty(&topology).unwrap_or_default()
    );
    let reader = arguments
        .first()
        .cloned()
        .or_else(|| topology.readers.first().cloned());
    let Some(reader) = reader else {
        eprintln!("no PC/SC reader was found");
        std::process::exit(2);
    };
    if let Some(volume) = topology.verified_for(&reader) {
        let installers = scan_installer(volume, &Default::default());
        println!(
            "installers: {}",
            serde_json::to_string_pretty(&installers).unwrap_or_default()
        );
    }
    let baseline: Vec<String> = std::env::var("DIGICORE_BASELINE")
        .ok()
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let mut options = ResolveOptions::reference_device();
    if !baseline.is_empty() {
        options.baseline_fingerprints = baseline;
    }
    let resolution = resolve(&reader, &topology, &options);
    println!(
        "report: {}",
        serde_json::to_string_pretty(&resolution.report).unwrap_or_default()
    );
    for certificate in &resolution.certificates {
        println!(
            "certificate: {} | {} | {}",
            certificate.fingerprint_sha256, certificate.serial, certificate.subject
        );
    }
    if resolution.report.status
        != digicore_signing::token::embedded::resolver::ResolutionStatus::Resolved
    {
        std::process::exit(1);
    }
}
