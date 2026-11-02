//! Cross-architecture evidence probe for the USB-embedded middleware.
//!
//! `cargo run --example embedded_probe_x86`
//! extracts the reference installer, selects the x86 `fptca_v4.dll`, restores
//! its x86 companion layout and runs the 32-bit isolated worker with
//! `probe-evidence`. The same evidence contract and vendor baseline used by the
//! x64 path are applied. No PIN is requested and no signature is produced.
use digicore_signing::token::{
    embedded::{
        archive::{self, ArchiveLimits},
        resolver::verify_worker_evidence,
        trust,
    },
    remote::WorkerClient,
};
use std::path::{Path, PathBuf};

fn installer() -> PathBuf {
    std::env::var_os("DIGICORE_FPT_INSTALLER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"E:\fptca_v4_installer.exe"))
}

fn x86_worker() -> Option<PathBuf> {
    if let Some(configured) = std::env::var_os("DIGICORE_X86_TOKEN_WORKER") {
        let path = PathBuf::from(configured);
        return path.is_file().then_some(path);
    }
    [
        Path::new("src/token/worker/target/i686-pc-windows-msvc/release/digicore-signing-tool-token-worker.exe"),
        Path::new("target/i686-pc-windows-msvc/release/digicore-token-worker.exe"),
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|path| path.is_file())
}

fn main() {
    let installer = installer();
    if !installer.is_file() {
        eprintln!(
            "reference installer is not attached: {}",
            installer.display()
        );
        std::process::exit(2);
    }
    let Some(worker) = x86_worker() else {
        eprintln!(
            "no x86 worker found; build it with \
             `cargo build --release --target i686-pc-windows-msvc \
             --manifest-path src/token/worker/Cargo.toml` \
             or set DIGICORE_X86_TOKEN_WORKER"
        );
        std::process::exit(2);
    };
    let prepared = archive::extract_prepared(&installer, &ArchiveLimits::default())
        .unwrap_or_else(|error| panic!("extraction failed: {error}"));
    let candidate = prepared
        .report
        .candidates
        .iter()
        .find(|candidate| {
            candidate.architecture == "x86"
                && candidate
                    .sha256
                    .eq_ignore_ascii_case(trust::FPT_PKCS11_X86_SHA256)
        })
        .unwrap_or_else(|| panic!("the recorded x86 fptca_v4.dll payload was not found"));
    println!(
        "candidate: entry={} path={} sha256={} size={}",
        candidate.entry_id, candidate.archive_path, candidate.sha256, candidate.size
    );
    let module = prepared
        .prepare_module_dir_for(&candidate.sha256, "x86")
        .unwrap_or_else(|| panic!("could not restore the x86 module layout"));
    println!("module: {}", module.display());
    let worker = worker
        .canonicalize()
        .unwrap_or_else(|error| panic!("cannot resolve the x86 worker path: {error}"));
    let client = WorkerClient::new(&worker, &module)
        .unwrap_or_else(|error| panic!("cannot start the x86 worker: {error}"));
    let evidence = client
        .evidence(&candidate.sha256)
        .unwrap_or_else(|error| panic!("x86 worker failed: {error}"));
    println!(
        "worker: architecture={} moduleArchitecture={} initialized={} finalized={} elapsedMs={}",
        evidence.worker_architecture,
        evidence.architecture,
        evidence.initialized,
        evidence.finalized,
        evidence.elapsed_ms
    );
    if evidence.worker_architecture != "x86" || evidence.architecture != "x86" {
        panic!(
            "expected the x86 worker and module, got worker={} module={}",
            evidence.worker_architecture, evidence.architecture
        );
    }
    let baseline: Vec<String> = trust::FPT_VENDOR_BASELINE_FINGERPRINTS
        .iter()
        .map(|fingerprint| (*fingerprint).to_string())
        .collect();
    let certificates = verify_worker_evidence(&evidence, &module, &candidate.sha256, &baseline)
        .unwrap_or_else(|error| panic!("x86 evidence failed validation: {error}"));
    println!("certificates: {}", certificates.len());
    for certificate in &certificates {
        println!(
            "certificate: {} | {} | {}",
            certificate.fingerprint_sha256, certificate.serial, certificate.subject
        );
    }
    println!("evidence: x86 baseline matched");
}
