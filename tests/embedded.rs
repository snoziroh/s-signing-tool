//! Real-path tests for the USB-embedded middleware slice.
//!
//! Hardware tests skip themselves when the reference token or drive is absent;
//! they never claim a certificate read without the worker evidence.
use digicore_signing::token::{
    embedded::{
        archive::{self, ArchiveLimits},
        resolver::{self, ResolutionStatus},
        topology,
    },
    remote::WorkerClient,
};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

fn sha256(path: &Path) -> String {
    let mut file = std::fs::File::open(path).unwrap();
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        use std::io::Read;
        let read = file.read(&mut buffer).unwrap();
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    hex::encode(hasher.finalize())
}

fn worker() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_digicore-token-worker"))
}

#[test]
fn worker_rejects_a_hash_mismatch_before_loading() {
    let module = worker();
    let client = WorkerClient::new(&module, &module).unwrap();
    let expected = "00".repeat(32);
    let evidence = client.evidence(&expected).unwrap();
    assert_eq!(evidence.protocol, 1);
    assert!(!evidence.function_list_loaded);
    assert!(evidence.error.unwrap().contains("changed"));
}

#[test]
fn worker_refuses_a_library_without_pkcs11_exports() {
    let module = worker();
    let client = WorkerClient::new(&module, &module).unwrap();
    let evidence = client.evidence(&sha256(&module)).unwrap();
    assert!(!evidence.function_list_loaded || !evidence.initialized);
    assert!(evidence.error.is_some());
}

fn reference_installer() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("DIGICORE_FPT_INSTALLER") {
        let path = PathBuf::from(path);
        return path.is_file().then_some(path);
    }
    let path = PathBuf::from(r"E:\fptca_v4_installer.exe");
    path.is_file().then_some(path)
}

#[test]
#[ignore = "requires the reference USB token and packaged 7-Zip/worker; read-only"]
fn usb_resolution_keeps_verified_module_until_the_session_ends() {
    let topology = topology::discover();
    let volume = topology
        .volumes
        .iter()
        .find(|v| {
            v.status == topology::AssociationStatus::Verified
                && digicore_signing::token::embedded::setup::inventory(&v.drive).is_token_volume()
        })
        .expect("no verified token setup volume");
    let resolution = resolver::resolve(
        &volume.reader,
        &topology,
        &resolver::ResolveOptions::default(),
    );
    assert_eq!(
        resolution.report.status,
        ResolutionStatus::Resolved,
        "{:?}",
        resolution.report.errors
    );
    let selected = resolution.report.selected_module.as_ref().unwrap();
    let module = PathBuf::from(&selected.path);
    assert!(module.is_file());
    assert!(!resolution.certificates.is_empty());
    let client = WorkerClient::for_module(&module)
        .unwrap()
        .expect("worker missing");
    let evidence = client.evidence(&selected.sha256).unwrap();
    assert!(
        !resolver::verify_worker_evidence(&evidence, &module, &selected.sha256, &[])
            .unwrap()
            .is_empty()
    );
    drop(resolution);
    assert!(
        !module.exists(),
        "staged middleware must be cleaned after the last owner drops"
    );
}

#[test]
fn worker_timeout_is_bounded_and_kills_the_child() {
    let module = worker();
    let client = WorkerClient::new(&module, &module).unwrap();
    let error = client
        .run_test_mode("test-hang", std::time::Duration::from_millis(200))
        .unwrap_err();
    assert!(error.to_string().contains("timed out"), "{error}");
}

#[test]
fn worker_crash_is_an_error_not_a_retry() {
    let module = worker();
    let client = WorkerClient::new(&module, &module).unwrap();
    let error = client
        .run_test_mode("test-crash", std::time::Duration::from_secs(5))
        .unwrap_err();
    let text = error.to_string();
    assert!(
        text.contains("failed") || text.contains("timed out") || text.contains("worker"),
        "{text}"
    );
}

#[test]
fn a_module_removed_before_the_worker_starts_cannot_be_loaded() {
    let worker = worker();
    let temporary = std::env::temp_dir().join(format!(
        "digicore-module-removal-{}.dll",
        std::process::id()
    ));
    std::fs::copy(&worker, &temporary).unwrap();
    let client = WorkerClient::new(&worker, &temporary).unwrap();
    std::fs::remove_file(&temporary).unwrap();
    let error = client.tokens().unwrap_err();
    assert!(error.to_string().contains("failed") || error.to_string().contains("missing"));
}

#[test]
fn reference_nsis_extraction_preserves_duplicate_names_and_architectures() {
    let Some(installer) = reference_installer() else {
        eprintln!("skipping: reference installer is not attached");
        return;
    };
    let report = archive::extract_and_inspect(&installer, &ArchiveLimits::default()).unwrap();
    assert_eq!(report.archive_entries, 43);
    assert_eq!(report.candidate_count, 5);
    let x86 = report
        .candidates
        .iter()
        .find(|candidate| candidate.architecture == "x86" && candidate.size == 877_280)
        .expect("the x86 duplicate payload");
    let x64 = report
        .candidates
        .iter()
        .find(|candidate| candidate.architecture == "x64" && candidate.size == 1_432_800)
        .expect("the x64 duplicate payload");
    let canonical = report
        .candidates
        .iter()
        .find(|candidate| {
            candidate
                .archive_path
                .to_ascii_lowercase()
                .ends_with("\\fptca_v4.dll")
                && candidate.architecture == "x64"
        })
        .expect("the canonical x64 fptca_v4.dll entry");
    assert!(x86.pkcs11_entrypoint_hint);
    assert!(x64.pkcs11_entrypoint_hint);
    assert!(x86.duplicate_group_size >= 2);
    assert_eq!(canonical.sha256, x64.sha256);
    assert!(canonical.duplicate_group_size >= 2);
    assert!(
        canonical
            .identical_to
            .iter()
            .any(|alias| alias.to_ascii_lowercase().contains("fptca_v464")),
        "{:?}",
        canonical.identical_to
    );
    assert!(report.stage_cleaned);
    assert!(!installer.with_extension("extracted").exists());
    let _ = sha256(&installer);
}

fn x86_worker() -> Option<PathBuf> {
    if let Some(configured) = std::env::var_os("DIGICORE_X86_TOKEN_WORKER") {
        let path = PathBuf::from(configured);
        return path.is_file().then_some(path);
    }
    [
        PathBuf::from(
            "src/token/worker/target/i686-pc-windows-msvc/release/digicore-signing-tool-token-worker.exe",
        ),
        PathBuf::from("target/i686-pc-windows-msvc/release/digicore-token-worker.exe"),
    ]
    .into_iter()
    .find(|path| path.is_file())
}

#[test]
fn reference_x86_payload_passes_the_same_evidence_contract() {
    let Some(installer) = reference_installer() else {
        eprintln!("skipping x86 evidence: reference installer is not attached");
        return;
    };
    let Some(worker) = x86_worker() else {
        eprintln!("skipping x86 evidence: build the i686 worker or set DIGICORE_X86_TOKEN_WORKER");
        return;
    };
    let prepared = archive::extract_prepared(&installer, &ArchiveLimits::default()).unwrap();
    let candidate = prepared
        .report
        .candidates
        .iter()
        .find(|candidate| {
            candidate.architecture == "x86"
                && candidate.sha256.eq_ignore_ascii_case(
                    digicore_signing::token::embedded::trust::FPT_PKCS11_X86_SHA256,
                )
        })
        .expect("the recorded x86 fptca_v4.dll payload");
    let module = prepared
        .prepare_module_dir_for(&candidate.sha256, "x86")
        .expect("x86 companion layout");
    let worker = std::fs::canonicalize(&worker).unwrap();
    let client = WorkerClient::new(&worker, &module).unwrap();
    let evidence = client.evidence(&candidate.sha256).unwrap();
    assert_eq!(evidence.worker_architecture, "x86");
    assert_eq!(evidence.architecture, "x86");
    assert!(evidence.function_list_loaded);
    assert!(evidence.initialized);
    assert!(evidence.finalized);
    assert_eq!(evidence.module_sha256_before, evidence.module_sha256_after);
    let baseline: Vec<String> =
        digicore_signing::token::embedded::trust::FPT_VENDOR_BASELINE_FINGERPRINTS
            .iter()
            .map(|fingerprint| (*fingerprint).to_string())
            .collect();
    let certificates = digicore_signing::token::embedded::resolver::verify_worker_evidence(
        &evidence,
        &module,
        &candidate.sha256,
        &baseline,
    )
    .expect("x86 evidence contract");
    assert_eq!(certificates.len(), 2);
}

#[test]
fn reference_device_vertical_slice_returns_the_vendor_baseline() {
    let installer = reference_installer();
    if installer.is_none() {
        eprintln!("skipping hardware test: reference installer volume is absent");
        return;
    }
    let topology = topology::discover();
    let Some(reader) = topology
        .readers
        .iter()
        .find(|reader| reader.contains("ePass2003"))
        .cloned()
    else {
        eprintln!("skipping hardware test: FPT reader is absent");
        return;
    };
    let options = resolver::ResolveOptions::reference_device();
    let resolution = resolver::resolve(&reader, &topology, &options);
    assert_eq!(
        resolution.report.status,
        ResolutionStatus::Resolved,
        "{:?}",
        resolution.report.errors
    );
    assert_eq!(
        resolution.report.source_label.as_deref(),
        Some("USB Embedded")
    );
    assert_eq!(
        resolution.certificates.len(),
        2,
        "{:?}",
        resolution.report.certificates
    );
    let evidence = resolution.report.evidence.expect("worker evidence");
    assert!(evidence.initialized);
    assert!(evidence.finalized);
    assert_eq!(evidence.module_sha256_before, evidence.module_sha256_after);
    assert!(
        evidence
            .module_path
            .to_ascii_lowercase()
            .contains("modules\\")
    );
}
