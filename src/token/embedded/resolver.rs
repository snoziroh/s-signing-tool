//! Strict resolver for the USB-embedded path.
//!
//! A source is successful only when a worker loaded the exact extracted module
//! and returned certificate DER. The USB-embedded source is attempted first;
//! the caller then falls back to DigiCore-bundled and Windows-installed
//! middleware. An unrelated installed DLL is never sufficient.
use crate::token::{
    embedded::{
        archive::{self, ArchiveLimits, ExtractionReport, PreparedExtraction},
        cache::{self, Cache, CacheError},
        topology::{AssociationStatus, AttachedVolume, TopologyReport},
        trust::{self, CachePolicy, PackageAssessment},
        unpinned,
    },
    provider::ProviderCertificate,
    remote::WorkerClient,
    worker_protocol::WorkerEvidence,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Serialize;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MiddlewareSource {
    UsbEmbedded,
    DigiCoreBundled,
    SystemInstalled,
}

impl MiddlewareSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::UsbEmbedded => "USB Embedded",
            Self::DigiCoreBundled => "DigiCore Bundled",
            Self::SystemInstalled => "Windows Installed",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionStatus {
    Resolved,
    AuthenticationRequired,
    Failed,
    UncertainAssociation,
    NoEmbeddedStorage,
    Blocked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StepState {
    Pending,
    Done,
    Failed,
    Skipped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgressionStep {
    UsbTokenDetected,
    VirtualCdRomIdentified,
    EmbeddedInstallerFound,
    MiddlewareVerified,
    Pkcs11Initialized,
    CertificatesDiscovered,
    CertificateSelectionAvailable,
    FallbackBundled,
    FallbackInstalled,
    Unsupported,
}

impl ProgressionStep {
    pub fn label(self) -> &'static str {
        match self {
            Self::UsbTokenDetected => "USB token detected",
            Self::VirtualCdRomIdentified => "Virtual CD-ROM identified",
            Self::EmbeddedInstallerFound => "Embedded middleware installer found",
            Self::MiddlewareVerified => "Middleware verified",
            Self::Pkcs11Initialized => "PKCS#11 initialized",
            Self::CertificatesDiscovered => "Certificates discovered",
            Self::CertificateSelectionAvailable => "Certificate selection available",
            Self::FallbackBundled => "DigiCore bundled middleware",
            Self::FallbackInstalled => "Windows installed middleware",
            Self::Unsupported => "Unsupported",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgressStep {
    pub step: ProgressionStep,
    pub state: StepState,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Attempt {
    pub source: MiddlewareSource,
    pub ok: bool,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectedModule {
    pub source: MiddlewareSource,
    pub path: String,
    pub sha256: String,
    pub architecture: String,
    pub entry_id: String,
    pub archive_path: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateSummary {
    pub fingerprint_sha256: String,
    pub subject: String,
    pub serial: String,
    pub key_id_hex: String,
    pub has_private_key: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolutionReport {
    pub reader: String,
    pub status: ResolutionStatus,
    pub source: Option<MiddlewareSource>,
    pub source_label: Option<String>,
    pub volume: Option<AttachedVolume>,
    pub installer: Option<PackageAssessment>,
    pub extraction: Option<ExtractionReport>,
    pub selected_module: Option<SelectedModule>,
    pub evidence: Option<WorkerEvidence>,
    pub certificates: Vec<CertificateSummary>,
    pub attempts: Vec<Attempt>,
    pub progression: Vec<ProgressStep>,
    pub errors: Vec<String>,
    pub legacy_in_process_path: bool,
}

#[derive(Clone, Debug, Default)]
pub struct ResolveOptions {
    pub archive_limits: ArchiveLimits,
    pub cache_policy: CachePolicy,
    /// When non-empty, the extracted certificates must match this exact set of
    /// SHA-256 fingerprints (the recorded vendor baseline).
    pub baseline_fingerprints: Vec<String>,
    pub allow_persistent_cache: bool,
}

impl ResolveOptions {
    /// Options for the FPT ePass2003Auto reference device: the extracted path
    /// must reproduce the two fingerprints recorded from the vendor baseline.
    pub fn reference_device() -> Self {
        Self {
            baseline_fingerprints: trust::FPT_VENDOR_BASELINE_FINGERPRINTS
                .iter()
                .map(|fingerprint| (*fingerprint).to_string())
                .collect(),
            ..Self::default()
        }
    }
}

pub struct Resolution {
    pub report: ResolutionReport,
    pub certificates: Vec<ProviderCertificate>,
    pub stages: Vec<PreparedExtraction>,
}

pub trait EvidenceProber {
    fn probe(&self, module: &Path, expected_sha256: &str) -> Result<WorkerEvidence, String>;
}

pub(super) struct RealProber;

impl EvidenceProber for RealProber {
    fn probe(&self, module: &Path, expected_sha256: &str) -> Result<WorkerEvidence, String> {
        let client = WorkerClient::for_module(module)
            .map_err(|error| error.to_string())?
            .ok_or_else(|| {
                "no isolated token worker is packaged; refusing to load middleware in-process"
                    .to_string()
            })?;
        client
            .evidence(expected_sha256)
            .map_err(|error| error.to_string())
    }
}

fn progress(
    progression: &mut Vec<ProgressStep>,
    step: ProgressionStep,
    state: StepState,
    detail: impl Into<String>,
) {
    if let Some(existing) = progression.iter_mut().find(|entry| entry.step == step) {
        existing.state = state;
        existing.detail = detail.into();
    } else {
        progression.push(ProgressStep {
            step,
            state,
            detail: detail.into(),
        });
    }
}

fn is_nsis(path: &Path) -> bool {
    use std::io::Read;
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let mut buffer = Vec::new();
    if file.take(4 * 1024 * 1024).read_to_end(&mut buffer).is_err() {
        return false;
    }
    buffer
        .windows(b"NullsoftInst".len())
        .any(|window| window == b"NullsoftInst")
}

/// Scans only the verified associated drive root. It never guesses a drive
/// letter and never executes a file it finds.
pub fn scan_installer(volume: &AttachedVolume, limits: &ArchiveLimits) -> Vec<PackageAssessment> {
    if volume.status != AssociationStatus::Verified {
        return Vec::new();
    }
    let root = format!("{}\\", volume.drive.trim_end_matches('\\'));
    let Ok(entries) = std::fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten().take(64) {
        let path = entry.path();
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if !metadata.is_file()
            || metadata.len() > limits.max_archive_bytes
            || !path
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
        {
            continue;
        }
        if !is_nsis(&path) {
            continue;
        }
        if let Ok(assessment) = trust::assess_installer(&path) {
            found.push(assessment);
        }
    }
    found
}

fn decode_certificates(evidence: &WorkerEvidence) -> Result<Vec<ProviderCertificate>, String> {
    let mut seen = std::collections::HashSet::new();
    let mut certificates = Vec::new();
    for certificate in &evidence.certificates {
        let der = STANDARD
            .decode(&certificate.der_base64)
            .map_err(|error| format!("invalid evidence DER encoding: {error}"))?;
        let key_id = if certificate.id_hex.is_empty() {
            None
        } else {
            Some(
                hex::decode(&certificate.id_hex)
                    .map_err(|error| format!("invalid evidence key id: {error}"))?,
            )
        };
        let parsed = ProviderCertificate::from_der(der, key_id, false)
            .map_err(|error| format!("evidence certificate is not X.509 DER: {error}"))?;
        if !parsed
            .fingerprint_sha256
            .eq_ignore_ascii_case(&certificate.fingerprint_sha256)
        {
            return Err("worker fingerprint does not match the DER it returned".into());
        }
        if seen.insert(parsed.fingerprint_sha256.clone()) {
            certificates.push(parsed);
        }
    }
    Ok(certificates)
}

fn validate_evidence(
    evidence: &WorkerEvidence,
    module: &Path,
    expected_sha256: &str,
) -> Result<(), String> {
    if evidence.protocol != 1 {
        return Err("unsupported worker evidence protocol".into());
    }
    let canonical = module
        .canonicalize()
        .map_err(|error| format!("selected module disappeared: {error}"))?;
    let reported = PathBuf::from(&evidence.module_path)
        .canonicalize()
        .map_err(|error| format!("worker-reported module path is unusable: {error}"))?;
    if reported != canonical {
        return Err("worker loaded a different path than the verified candidate".into());
    }
    if !evidence
        .module_sha256_before
        .eq_ignore_ascii_case(expected_sha256)
        || !evidence
            .module_sha256_after
            .eq_ignore_ascii_case(expected_sha256)
    {
        return Err(
            "worker hash does not match the verified candidate before and after load".into(),
        );
    }
    if !evidence.function_list_loaded {
        return Err(match &evidence.error {
            Some(error) => format!("C_GetFunctionList did not load: {error}"),
            None => "C_GetFunctionList did not load".into(),
        });
    }
    if !evidence.initialized {
        return Err("C_Initialize did not succeed".into());
    }
    if !evidence.finalized {
        return Err("C_Finalize did not complete cleanly".into());
    }
    if let Some(error) = &evidence.error {
        return Err(format!("worker reported: {error}"));
    }
    if evidence.certificates.is_empty() {
        return Err("worker returned no certificate objects".into());
    }
    Ok(())
}

fn apply_baseline(certificates: &[ProviderCertificate], baseline: &[String]) -> Result<(), String> {
    if baseline.is_empty() {
        return Ok(());
    }
    let mut actual: Vec<_> = certificates
        .iter()
        .map(|certificate| certificate.fingerprint_sha256.to_ascii_lowercase())
        .collect();
    let mut expected: Vec<_> = baseline
        .iter()
        .map(|fingerprint| fingerprint.to_ascii_lowercase())
        .collect();
    actual.sort();
    expected.sort();
    if actual != expected {
        return Err(format!(
            "certificate fingerprints do not match the recorded baseline (worker: {}; baseline: {})",
            actual.join(","),
            expected.join(",")
        ));
    }
    Ok(())
}

/// Applies the complete worker-evidence contract to an already collected
/// evidence object. This is the same validation the embedded resolver uses; it
/// is public so cross-architecture evidence (for example an x86 worker under an
/// x64 test process) can be checked without weakening the production path.
pub fn verify_worker_evidence(
    evidence: &WorkerEvidence,
    module: &Path,
    expected_sha256: &str,
    baseline_fingerprints: &[String],
) -> Result<Vec<ProviderCertificate>, String> {
    validate_evidence(evidence, module, expected_sha256)?;
    let certificates = decode_certificates(evidence)?;
    apply_baseline(&certificates, baseline_fingerprints)?;
    Ok(certificates)
}

/// Runs the USB-embedded path end to end. No fallback is hidden here: when this
/// returns a failure the caller may try the bundled and installed sources.
pub fn resolve(reader: &str, topology: &TopologyReport, options: &ResolveOptions) -> Resolution {
    let mut progression = Vec::new();
    let mut attempts = Vec::new();
    let mut errors = Vec::new();
    progress(
        &mut progression,
        ProgressionStep::UsbTokenDetected,
        if topology
            .readers
            .iter()
            .any(|name| name.eq_ignore_ascii_case(reader))
            || topology
                .volumes
                .iter()
                .any(|volume| volume.readerless && volume.reader.eq_ignore_ascii_case(reader))
        {
            StepState::Done
        } else {
            StepState::Failed
        },
        reader,
    );
    let Some(volume) = topology
        .volumes
        .iter()
        .find(|volume| volume.reader.eq_ignore_ascii_case(reader))
        .cloned()
    else {
        let report = ResolutionReport {
            reader: reader.into(),
            status: ResolutionStatus::UncertainAssociation,
            source: None,
            source_label: None,
            volume: None,
            installer: None,
            extraction: None,
            selected_module: None,
            evidence: None,
            certificates: Vec::new(),
            attempts,
            progression,
            errors: vec!["PC/SC reader was not found in the PnP topology".into()],
            legacy_in_process_path: false,
        };
        return Resolution {
            report,
            certificates: Vec::new(),
                stages: Vec::new(),
        };
    };
    match &volume.status {
        AssociationStatus::Verified => progress(
            &mut progression,
            ProgressionStep::VirtualCdRomIdentified,
            StepState::Done,
            format!("{} ({})", volume.drive, volume.storage_devnode),
        ),
        AssociationStatus::NotFound => {
            progress(
                &mut progression,
                ProgressionStep::VirtualCdRomIdentified,
                StepState::Skipped,
                "this token has no embedded storage",
            );
            let report = ResolutionReport {
                reader: reader.into(),
                status: ResolutionStatus::NoEmbeddedStorage,
                source: None,
                source_label: None,
                volume: Some(volume),
                installer: None,
                extraction: None,
                selected_module: None,
                evidence: None,
                certificates: Vec::new(),
                attempts,
                progression,
                errors,
                legacy_in_process_path: false,
            };
            return Resolution {
                report,
                certificates: Vec::new(),
                stages: Vec::new(),
            };
        }
        AssociationStatus::Uncertain(detail) => {
            progress(
                &mut progression,
                ProgressionStep::VirtualCdRomIdentified,
                StepState::Failed,
                detail.clone(),
            );
            errors.push(detail.clone());
            let report = ResolutionReport {
                reader: reader.into(),
                status: ResolutionStatus::UncertainAssociation,
                source: None,
                source_label: None,
                volume: Some(volume),
                installer: None,
                extraction: None,
                selected_module: None,
                evidence: None,
                certificates: Vec::new(),
                attempts,
                progression,
                errors,
                legacy_in_process_path: false,
            };
            return Resolution {
                report,
                certificates: Vec::new(),
                stages: Vec::new(),
            };
        }
    }

    let assessments = scan_installer(&volume, &options.archive_limits);
    let trusted: Vec<_> = assessments
        .iter()
        .filter(|assessment| assessment.trusted)
        .collect();
    // Other installer formats use the general nested-package scanner. Signature
    // status is reported but does not exclude legacy token setup packages.
    if trusted.is_empty() {
        return unpinned::resolve_unpinned(reader, volume, options, progression, attempts, errors);
    }
    let installer = match trusted.as_slice() {
        [installer] => (*installer).clone(),
        [] => {
            progress(
                &mut progression,
                ProgressionStep::EmbeddedInstallerFound,
                StepState::Failed,
                "no installer matched the reference hash, size, signature and signer",
            );
            for assessment in &assessments {
                attempts.push(Attempt {
                    source: MiddlewareSource::UsbEmbedded,
                    ok: false,
                    detail: format!("{}: {}", assessment.path, assessment.reasons.join("; ")),
                });
            }
            if assessments.is_empty() {
                errors.push("the associated volume contains no NSIS installer".into());
            }
            let report = ResolutionReport {
                reader: reader.into(),
                status: ResolutionStatus::Failed,
                source: None,
                source_label: None,
                volume: Some(volume),
                installer: None,
                extraction: None,
                selected_module: None,
                evidence: None,
                certificates: Vec::new(),
                attempts,
                progression,
                errors,
                legacy_in_process_path: false,
            };
            return Resolution {
                report,
                certificates: Vec::new(),
                stages: Vec::new(),
            };
        }
        _ => {
            progress(
                &mut progression,
                ProgressionStep::EmbeddedInstallerFound,
                StepState::Failed,
                "more than one installer passed the trust policy",
            );
            let report = ResolutionReport {
                reader: reader.into(),
                status: ResolutionStatus::Failed,
                source: None,
                source_label: None,
                volume: Some(volume),
                installer: None,
                extraction: None,
                selected_module: None,
                evidence: None,
                certificates: Vec::new(),
                attempts,
                progression,
                errors: vec!["ambiguous embedded installer".into()],
                legacy_in_process_path: false,
            };
            return Resolution {
                report,
                certificates: Vec::new(),
                stages: Vec::new(),
            };
        }
    };
    progress(
        &mut progression,
        ProgressionStep::EmbeddedInstallerFound,
        StepState::Done,
        format!("{} ({})", installer.path, installer.sha256),
    );

    let prepared =
        match archive::extract_prepared(Path::new(&installer.path), &options.archive_limits) {
            Ok(prepared) => prepared,
            Err(error) => {
                errors.push(error.to_string());
                progress(
                    &mut progression,
                    ProgressionStep::MiddlewareVerified,
                    StepState::Failed,
                    error.to_string(),
                );
                let report = ResolutionReport {
                    reader: reader.into(),
                    status: ResolutionStatus::Failed,
                    source: None,
                    source_label: None,
                    volume: Some(volume),
                    installer: Some(installer),
                    extraction: None,
                    selected_module: None,
                    evidence: None,
                    certificates: Vec::new(),
                    attempts,
                    progression,
                    errors,
                    legacy_in_process_path: false,
                };
                return Resolution {
                    report,
                    certificates: Vec::new(),
                stages: Vec::new(),
                };
            }
        };
    let profile = trust::profile_by_id(&installer.profile).unwrap_or(&trust::FPT_PROFILE);
    let selected = match trust::select_candidate(profile, &prepared.report.candidates) {
        Some(selected) => selected.clone(),
        None => {
            let decisions: Vec<_> = prepared
                .report
                .candidates
                .iter()
                .map(|candidate| {
                    format!(
                        "{} ({}, {}): {:?}",
                        candidate.archive_path,
                        candidate.architecture,
                        candidate.sha256,
                        trust::assess_candidate_for(profile, candidate)
                    )
                })
                .collect();
            errors.push(format!(
                "no extracted DLL is in the reference policy: {}",
                decisions.join("; ")
            ));
            progress(
                &mut progression,
                ProgressionStep::MiddlewareVerified,
                StepState::Failed,
                "no extracted payload is the recorded PKCS#11 middleware",
            );
            let report = ResolutionReport {
                reader: reader.into(),
                status: ResolutionStatus::Failed,
                source: None,
                source_label: None,
                volume: Some(volume),
                installer: Some(installer),
                extraction: Some(prepared.into_report()),
                selected_module: None,
                evidence: None,
                certificates: Vec::new(),
                attempts,
                progression,
                errors,
                legacy_in_process_path: false,
            };
            return Resolution {
                report,
                certificates: Vec::new(),
                stages: Vec::new(),
            };
        }
    };
    let Some(module_path) = prepared.prepare_module_dir(&selected.sha256) else {
        errors.push("selected module is missing from the staging directory".into());
        progress(
            &mut progression,
            ProgressionStep::MiddlewareVerified,
            StepState::Failed,
            "selected module disappeared from the staging directory",
        );
        let report = ResolutionReport {
            reader: reader.into(),
            status: ResolutionStatus::Failed,
            source: None,
            source_label: None,
            volume: Some(volume),
            installer: Some(installer),
            extraction: Some(prepared.into_report()),
            selected_module: None,
            evidence: None,
            certificates: Vec::new(),
            attempts,
            progression,
            errors,
            legacy_in_process_path: false,
        };
        return Resolution {
            report,
            certificates: Vec::new(),
                stages: Vec::new(),
        };
    };
    // Re-hash the exact file the worker is about to load.
    let current_hash = match hash_file(&module_path) {
        Ok(hash) => hash,
        Err(error) => {
            errors.push(error);
            let report = ResolutionReport {
                reader: reader.into(),
                status: ResolutionStatus::Failed,
                source: None,
                source_label: None,
                volume: Some(volume),
                installer: Some(installer),
                extraction: Some(prepared.into_report()),
                selected_module: None,
                evidence: None,
                certificates: Vec::new(),
                attempts,
                progression,
                errors,
                legacy_in_process_path: false,
            };
            return Resolution {
                report,
                certificates: Vec::new(),
                stages: Vec::new(),
            };
        }
    };
    if !current_hash.eq_ignore_ascii_case(&selected.sha256) {
        errors.push("staged module changed between validation and worker load".into());
        progress(
            &mut progression,
            ProgressionStep::MiddlewareVerified,
            StepState::Failed,
            "staged module changed before the worker load",
        );
        let report = ResolutionReport {
            reader: reader.into(),
            status: ResolutionStatus::Failed,
            source: None,
            source_label: None,
            volume: Some(volume),
            installer: Some(installer),
            extraction: Some(prepared.into_report()),
            selected_module: None,
            evidence: None,
            certificates: Vec::new(),
            attempts,
            progression,
            errors,
            legacy_in_process_path: false,
        };
        return Resolution {
            report,
            certificates: Vec::new(),
                stages: Vec::new(),
        };
    }
    progress(
        &mut progression,
        ProgressionStep::MiddlewareVerified,
        StepState::Done,
        format!(
            "{} ({}, {})",
            selected.archive_path, selected.architecture, selected.sha256
        ),
    );

    let prober = RealProber;
    resolve_with_prober(
        reader,
        volume,
        installer,
        prepared,
        selected,
        module_path,
        &prober,
        options,
        progression,
        attempts,
        errors,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_with_prober<P: EvidenceProber>(
    reader: &str,
    volume: AttachedVolume,
    installer: PackageAssessment,
    prepared: PreparedExtraction,
    selected: archive::CandidateFile,
    module_path: PathBuf,
    prober: &P,
    options: &ResolveOptions,
    mut progression: Vec<ProgressStep>,
    mut attempts: Vec<Attempt>,
    mut errors: Vec<String>,
) -> Resolution {
    let evidence = prober.probe(&module_path, &selected.sha256);
    let evidence = match evidence {
        Ok(evidence) => evidence,
        Err(error) => {
            errors.push(error.clone());
            attempts.push(Attempt {
                source: MiddlewareSource::UsbEmbedded,
                ok: false,
                detail: error,
            });
            progress(
                &mut progression,
                ProgressionStep::Pkcs11Initialized,
                StepState::Failed,
                "isolated worker did not load the module",
            );
            let report = ResolutionReport {
                reader: reader.into(),
                status: ResolutionStatus::Failed,
                source: None,
                source_label: None,
                volume: Some(volume),
                installer: Some(installer),
                extraction: Some(prepared.into_report()),
                selected_module: Some(SelectedModule {
                    source: MiddlewareSource::UsbEmbedded,
                    path: module_path.display().to_string(),
                    sha256: selected.sha256,
                    architecture: selected.architecture,
                    entry_id: selected.entry_id,
                    archive_path: selected.archive_path,
                }),
                evidence: None,
                certificates: Vec::new(),
                attempts,
                progression,
                errors,
                legacy_in_process_path: false,
            };
            return Resolution {
                report,
                certificates: Vec::new(),
                stages: Vec::new(),
            };
        }
    };
    if let Err(error) = validate_evidence(&evidence, &module_path, &selected.sha256) {
        errors.push(error.clone());
        attempts.push(Attempt {
            source: MiddlewareSource::UsbEmbedded,
            ok: false,
            detail: error,
        });
        progress(
            &mut progression,
            ProgressionStep::Pkcs11Initialized,
            StepState::Failed,
            "worker evidence failed validation",
        );
        let report = ResolutionReport {
            reader: reader.into(),
            status: ResolutionStatus::Failed,
            source: None,
            source_label: None,
            volume: Some(volume),
            installer: Some(installer),
            extraction: Some(prepared.into_report()),
            selected_module: Some(SelectedModule {
                source: MiddlewareSource::UsbEmbedded,
                path: module_path.display().to_string(),
                sha256: selected.sha256,
                architecture: selected.architecture,
                entry_id: selected.entry_id,
                archive_path: selected.archive_path,
            }),
            evidence: Some(evidence),
            certificates: Vec::new(),
            attempts,
            progression,
            errors,
            legacy_in_process_path: false,
        };
        return Resolution {
            report,
            certificates: Vec::new(),
                stages: Vec::new(),
        };
    }
    let certificates = match decode_certificates(&evidence) {
        Ok(certificates) => certificates,
        Err(error) => {
            errors.push(error.clone());
            progress(
                &mut progression,
                ProgressionStep::CertificatesDiscovered,
                StepState::Failed,
                error,
            );
            let report = ResolutionReport {
                reader: reader.into(),
                status: ResolutionStatus::Failed,
                source: None,
                source_label: None,
                volume: Some(volume),
                installer: Some(installer),
                extraction: Some(prepared.into_report()),
                selected_module: Some(SelectedModule {
                    source: MiddlewareSource::UsbEmbedded,
                    path: module_path.display().to_string(),
                    sha256: selected.sha256,
                    architecture: selected.architecture,
                    entry_id: selected.entry_id,
                    archive_path: selected.archive_path,
                }),
                evidence: Some(evidence),
                certificates: Vec::new(),
                attempts,
                progression,
                errors,
                legacy_in_process_path: false,
            };
            return Resolution {
                report,
                certificates: Vec::new(),
                stages: Vec::new(),
            };
        }
    };
    // The caller's baseline belongs to the FPT reference token; every other
    // profile carries its own recorded set (empty when none was recorded).
    let baseline: Vec<String> = if installer.profile == trust::FPT_PROFILE.id {
        options.baseline_fingerprints.clone()
    } else {
        trust::profile_by_id(&installer.profile)
            .map(|profile| {
                profile
                    .baseline_fingerprints
                    .iter()
                    .map(|fingerprint| (*fingerprint).to_string())
                    .collect()
            })
            .unwrap_or_default()
    };
    if let Err(error) = apply_baseline(&certificates, &baseline) {
        errors.push(error.clone());
        progress(
            &mut progression,
            ProgressionStep::CertificatesDiscovered,
            StepState::Failed,
            error,
        );
        let report = ResolutionReport {
            reader: reader.into(),
            status: ResolutionStatus::Failed,
            source: None,
            source_label: None,
            volume: Some(volume),
            installer: Some(installer),
            extraction: Some(prepared.into_report()),
            selected_module: Some(SelectedModule {
                source: MiddlewareSource::UsbEmbedded,
                path: module_path.display().to_string(),
                sha256: selected.sha256.clone(),
                architecture: selected.architecture,
                entry_id: selected.entry_id,
                archive_path: selected.archive_path,
            }),
            evidence: Some(evidence),
            certificates: Vec::new(),
            attempts,
            progression,
            errors,
            legacy_in_process_path: false,
        };
        return Resolution {
            report,
            certificates: Vec::new(),
                stages: Vec::new(),
        };
    }
    progress(
        &mut progression,
        ProgressionStep::Pkcs11Initialized,
        StepState::Done,
        format!(
            "C_GetFunctionList + C_Initialize + C_Finalize in worker ({} ms)",
            evidence.elapsed_ms
        ),
    );
    progress(
        &mut progression,
        ProgressionStep::CertificatesDiscovered,
        StepState::Done,
        format!("{} certificate(s) from worker evidence", certificates.len()),
    );
    progress(
        &mut progression,
        ProgressionStep::CertificateSelectionAvailable,
        if certificates.is_empty() {
            StepState::Failed
        } else {
            StepState::Done
        },
        format!("{} fingerprint(s)", certificates.len()),
    );

    // Cache promotion is opt-in and never bypasses trust. Disabled by default.
    if options.allow_persistent_cache {
        let cache = Cache::new(cache::default_root(), options.cache_policy);
        match cache.persist(&prepared, &selected.sha256, &installer.sha256, None) {
            Ok(_) => {}
            Err(CacheError::Disabled | CacheError::ApprovalRequired) => {}
            Err(error) => errors.push(format!("middleware cache: {error}")),
        }
    }

    attempts.push(Attempt {
        source: MiddlewareSource::UsbEmbedded,
        ok: true,
        detail: format!(
            "{} certificate(s) from {}",
            certificates.len(),
            selected.archive_path
        ),
    });
    let summaries = certificates
        .iter()
        .map(|certificate| CertificateSummary {
            fingerprint_sha256: certificate.fingerprint_sha256.clone(),
            subject: certificate.subject.clone(),
            serial: certificate.serial.clone(),
            key_id_hex: certificate
                .key_id
                .as_ref()
                .map(hex::encode)
                .unwrap_or_default(),
            has_private_key: certificate.has_private_key,
        })
        .collect();
    let report = ResolutionReport {
        reader: reader.into(),
        status: ResolutionStatus::Resolved,
        source: Some(MiddlewareSource::UsbEmbedded),
        source_label: Some("USB Embedded".into()),
        volume: Some(volume),
        installer: Some(installer),
        extraction: Some(prepared.report.clone()),
        selected_module: Some(SelectedModule {
            source: MiddlewareSource::UsbEmbedded,
            path: module_path.display().to_string(),
            sha256: selected.sha256,
            architecture: selected.architecture,
            entry_id: selected.entry_id,
            archive_path: selected.archive_path,
        }),
        evidence: Some(evidence),
        certificates: summaries,
        attempts,
        progression,
        errors,
        legacy_in_process_path: false,
    };
    Resolution {
        report,
        certificates,
        stages: vec![prepared],
    }
}

fn hash_file(path: &Path) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file = std::fs::File::open(path).map_err(|error| error.to_string())?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).map_err(|error| error.to_string())?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Re-checks a cached module before use. Device compatibility is still proven
/// by a fresh worker probe; the cache never replaces that step.
pub fn cached_module(
    installer_sha256: &str,
    module_sha256: &str,
    policy: CachePolicy,
) -> Result<PathBuf, CacheError> {
    Cache::new(cache::default_root(), policy).verify(module_sha256, installer_sha256)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::embedded::topology::{AssociationStatus, AttachedVolume, TopologyReport};
    use crate::token::worker_protocol::{EvidenceCertificate, EvidenceSlot, EvidenceToken};

    fn volume() -> AttachedVolume {
        AttachedVolume {
            reader: "FT ePass2003Auto 0".into(),
            reader_devnode: "USB\\VID_096E&PID_080A&MI_01\\x".into(),
            container_id: "{33ccd155-8fd8-11f1-b6a1-ea6538acad07}".into(),
            storage_devnode: "USBSTOR\\CDROM&VEN_FT".into(),
            drive: "Z:".into(),
            volume_path: None,
            readerless: false,
            status: AssociationStatus::Verified,
        }
    }

    #[test]
    fn association_is_required_before_any_extraction() {
        let report = resolve(
            "FT ePass2003Auto 0",
            &TopologyReport {
                volumes: vec![volume()],
                readers: vec![],
                problems: vec![],
            },
            &ResolveOptions::default(),
        );
        assert_eq!(report.report.status, ResolutionStatus::Failed);
        assert!(report.report.extraction.is_none());
    }

    #[test]
    fn evidence_requires_matching_path_hashes_and_clean_shutdown() {
        let evidence = WorkerEvidence {
            protocol: 1,
            worker_architecture: "x86_64".into(),
            module_path: std::env::current_exe().unwrap().display().to_string(),
            module_sha256_before: "AA".repeat(32),
            module_sha256_after: "AA".repeat(32),
            architecture: "x64".into(),
            pe_machine: 0x8664,
            function_list_loaded: true,
            initialized: true,
            slots: vec![EvidenceSlot {
                slot: 1,
                token_present: true,
            }],
            token: Some(EvidenceToken {
                slot: 1,
                label: "FPT-CA Token".into(),
                manufacturer: "FPT Certification Authority".into(),
                model: "FPT-CA Token".into(),
                serial: "54042407232022".into(),
                login_required: true,
                protected_authentication_path: false,
                user_pin_locked: false,
            }),
            certificates: vec![EvidenceCertificate {
                slot: 1,
                id_hex: "01".into(),
                label: "x".into(),
                der_base64: STANDARD.encode(include_bytes!(
                    "../../../tests/fixtures/ctsign/certificate.der"
                )),
                fingerprint_sha256: "AA".repeat(32),
            }],
            finalized: true,
            elapsed_ms: 1,
            error: None,
        };
        let module = std::env::current_exe().unwrap();
        let hash = hash_file(&module).unwrap();
        let mut evidence = evidence;
        evidence.module_sha256_before = hash.clone();
        evidence.module_sha256_after = hash.clone();
        // The fixture fingerprint deliberately does not match the DER; the
        // authenticity check must reject it.
        assert!(decode_certificates(&evidence).is_err());
        let mut no_finalize = evidence.clone();
        no_finalize.finalized = false;
        assert!(validate_evidence(&no_finalize, &module, &hash).is_err());
        let mut wrong_path = evidence;
        wrong_path.module_path = std::env::temp_dir().display().to_string();
        assert!(validate_evidence(&wrong_path, &std::env::current_exe().unwrap(), &hash).is_err());
    }
}
