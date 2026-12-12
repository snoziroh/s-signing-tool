//! Desktop-facing middleware status with strict USB-embedded → bundled →
//! Windows-installed fallback. Results are device-scoped and cached briefly;
//! removal clears the reader's entry so a stale certificate list is impossible.
use crate::token::{
    discovery,
    embedded::{
        resolver::{
            self, CertificateSummary, MiddlewareSource, ProgressionStep, ResolutionReport,
            ResolutionStatus, StepState,
        },
        setup::{self, SetupInventory},
        topology::{AssociationStatus, TopologyReport},
        trust,
    },
    provider::{ProviderCertificate, vendor::VendorPkcs11Provider},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MiddlewareStatus {
    pub reader: String,
    /// True when the token has no PC/SC reader and was found from its virtual drive.
    pub readerless: bool,
    pub source: Option<MiddlewareSource>,
    pub source_label: Option<String>,
    pub status: String,
    pub connected: bool,
    pub progression: Vec<resolver::ProgressStep>,
    pub certificates: Vec<CertificateSummary>,
    pub installer: Option<trust::PackageAssessment>,
    pub selected_module: Option<resolver::SelectedModule>,
    pub attempts: Vec<resolver::Attempt>,
    pub errors: Vec<String>,
    pub legacy_in_process_path: bool,
    /// Setup packages on the token's own volume: read for identification, never run.
    pub setup: Option<SetupInventory>,
}

impl MiddlewareStatus {
    fn from_report(report: ResolutionReport) -> Self {
        let connected = report.status == ResolutionStatus::Resolved
            && report.source.is_some()
            && !report.certificates.is_empty();
        Self {
            readerless: report
                .volume
                .as_ref()
                .is_some_and(|volume| volume.readerless),
            reader: report.reader,
            source: report.source,
            source_label: report.source_label,
            status: status_label(report.status).into(),
            connected,
            progression: report.progression,
            certificates: report.certificates,
            installer: report.installer,
            selected_module: report.selected_module,
            attempts: report.attempts,
            errors: report.errors,
            legacy_in_process_path: report.legacy_in_process_path,
            setup: None,
        }
    }
}

/// Only a resolved scan is worth reusing. Failures are scanned again on the next
/// request, so a fix or a changed setting takes effect without a restart.
fn is_cacheable(status: ResolutionStatus) -> bool {
    status == ResolutionStatus::Resolved
}

fn status_label(status: ResolutionStatus) -> &'static str {
    match status {
        ResolutionStatus::Resolved => "resolved",
        ResolutionStatus::AuthenticationRequired => "authentication_required",
        ResolutionStatus::Failed => "failed",
        ResolutionStatus::UncertainAssociation => "uncertain_association",
        ResolutionStatus::NoEmbeddedStorage => "no_embedded_storage",
        ResolutionStatus::Blocked => "blocked",
    }
}

struct Cached {
    at: Instant,
    container: String,
    setup_stamp: String,
    report: ResolutionReport,
}

fn cache() -> &'static Mutex<HashMap<String, Cached>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Cached>>> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}

const CACHE_TTL: Duration = Duration::from_secs(60);
/// A CD-only token never changes its installer while plugged in, and removal
/// drops its entry, so its (costlier) extraction is reused for longer.
const READERLESS_CACHE_TTL: Duration = Duration::from_secs(600);

/// Read-only setup inventory of every verified volume, keyed by the name its
/// reader or token is reported under.
fn setups_by_reader(topology: &TopologyReport) -> HashMap<String, SetupInventory> {
    topology
        .volumes
        .iter()
        .filter(|volume| volume.status == AssociationStatus::Verified)
        .map(|volume| (volume.reader.clone(), setup::inventory(&volume.drive)))
        .collect()
}

fn setup_stamp(inventory: &SetupInventory) -> Option<String> {
    if inventory.skipped.is_some() || inventory.truncated || inventory.packages.is_empty() {
        return None;
    }
    let mut items: Vec<String> = inventory
        .packages
        .iter()
        .map(|p| {
            p.sha256
                .as_ref()
                .map(|hash| format!("{}:{}:{}", p.name, p.size, hash))
        })
        .collect::<Option<Vec<_>>>()?;
    items.sort();
    Some(items.join("|"))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReaderlessToken {
    pub name: String,
    pub fingerprint: String,
}

/// A token with no PC/SC reader is reported only when its virtual drive carries
/// a setup package. Its vendor, CA and version are never consulted.
fn readerless_names(
    topology: &TopologyReport,
    setups: &HashMap<String, SetupInventory>,
) -> Vec<String> {
    topology
        .volumes
        .iter()
        .filter(|volume| volume.readerless)
        .filter(|volume| {
            setups
                .get(&volume.reader)
                .is_some_and(SetupInventory::is_token_volume)
        })
        .map(|volume| volume.reader.clone())
        .collect()
}

/// Names of the tokens that expose only a virtual drive with a setup package.
/// Listing only: no extraction and no worker. It reads the small token volume
/// (hashes and signatures), so call it on demand rather than in a tight loop.
pub fn readerless_tokens() -> Vec<String> {
    let topology = super::discover_topology();
    let setups = setups_by_reader(&topology);
    readerless_names(&topology, &setups)
}

pub fn readerless_snapshots() -> Vec<ReaderlessToken> {
    let topology = super::discover_topology();
    let setups = setups_by_reader(&topology);
    readerless_names(&topology, &setups)
        .into_iter()
        .filter_map(|name| {
            let volume = topology.volumes.iter().find(|v| v.reader == name)?;
            let stamp = setup_stamp(setups.get(&name)?).unwrap_or_else(|| "unavailable".into());
            Some(ReaderlessToken {
                name,
                fingerprint: format!("{}|{}", volume.container_id, stamp),
            })
        })
        .collect()
}

/// Runs the complete path for every PC/SC reader, with the documented fallback
/// order. This function performs no authentication and no signing.
pub fn status() -> Vec<MiddlewareStatus> {
    let topology = super::discover_topology();
    let setups = setups_by_reader(&topology);
    let mut results = Vec::new();
    let mut live_readers = HashSet::new();
    // PC/SC readers first, then tokens that only expose a virtual drive with a setup package.
    let names: Vec<String> = topology
        .readers
        .iter()
        .cloned()
        .chain(readerless_names(&topology, &setups))
        .collect();
    for reader in &names {
        live_readers.insert(reader.clone());
        let container = topology
            .volumes
            .iter()
            .find(|volume| volume.reader.eq_ignore_ascii_case(reader))
            .map(|volume| volume.container_id.clone())
            .unwrap_or_default();
        let stamp = setups.get(reader).and_then(setup_stamp);
        let cached = cache().lock().ok().and_then(|entries| {
            entries.get(reader).and_then(|entry| {
                (entry.at.elapsed()
                    < if entry.report.volume.as_ref().is_some_and(|v| v.readerless) {
                        READERLESS_CACHE_TTL
                    } else {
                        CACHE_TTL
                    }
                    && entry.container == container
                    && stamp.as_deref() == Some(entry.setup_stamp.as_str())
                    && is_cacheable(entry.report.status))
                .then(|| entry.report.clone())
            })
        });
        let embedded_disabled =
            std::env::var("DIGICORE_DISABLE_USB_EMBEDDED").as_deref() == Ok("1");
        let report = if let Some(report) = cached.filter(|_| !embedded_disabled) {
            report
        } else {
            let mut report =
                resolver::resolve(reader, &topology, &resolver::ResolveOptions::default()).report;
            // Operator/testing hook: force the documented fallback walk without
            // changing the production default (embedded first).
            if embedded_disabled {
                report.status = ResolutionStatus::Failed;
                report.source = None;
                report.source_label = None;
                report.certificates.clear();
                report.progression.clear();
                report.progression.push(resolver::ProgressStep {
                    step: resolver::ProgressionStep::UsbTokenDetected,
                    state: resolver::StepState::Done,
                    detail: reader.clone(),
                });
                report.progression.push(resolver::ProgressStep {
                    step: resolver::ProgressionStep::VirtualCdRomIdentified,
                    state: resolver::StepState::Skipped,
                    detail: "USB embedded path disabled for this fallback test".into(),
                });
                report
                    .errors
                    .push("USB embedded path disabled by DIGICORE_DISABLE_USB_EMBEDDED".into());
            } else if let Ok(mut entries) = cache().lock() {
                if is_cacheable(report.status) && stamp.is_some() {
                    entries.insert(
                        reader.clone(),
                        Cached {
                            at: Instant::now(),
                            container,
                            setup_stamp: stamp.unwrap_or_default(),
                            report: report.clone(),
                        },
                    );
                } else {
                    // A failed scan must not hide a later success: the next call scans again.
                    entries.remove(reader);
                }
            }
            report
        };
        let resolved = report.status == ResolutionStatus::Resolved;
        let mut status = MiddlewareStatus::from_report(report);
        status.setup = setups.get(reader).cloned();
        if !resolved
            && (embedded_disabled
                || super::should_scan_host(setups.values().any(SetupInventory::is_token_volume)))
        {
            append_fallback(reader, &mut status);
        }
        results.push(status);
    }
    // A removed reader must never keep a cached certificate list.
    if let Ok(mut entries) = cache().lock() {
        entries.retain(|reader, _| live_readers.contains(reader));
    }
    results
}

/// "Tìm lại": forgets the cached results and scans every token again, so the
/// installer is unpacked and each worker reconnects. Failures are never cached,
/// so a repeated request always runs the scan.
pub fn rescan() -> Vec<MiddlewareStatus> {
    if let Ok(mut entries) = cache().lock() {
        entries.clear();
    }
    status()
}

/// Pure order check used before touching any provider. Embedded wins whenever
/// it resolved; otherwise bundled precedes installed; nothing else is allowed.
pub fn fallback_order(
    embedded_resolved: bool,
    bundled_available: bool,
    installed_available: bool,
) -> Option<MiddlewareSource> {
    if embedded_resolved {
        Some(MiddlewareSource::UsbEmbedded)
    } else if bundled_available {
        Some(MiddlewareSource::DigiCoreBundled)
    } else if installed_available {
        Some(MiddlewareSource::SystemInstalled)
    } else {
        None
    }
}

fn append_fallback(reader: &str, status: &mut MiddlewareStatus) {
    let provider = VendorPkcs11Provider::discovered();
    let modules = provider.modules().to_vec();
    let executable_dir = std::env::current_exe()
        .ok()
        .and_then(|executable| executable.parent().map(Path::to_path_buf));
    let (bundled, installed): (Vec<_>, Vec<_>) = modules.into_iter().partition(|module| {
        executable_dir
            .as_deref()
            .is_some_and(|directory| module.starts_with(directory.join("pkcs11")))
            || std::env::var_os("DIGICORE_BUNDLED_PKCS11")
                .map(|root| Path::new(&root).is_dir() && module.starts_with(&root))
                .unwrap_or(false)
    });

    let mut tried_bundled = false;
    for (source, modules) in [
        (MiddlewareSource::DigiCoreBundled, bundled),
        (MiddlewareSource::SystemInstalled, installed),
    ] {
        if modules.is_empty() {
            continue;
        }
        if source == MiddlewareSource::DigiCoreBundled {
            tried_bundled = true;
        }
        match probe_modules(&modules) {
            Ok(Some((certificates, detail))) => {
                status.source = Some(source);
                status.source_label = Some(source.label().into());
                status.status = "resolved".into();
                status.connected = !certificates.is_empty();
                status.certificates = certificates;
                status.errors.clear();
                status.attempts.push(resolver::Attempt {
                    source,
                    ok: true,
                    detail,
                });
                status.progression.push(resolver::ProgressStep {
                    step: if source == MiddlewareSource::DigiCoreBundled {
                        ProgressionStep::FallbackBundled
                    } else {
                        ProgressionStep::FallbackInstalled
                    },
                    state: StepState::Done,
                    detail: source.label().into(),
                });
                return;
            }
            Ok(None) => {
                status.attempts.push(resolver::Attempt {
                    source,
                    ok: false,
                    detail: "no token certificate through this source".into(),
                });
            }
            Err(error) => {
                status.attempts.push(resolver::Attempt {
                    source,
                    ok: false,
                    detail: error,
                });
            }
        }
    }
    if !tried_bundled {
        status.progression.push(resolver::ProgressStep {
            step: ProgressionStep::FallbackBundled,
            state: StepState::Skipped,
            detail: "no DigiCore-bundled middleware is packaged".into(),
        });
    }
    if status.source.is_none() {
        status.status = "unsupported".into();
        status.connected = false;
        status.progression.push(resolver::ProgressStep {
            step: ProgressionStep::Unsupported,
            state: StepState::Failed,
            detail: "no device-compatible middleware source".into(),
        });
    }
    let _ = reader;
}

fn probe_modules(
    modules: &[std::path::PathBuf],
) -> Result<Option<(Vec<CertificateSummary>, String)>, String> {
    for module in modules {
        let tokens = match discovery::tokens_for(module) {
            Ok(tokens) => tokens,
            Err(_) => continue,
        };
        let Some(tokens) = tokens.as_array() else {
            continue;
        };
        for token in tokens {
            let Some(slot) = token["slot"].as_u64() else {
                continue;
            };
            let inventory = match discovery::certificates_for(module, slot) {
                Ok(inventory) => inventory,
                Err(_) => continue,
            };
            let Some(entries) = inventory.as_array() else {
                continue;
            };
            let mut seen = HashSet::new();
            let mut summaries = Vec::new();
            for entry in entries {
                let Some(encoded) = entry["certificate_der_base64"].as_str() else {
                    continue;
                };
                let Ok(der) = STANDARD.decode(encoded) else {
                    continue;
                };
                let Ok(certificate) = ProviderCertificate::from_der(der, None, false) else {
                    continue;
                };
                if seen.insert(certificate.fingerprint_sha256.clone()) {
                    summaries.push(CertificateSummary {
                        fingerprint_sha256: certificate.fingerprint_sha256,
                        subject: certificate.subject,
                        serial: certificate.serial,
                        key_id_hex: entry["id_hex"].as_str().unwrap_or_default().into(),
                        has_private_key: certificate.has_private_key,
                    });
                }
            }
            if !summaries.is_empty() {
                return Ok(Some((
                    summaries,
                    format!(
                        "{} certificate(s) from {}",
                        token["label"].as_str().unwrap_or("token"),
                        module.display()
                    ),
                )));
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::embedded::{
        setup::{PackageKind, SetupPackage},
        topology::AttachedVolume,
        trust::{Authenticode, SignatureStatus},
    };

    fn token_volume(reader: &str, drive: &str) -> AttachedVolume {
        AttachedVolume {
            reader: reader.into(),
            reader_devnode: String::new(),
            container_id: "{container}".into(),
            storage_devnode: "USBSTOR\\CDROM".into(),
            drive: drive.into(),
            volume_path: None,
            status: AssociationStatus::Verified,
            readerless: true,
        }
    }

    fn inventory_with(kinds: Vec<PackageKind>) -> SetupInventory {
        SetupInventory {
            drive: "E:".into(),
            capacity_bytes: Some(1_054_720),
            skipped: None,
            autorun: None,
            packages: kinds
                .into_iter()
                .map(|kind| SetupPackage {
                    name: "setup.exe".into(),
                    path: "E:\\setup.exe".into(),
                    kind,
                    launched_by_autorun: false,
                    size: 1,
                    sha256: None,
                    format: None,
                    architecture: None,
                    signature: Authenticode {
                        status: SignatureStatus::Unsigned,
                        signer_subject: None,
                        catalog_signature: false,
                    },
                })
                .collect(),
            truncated: false,
        }
    }

    #[test]
    fn setup_stamp_changes_when_a_different_token_reuses_the_drive() {
        let mut first = inventory_with(vec![PackageKind::Installer]);
        first.packages[0].sha256 = Some("first".into());
        let mut second = first.clone();
        second.packages[0].sha256 = Some("second".into());
        assert_ne!(setup_stamp(&first), setup_stamp(&second));
        second.packages[0].sha256 = None;
        assert_eq!(setup_stamp(&second), None);
    }

    #[test]
    fn a_virtual_drive_is_a_token_only_with_a_setup_package() {
        let topology = TopologyReport {
            volumes: vec![
                token_volume("USB Token 2000AUTO (E:)", "E:\\"),
                token_volume("USB Token ePass (F:)", "F:\\"),
                token_volume("USB Token Other (G:)", "G:\\"),
            ],
            readers: Vec::new(),
            problems: Vec::new(),
        };
        let mut setups = HashMap::new();
        setups.insert(
            "USB Token 2000AUTO (E:)".to_string(),
            inventory_with(vec![PackageKind::Executable]),
        );
        setups.insert(
            "USB Token ePass (F:)".to_string(),
            inventory_with(vec![PackageKind::Archive]),
        );
        // No inventory at all (for example, the volume was too large) is not a token.
        assert_eq!(
            readerless_names(&topology, &setups),
            vec!["USB Token 2000AUTO (E:)".to_string()]
        );
    }

    #[test]
    fn only_a_resolved_scan_is_reused() {
        assert!(is_cacheable(ResolutionStatus::Resolved));
        assert!(!is_cacheable(ResolutionStatus::Failed));
        assert!(!is_cacheable(ResolutionStatus::UncertainAssociation));
    }

    #[test]
    fn fallback_order_is_strict_and_device_scoped() {
        assert_eq!(
            fallback_order(true, true, true),
            Some(MiddlewareSource::UsbEmbedded)
        );
        assert_eq!(
            fallback_order(false, true, true),
            Some(MiddlewareSource::DigiCoreBundled)
        );
        assert_eq!(
            fallback_order(false, false, true),
            Some(MiddlewareSource::SystemInstalled)
        );
        assert_eq!(fallback_order(false, false, false), None);
    }
}
