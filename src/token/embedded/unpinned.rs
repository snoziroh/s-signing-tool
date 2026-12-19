//! General nested setup scanner for token packages without a pinned profile.
//!
//! When no pinned profile matches a token, this unpacks every setup package on
//! the token through the nested archives it contains (program, installer,
//! cabinet), probes each PKCS#11 DLL in the isolated worker of the matching
//! bitness, and keeps the first DLL that reports certificates. Nothing here is
//! pinned, so every step says so. The installer signature is reported, but an
//! expired or unverifiable signature does not prevent compatibility probing.
//! The DLL receives the package files it needs,
//! wherever they sit in the package. A dependency that neither the package nor
//! the system provides is reported by name instead of being loaded.
use super::{
    archive::{self, ArchiveLimits, CandidateFile, ModuleScope, PreparedExtraction},
    msi,
    resolver::{
        Attempt, CertificateSummary, EvidenceProber, MiddlewareSource, ProgressStep,
        ProgressionStep, RealProber, Resolution, ResolutionReport, ResolutionStatus,
        ResolveOptions, SelectedModule, StepState, verify_worker_evidence,
    },
    setup::{self, PackageKind},
    topology::{AssociationStatus, AttachedVolume, TopologyReport},
    trust,
};
use crate::token::{pe, provider::ProviderCertificate, worker_protocol::WorkerEvidence};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    fs,
    path::{Path, PathBuf},
};

/// Levels searched for one package: the setup program, the installer it
/// carries, and the cabinet inside that installer.
const MAX_LEVELS: usize = 3;
/// Most unpacked levels kept at once for one package.
const MAX_PREPARATIONS: usize = 16;
/// Programs tried on one volume.
const MAX_PACKAGES: usize = 8;
/// Package files copied into one module folder beyond the module's own siblings.
const MAX_DEPENDENCIES: usize = 32;
/// DLL names listed in one attempt that explains a module which did not load.
const MAX_NAMED: usize = 6;

/// A token certificate reached through the development opt-in, with what the
/// worker needs to sign with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpinnedCertificate {
    pub der: Vec<u8>,
    pub key_id: Vec<u8>,
    pub slot: u64,
}

/// The unpacked module that the certificates were read from. Its files stay on
/// disk only while this value is alive.
pub struct UnpinnedStage {
    _preparations: Vec<PreparedExtraction>,
    pub module: PathBuf,
    pub certificates: Vec<UnpinnedCertificate>,
}

/// One package unpacked through its nested archives. Every level stays on disk
/// while this value is alive.
struct UnpinnedSearch {
    preparations: Vec<PreparedExtraction>,
    /// PKCS#11 payloads, each with the index of the level that holds it.
    candidates: Vec<(usize, CandidateFile)>,
}

/// The payload that answered, with what is needed to use it.
struct Found {
    package: PathBuf,
    search: UnpinnedSearch,
    candidate: usize,
    module: PathBuf,
    evidence: WorkerEvidence,
    certificates: Vec<ProviderCertificate>,
}

/// Archive kinds that can hide further payloads: cabinet, OLE (MSI), 7z and zip.
fn is_container(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut head = [0u8; 8];
    let Ok(read) = file.read(&mut head) else {
        return false;
    };
    let head = &head[..read];
    head.starts_with(b"MSCF")
        || head.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
        || head.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
        || head.starts_with(b"PK\x03\x04")
}

/// Unpacks `package` and every container inside it, breadth first. Failing to open
/// the package itself is an error; a nested container that cannot be opened is skipped.
/// Each installer's `File` table names the members of its cabinets, and those names
/// reach every level below it.
fn search_package(package: &Path, limits: &ArchiveLimits) -> Result<UnpinnedSearch, String> {
    let mut search = UnpinnedSearch {
        preparations: Vec::new(),
        candidates: Vec::new(),
    };
    let mut names = HashMap::new();
    let mut queue = vec![(package.to_path_buf(), 0usize)];
    let mut next = 0;
    while next < queue.len() && search.preparations.len() < MAX_PREPARATIONS {
        let (path, depth) = queue[next].clone();
        next += 1;
        let mut prepared = match archive::extract_prepared_in(&path, limits, ModuleScope::AnyFile) {
            Ok(prepared) => prepared,
            Err(error) if depth == 0 => return Err(error.to_string()),
            Err(_) => continue,
        };
        let files = prepared.stage_files();
        names.extend(msi::file_names(&files));
        prepared.apply_installer_names(&names);
        let level = search.preparations.len();
        search.candidates.extend(
            prepared
                .report
                .candidates
                .iter()
                .filter(|candidate| {
                    candidate.pkcs11_entrypoint_hint && is_dll(&candidate.archive_path)
                })
                .map(|candidate| (level, candidate.clone())),
        );
        if depth + 1 < MAX_LEVELS {
            for file in files {
                if is_container(&file) {
                    queue.push((file, depth + 1));
                }
            }
        }
        search.preparations.push(prepared);
    }
    Ok(search)
}

/// A PKCS#11 module is a DLL. A program that only mentions the entry point is not one.
fn is_dll(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(".dll")
}

/// A file of the package that a module may need: where it is staged and its name.
struct Available {
    path: PathBuf,
    name: String,
    architecture: String,
}

/// Every DLL of every unpacked level, so that a module can take what it needs
/// from anywhere in the package.
fn package_files(search: &UnpinnedSearch) -> Vec<Available> {
    search
        .preparations
        .iter()
        .flat_map(|prepared| {
            prepared
                .report
                .candidates
                .iter()
                .filter(|file| is_dll(&file.archive_path))
                .map(move |file| Available {
                    path: prepared.root().join(file.staged_name.replace('/', "\\")),
                    name: file
                        .archive_path
                        .rsplit(['\\', '/'])
                        .next()
                        .unwrap_or_default()
                        .to_ascii_lowercase(),
                    architecture: file.architecture.clone(),
                })
        })
        .collect()
}

/// Whether a file contains the given bytes. An unreadable file contains nothing.
fn file_contains(path: &Path, needle: &[u8]) -> bool {
    fs::read(path).is_ok_and(|bytes| bytes.windows(needle.len()).any(|window| window == needle))
}

/// DLL names that a file contains as text, in lower case. A loader can ask for
/// them at run time, so they are needs of the file as well as its imports.
fn named_dlls(bytes: &[u8]) -> BTreeSet<String> {
    bytes
        .split(|&byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')))
        .map(|token| String::from_utf8_lossy(token).to_ascii_lowercase())
        .filter(|token| token.len() > ".dll".len() && token.ends_with(".dll"))
        .collect()
}

/// Copies into the module's folder the package files that the module needs and
/// the folder does not have yet. A need is an import, or a DLL name that a file
/// contains as text, followed through the package until nothing new appears. The
/// system's own copies are left alone, and only files of the module's
/// architecture are taken, so a 32-bit module never receives a 64-bit file.
fn stage_dependencies(module: &Path, architecture: &str, available: &[Available]) {
    let Some(folder) = module.parent() else {
        return;
    };
    let mut present: HashSet<String> = folder_names(module).into_iter().collect();
    let system = system_directories();
    // Files whose needs have been followed. A sibling that the module needs counts
    // as well: it can need a file from elsewhere in the package.
    let mut visited: HashSet<String> = module
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .into_iter()
        .collect();
    let mut pending = VecDeque::from([module.to_path_buf()]);
    let mut copied = 0;
    while let Some(file) = pending.pop_front() {
        let Ok(bytes) = fs::read(&file) else {
            continue;
        };
        let mut needs = named_dlls(&bytes);
        if let Ok(info) = pe::inspect(&bytes) {
            needs.extend(info.imports.iter().map(|name| name.to_ascii_lowercase()));
        }
        for name in needs {
            if present.contains(&name) {
                if visited.insert(name.clone()) {
                    pending.push_back(folder.join(&name));
                }
                continue;
            }
            let virtual_set = name.starts_with("api-ms-") || name.starts_with("ext-ms-");
            let on_system = system
                .iter()
                .any(|directory| directory.join(&name).is_file());
            if virtual_set || on_system || copied == MAX_DEPENDENCIES {
                continue;
            }
            let Some(source) = available
                .iter()
                .find(|file| file.architecture == architecture && file.name == name)
            else {
                continue;
            };
            let target = folder.join(&name);
            if fs::copy(&source.path, &target).is_err() {
                continue;
            }
            present.insert(name.clone());
            visited.insert(name);
            copied += 1;
            pending.push_back(target);
        }
    }
}

/// Imports that neither the module's folder nor the system provides. The folder's
/// own files are followed, so a dependency's missing import is named as well. A
/// missing name stops the load, so the worker is never asked for such a module.
fn missing_dependencies(module: &Path) -> Vec<String> {
    let Some(folder) = module.parent() else {
        return Vec::new();
    };
    let names = folder_names(module);
    let system = system_directories();
    let mut pending = vec![module.to_path_buf()];
    let mut visited = HashSet::new();
    let mut missing = BTreeSet::new();
    while let Some(file) = pending.pop() {
        let Ok(bytes) = fs::read(&file) else {
            continue;
        };
        let Ok(info) = pe::inspect(&bytes) else {
            continue;
        };
        missing.extend(missing_from(&info.imports, &names, &system));
        for name in &info.imports {
            let lower = name.to_ascii_lowercase();
            if names.contains(&lower) && visited.insert(lower.clone()) {
                pending.push(folder.join(lower));
            }
        }
    }
    missing.into_iter().collect()
}

/// Lower-case names of the files beside the module.
fn folder_names(module: &Path) -> Vec<String> {
    module
        .parent()
        .and_then(|directory| fs::read_dir(directory).ok())
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default()
}

/// DLL names that the module contains as text and that neither its folder nor the
/// system provides, as a phrase to add to a failed attempt. A loader can ask for
/// these at run time, so they only explain a failure; a module is never skipped
/// because of them.
fn unresolved_names(module: &Path) -> String {
    let Ok(bytes) = fs::read(module) else {
        return String::new();
    };
    let own = module
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let named: Vec<String> = named_dlls(&bytes)
        .into_iter()
        .filter(|name| *name != own)
        .collect();
    let missing = missing_from(&named, &folder_names(module), &system_directories());
    if missing.is_empty() {
        return String::new();
    }
    let shown: Vec<&str> = missing.iter().take(MAX_NAMED).map(String::as_str).collect();
    format!(
        "; the module names {}, which is not beside it or in the system folders",
        shown.join(", ")
    )
}

fn system_directories() -> Vec<PathBuf> {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    vec![root.join("System32"), root.join("SysWOW64")]
}

/// The rule behind `missing_dependencies`, kept pure so it can be tested. API sets
/// are virtual and always resolve.
fn missing_from(imports: &[String], folder: &[String], system: &[PathBuf]) -> Vec<String> {
    imports
        .iter()
        .filter(|name| {
            let lower = name.to_ascii_lowercase();
            let virtual_set = lower.starts_with("api-ms-") || lower.starts_with("ext-ms-");
            let in_folder = folder.iter().any(|file| file.eq_ignore_ascii_case(&lower));
            let on_system = system
                .iter()
                .any(|directory| directory.join(&lower).is_file());
            !(virtual_set || in_folder || on_system)
        })
        .cloned()
        .collect()
}

/// Asks the worker for the module's evidence. The evidence counts only when it is
/// consistent and reports at least one certificate.
fn probe_module<P: EvidenceProber>(
    module: &Path,
    candidate: &CandidateFile,
    prober: &P,
) -> Result<(WorkerEvidence, Vec<ProviderCertificate>), String> {
    let evidence = prober.probe(module, &candidate.sha256)?;
    let certificates = verify_worker_evidence(&evidence, module, &candidate.sha256, &[])?;
    if certificates.is_empty() {
        return Err("the worker reported no certificates".into());
    }
    Ok((evidence, certificates))
}

/// Setup packages on the volume, from the same read-only listing that the UI shows:
/// the program the autorun opens first, then installers, programs and archives.
/// Subfolders and archives count, so a package need not sit on the volume's root.
fn packages_on(volume: &AttachedVolume, limits: &ArchiveLimits) -> Vec<PathBuf> {
    setup::inventory(&volume.drive)
        .packages
        .into_iter()
        .filter(|package| {
            matches!(
                package.kind,
                PackageKind::Installer | PackageKind::Executable | PackageKind::Archive
            ) && package.size <= limits.max_archive_bytes
        })
        .take(MAX_PACKAGES)
        .map(|package| PathBuf::from(package.path))
        .collect()
}

/// Tries each program on the volume and each payload it contains, and keeps the
/// first payload that reports certificates. Every failure is recorded as an attempt.
/// A payload that appears more than once is tried once.
fn find_payload<P: EvidenceProber>(
    volume: &AttachedVolume,
    options: &ResolveOptions,
    prober: &P,
    attempts: &mut Vec<Attempt>,
) -> Option<Found> {
    for package in packages_on(volume, &options.archive_limits) {
        let before = match trust::sha256_file(&package, options.archive_limits.max_archive_bytes) {
            Ok((_, hash)) => hash,
            Err(error) => {
                attempts.push(Attempt {
                    source: MiddlewareSource::UsbEmbedded,
                    ok: false,
                    detail: format!("{}: {error}", package.display()),
                });
                continue;
            }
        };
        let search = match search_package(&package, &options.archive_limits) {
            Ok(search) => search,
            Err(error) => {
                attempts.push(Attempt {
                    source: MiddlewareSource::UsbEmbedded,
                    ok: false,
                    detail: format!("{} could not be unpacked: {error}", package.display()),
                });
                continue;
            }
        };
        if !matches!(trust::sha256_file(&package, options.archive_limits.max_archive_bytes), Ok((_, hash)) if hash == before)
        {
            attempts.push(Attempt {
                source: MiddlewareSource::UsbEmbedded,
                ok: false,
                detail: format!("{}: bộ cài đã thay đổi trong khi đọc", package.display()),
            });
            continue;
        }
        let available = package_files(&search);
        if search.candidates.is_empty() {
            // Say what the package does offer, so that a failure is not a guess.
            let csp = available
                .iter()
                .filter(|file| file_contains(&file.path, b"CPAcquireContext\0"))
                .count();
            if csp > 0 {
                attempts.push(Attempt {
                    source: MiddlewareSource::UsbEmbedded,
                    ok: false,
                    detail: format!(
                        "{} has no PKCS#11 module; {csp} DLL(s) in it provide Windows CSP functions (CPAcquireContext), which this path does not load",
                        package.display()
                    ),
                });
            }
        }
        let mut tried = HashSet::new();
        for index in 0..search.candidates.len() {
            let level = search.candidates[index].0;
            let candidate = search.candidates[index].1.clone();
            if !tried.insert(candidate.sha256.clone()) {
                continue;
            }
            let outcome = search.preparations[level]
                .prepare_module_dir_for(
                    &candidate.sha256,
                    trust::process_arch_name(&candidate.architecture),
                )
                .ok_or_else(|| "module folder could not be prepared".to_string())
                .and_then(|module| {
                    stage_dependencies(&module, &candidate.architecture, &available);
                    let missing = missing_dependencies(&module);
                    if !missing.is_empty() {
                        return Err(format!("missing dependency: {}", missing.join(", ")));
                    }
                    let (evidence, certificates) = probe_module(&module, &candidate, prober)
                        .map_err(|detail| format!("{detail}{}", unresolved_names(&module)))?;
                    Ok((module, evidence, certificates))
                });
            match outcome {
                Ok((module, evidence, certificates)) => {
                    return Some(Found {
                        package,
                        search,
                        candidate: index,
                        module,
                        evidence,
                        certificates,
                    });
                }
                Err(detail) => attempts.push(Attempt {
                    source: MiddlewareSource::UsbEmbedded,
                    ok: false,
                    detail: format!(
                        "unpinned {} in {} ({}): {detail}",
                        candidate.archive_path,
                        package.display(),
                        candidate.architecture
                    ),
                }),
            }
        }
    }
    None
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

/// Scans nested packages when no pinned profile matched.
pub fn resolve_unpinned(
    reader: &str,
    volume: AttachedVolume,
    options: &ResolveOptions,
    mut progression: Vec<ProgressStep>,
    mut attempts: Vec<Attempt>,
    mut errors: Vec<String>,
) -> Resolution {
    progress(
        &mut progression,
        ProgressionStep::MiddlewareVerified,
        StepState::Skipped,
        "token setup package and payload are not pinned; worker probing is used",
    );
    let Some(found) = find_payload(&volume, options, &RealProber, &mut attempts) else {
        let detail = if packages_on(&volume, &options.archive_limits).is_empty() {
            "the associated volume contains no setup program"
        } else {
            "no unpacked payload reported certificates"
        };
        errors.push(detail.into());
        errors.extend(
            attempts
                .iter()
                .filter(|attempt| !attempt.ok)
                .map(|attempt| attempt.detail.clone()),
        );
        progress(
            &mut progression,
            ProgressionStep::CertificatesDiscovered,
            StepState::Failed,
            detail,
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
            errors,
            legacy_in_process_path: false,
        };
        return Resolution {
            report,
            certificates: Vec::new(),
            stages: Vec::new(),
        };
    };
    let Found {
        package,
        search,
        candidate,
        module,
        evidence,
        certificates,
    } = found;
    let (level, selected) = search.candidates[candidate].clone();
    let extraction = search.preparations[level].report.clone();
    let installer = trust::assess_installer(&package)
        .ok()
        .map(|mut assessment| {
            assessment.profile = "unpinned-usb".into();
            assessment
                .reasons
                .push("no pinned profile matches; probed from the attached token".into());
            assessment
        });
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
        format!(
            "{} certificate(s) from an unpinned payload",
            certificates.len()
        ),
    );
    progress(
        &mut progression,
        ProgressionStep::CertificateSelectionAvailable,
        StepState::Done,
        format!("{} fingerprint(s)", certificates.len()),
    );
    attempts.push(Attempt {
        source: MiddlewareSource::UsbEmbedded,
        ok: true,
        detail: format!(
            "unpinned: {} certificate(s) from {}",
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
        installer,
        extraction: Some(extraction),
        selected_module: Some(SelectedModule {
            source: MiddlewareSource::UsbEmbedded,
            path: module.display().to_string(),
            sha256: selected.sha256.clone(),
            architecture: selected.architecture.clone(),
            entry_id: selected.entry_id.clone(),
            archive_path: selected.archive_path.clone(),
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
        stages: search.preparations,
    }
}

/// Development opt-in for the certificate list and for signing. Finds the first
/// token payload that reports certificates and keeps its files until the returned
/// value is dropped. Returns `None` when the opt-in is off or nothing matched.
pub fn stage_unpinned(
    topology: &TopologyReport,
    options: &ResolveOptions,
) -> Option<UnpinnedStage> {
    if !trust::unpinned_token_software_allowed() {
        return None;
    }
    for volume in topology
        .volumes
        .iter()
        .filter(|volume| volume.status == AssociationStatus::Verified)
    {
        let mut attempts = Vec::new();
        let Some(found) = find_payload(volume, options, &RealProber, &mut attempts) else {
            continue;
        };
        let certificates = found
            .evidence
            .certificates
            .iter()
            .filter_map(|entry| {
                Some(UnpinnedCertificate {
                    der: STANDARD.decode(&entry.der_base64).ok()?,
                    key_id: hex::decode(&entry.id_hex).ok()?,
                    slot: entry.slot,
                })
            })
            .collect();
        return Some(UnpinnedStage {
            _preparations: found.search.preparations,
            module: found.module,
            certificates,
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::worker_protocol::{EvidenceCertificate, EvidenceSlot};

    #[test]
    fn a_dependency_is_missing_only_when_neither_folder_nor_system_has_it() {
        let system = std::env::temp_dir().join(format!(
            "digicore-deps-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&system).unwrap();
        fs::write(system.join("kernel32.dll"), b"x").unwrap();
        let imports = vec![
            "kernel32.dll".to_string(),
            "shuttlecsp11_3003.dll".to_string(),
            "api-ms-win-core-synch-l1-2-0.dll".to_string(),
            "sibling.dll".to_string(),
        ];
        let folder = vec!["sibling.dll".to_string()];
        assert_eq!(
            missing_from(&imports, &folder, std::slice::from_ref(&system)),
            vec!["shuttlecsp11_3003.dll".to_string()]
        );
        fs::remove_dir_all(&system).ok();
    }

    #[test]
    fn containers_are_recognized_by_their_signatures_only() {
        let directory = std::env::temp_dir().join(format!("digicore-magic-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let cases: [(&str, &[u8], bool); 5] = [
            ("cab.bin", b"MSCF\x00\x00\x00\x00", true),
            (
                "msi.bin",
                &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1],
                true,
            ),
            (
                "seven.bin",
                &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0, 0],
                true,
            ),
            ("zip.bin", b"PK\x03\x04\x14\x00", true),
            ("plain.bin", b"MZ\x90\x00 not a container", false),
        ];
        for (name, bytes, expected) in cases {
            let path = directory.join(name);
            fs::write(&path, bytes).unwrap();
            assert_eq!(is_container(&path), expected, "{name}");
        }
        fs::remove_dir_all(&directory).ok();
    }

    #[test]
    fn unpinned_probe_keeps_only_a_payload_that_reports_certificates() {
        struct Scripted(std::cell::RefCell<Vec<Result<WorkerEvidence, String>>>);
        impl EvidenceProber for Scripted {
            fn probe(
                &self,
                _module: &Path,
                _expected_sha256: &str,
            ) -> Result<WorkerEvidence, String> {
                self.0.borrow_mut().remove(0)
            }
        }
        let module = std::env::current_exe().unwrap();
        let (_, hash) = trust::sha256_file(&module, u64::MAX).unwrap();
        let der = include_bytes!("../../../tests/fixtures/ctsign/certificate.der").to_vec();
        let fingerprint = ProviderCertificate::from_der(der.clone(), None, false)
            .unwrap()
            .fingerprint_sha256;
        let evidence = WorkerEvidence {
            protocol: 1,
            worker_architecture: "x86_64".into(),
            module_path: module.display().to_string(),
            module_sha256_before: hash.clone(),
            module_sha256_after: hash.clone(),
            architecture: "x64".into(),
            pe_machine: 0x8664,
            function_list_loaded: true,
            initialized: true,
            slots: vec![EvidenceSlot {
                slot: 1,
                token_present: true,
            }],
            token: None,
            certificates: vec![EvidenceCertificate {
                slot: 1,
                id_hex: "01".into(),
                label: "x".into(),
                der_base64: STANDARD.encode(&der),
                fingerprint_sha256: fingerprint.clone(),
            }],
            finalized: true,
            elapsed_ms: 1,
            error: None,
        };
        let without_certificates = WorkerEvidence {
            certificates: Vec::new(),
            ..evidence.clone()
        };
        let prober = Scripted(std::cell::RefCell::new(vec![
            Err("worker refused".into()),
            Ok(without_certificates),
            Ok(evidence),
        ]));
        let candidate = CandidateFile {
            entry_id: "1:x64".into(),
            archive_path: "$SYSDIR\\Safe-ca.dll".into(),
            staged_name: "Safe-ca.dll".into(),
            size: 1,
            sha256: hash,
            architecture: "x64".into(),
            machine: 0x8664,
            imports: Vec::new(),
            pkcs11_entrypoint_hint: true,
            signature: trust::Authenticode {
                status: trust::SignatureStatus::Unsigned,
                signer_subject: None,
                catalog_signature: false,
            },
            duplicate_group_size: 1,
            identical_to: Vec::new(),
        };
        let refused = match probe_module(&module, &candidate, &prober) {
            Err(error) => error,
            Ok(_) => panic!("a refused payload was accepted"),
        };
        assert!(refused.contains("worker refused"), "{refused}");
        assert!(probe_module(&module, &candidate, &prober).is_err());
        let (_, certificates) = match probe_module(&module, &candidate, &prober) {
            Ok(found) => found,
            Err(error) => panic!("valid evidence was rejected: {error}"),
        };
        assert_eq!(certificates.len(), 1);
        assert_eq!(certificates[0].fingerprint_sha256, fingerprint);
    }

    #[test]
    fn only_dll_names_are_pkcs11_modules() {
        assert!(is_dll("BkavCA.DLL"));
        assert!(!is_dll("BkavCATokenManager.exe"));
    }

    #[test]
    fn a_failed_module_names_only_the_dlls_that_are_unresolved() {
        let directory = std::env::temp_dir().join(format!("digicore-named-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let module = directory.join("BkavCA.dll");
        fs::write(
            &module,
            b"MZ kernel32.dll libeay32.dll ShuttleCsp11_3003.dll BkavCA.dll",
        )
        .unwrap();
        fs::write(directory.join("libeay32.dll"), b"x").unwrap();
        let text = unresolved_names(&module);
        fs::remove_dir_all(&directory).ok();
        assert!(text.contains("shuttlecsp11_3003.dll"), "{text}");
        for resolved in ["libeay32.dll", "bkavca.dll"] {
            assert!(!text.contains(resolved), "{text}");
        }
        // kernel32.dll is resolved from System32, which only Windows has.
        if cfg!(windows) {
            assert!(!text.contains("kernel32.dll"), "{text}");
        }
    }

    #[test]
    fn named_dlls_are_lower_case_dll_tokens_only() {
        let names = named_dlls(b"x\0ShuttleCsp11_3003.dll\0 kernel32.DLL dll.txt helper-2.dll");
        assert_eq!(
            names.into_iter().collect::<Vec<_>>(),
            ["helper-2.dll", "kernel32.dll", "shuttlecsp11_3003.dll"]
        );
    }

    #[test]
    fn a_module_takes_the_package_files_it_names_for_its_architecture() {
        let root = std::env::temp_dir().join(format!("digicore-deps-{}", std::process::id()));
        let folder = root.join("modules").join("module");
        let package = root.join("package");
        fs::create_dir_all(&folder).unwrap();
        fs::create_dir_all(&package).unwrap();
        fs::write(
            folder.join("module.dll"),
            b"MZ helper.dll kernel32.dll sibling.dll",
        )
        .unwrap();
        fs::write(folder.join("sibling.dll"), b"sibling needs grand.dll").unwrap();
        for (name, text) in [
            ("helper64.dll", "x64 copy"),
            ("helper32.dll", "x86 helper.dll deep.dll"),
            ("deep.dll", "deep"),
            ("grand.dll", "grand"),
            ("other.dll", "other"),
        ] {
            fs::write(package.join(name), text).unwrap();
        }
        let file = |name: &str, path: &str, architecture: &str| Available {
            path: package.join(path),
            name: name.into(),
            architecture: architecture.into(),
        };
        let available = [
            file("helper.dll", "helper64.dll", "x64"),
            file("helper.dll", "helper32.dll", "x86"),
            file("deep.dll", "deep.dll", "x86"),
            file("grand.dll", "grand.dll", "x86"),
            file("other.dll", "other.dll", "x86"),
        ];
        stage_dependencies(&folder.join("module.dll"), "x86", &available);
        let copied = fs::read(folder.join("helper.dll")).unwrap();
        let deeper = fs::read(folder.join("deep.dll")).unwrap();
        let grand = fs::read(folder.join("grand.dll")).unwrap();
        let other_exists = folder.join("other.dll").exists();
        let system_exists = folder.join("kernel32.dll").exists();
        fs::remove_dir_all(&root).ok();
        assert_eq!(copied, b"x86 helper.dll deep.dll");
        assert_eq!(deeper, b"deep");
        assert_eq!(grand, b"grand");
        assert!(!other_exists);
        assert!(!system_exists);
    }

    #[test]
    fn a_file_is_searched_for_the_exact_entry_point_bytes() {
        let path =
            std::env::temp_dir().join(format!("digicore-contains-{}.bin", std::process::id()));
        fs::write(&path, b"xCPAcquireContext\0y").unwrap();
        let found = file_contains(&path, b"CPAcquireContext\0");
        let other = file_contains(&path, b"CPGetProvParam\0");
        fs::remove_file(&path).ok();
        assert!(found);
        assert!(!other);
    }
}
