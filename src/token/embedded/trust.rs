//! Explicit reference-device trust policy.
//!
//! There is no "any signed DLL is safe" rule here. The FPT reference installer
//! is pinned by SHA-256, its Authenticode signature must verify, its signer must
//! be the recorded publisher, and only the recorded middleware hashes may be
//! loaded. Extracted modules are never copied into Git or into a redistributable
//! package; the default lifecycle is a temporary, user-scoped session.
use crate::token::embedded::archive::CandidateFile;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

pub const FPT_INSTALLER_SHA256: &str =
    "9BA07368BFE8E0AB5990A4E262CEF3028989F68C66C4A316717DFB8B79A2ED55";
pub const FPT_INSTALLER_SIZE: u64 = 1_934_664;
pub const FPT_SIGNER_SUBJECT: &str = "MOBILE-ID TECHNOLOGIES AND SERVICES JOINT STOCK COMPANY";
pub const FPT_PRODUCT: &str = "FPT Certification Authority Token Manager v4";
pub const FPT_VERSION: &str = "1.1.20.1221";

/// Exact extracted PKCS#11 payload hashes recorded from the reference package.
/// Both are the same middleware for different process architectures.
pub const FPT_PKCS11_X64_SHA256: &str =
    "D5FBF36D2A586FBCD2DF69C10183F9E15C82801CC5CED5D8F35E017F7579188E";
pub const FPT_PKCS11_X86_SHA256: &str =
    "0564AC3CF6EA318940826D0279E71BCCFEED16CC1EBF31ECE58614613D3CED99";
pub const FPT_ALLOWED_PKCS11_SHA256: &[&str] = &[FPT_PKCS11_X64_SHA256, FPT_PKCS11_X86_SHA256];

/// Certificate fingerprints observed through the existing FPT vendor
/// middleware on the reference token. The embedded path must reproduce exactly
/// these two fingerprints, not merely "some" certificates.
pub const FPT_VENDOR_BASELINE_FINGERPRINTS: &[&str] = &[
    "5d7418b7a512bd36b8da784a616518b49bac5eaf6650e28dd97f95a4c31484dd",
    "af8250d616226461336375daeee2909fa79880a1992e30db6c6a89c16d575f08",
];

/// CKCA OrigSign token manager 1.0.13.426 (Feitian ePass2000Auto family). The
/// installer, signer and both PKCS#11 payloads were recorded from a token's own
/// virtual CD-ROM; nothing else is accepted for this profile.
pub const CKCA_INSTALLER_SHA256: &str =
    "615822F83808D8CC5018FFCB9F3BBC696997C9944BFD60727BD23B9468B43AE5";
pub const CKCA_INSTALLER_SIZE: u64 = 942_624;
pub const CKCA_SIGNER_SUBJECT: &str = "CYBERLOTUS VIETNAM TECHNOLOGY JSC";
pub const CKCA_PRODUCT: &str = "CKCA OrigSign Token Manager";
pub const CKCA_VERSION: &str = "1.0.13.426";
pub const CKCA_PKCS11_X64_SHA256: &str =
    "F7B3D001D3EB4C4818FD54D30C9FB4F85709301F197DAA9EB83A55CCCED1D71A";
pub const CKCA_PKCS11_X86_SHA256: &str =
    "8933D1A095E7E2335D00514A42660B15624354B1A13B15458F3A277645B7FDE2";
pub const CKCA_ALLOWED_PKCS11_SHA256: &[&str] = &[CKCA_PKCS11_X64_SHA256, CKCA_PKCS11_X86_SHA256];

/// One token family whose own installer may be unpacked. Every field is pinned;
/// there is no rule that accepts an unknown installer or DLL.
#[derive(Clone, Copy, Debug)]
pub struct TokenProfile {
    pub id: &'static str,
    pub product: &'static str,
    pub version: &'static str,
    pub installer_sha256: &'static str,
    pub installer_size: u64,
    pub signer_subject: &'static str,
    pub allowed_pkcs11_sha256: &'static [&'static str],
    /// Lower-case file name prefix of the PKCS#11 payload and its companions.
    pub module_prefix: &'static str,
    /// Preferred payload name when several allowed copies exist.
    pub canonical_module: &'static str,
    /// Exact certificate set the extracted path must reproduce; empty when no
    /// baseline was recorded for the family.
    pub baseline_fingerprints: &'static [&'static str],
}

pub const FPT_PROFILE: TokenProfile = TokenProfile {
    id: "fpt-ca-v4",
    product: FPT_PRODUCT,
    version: FPT_VERSION,
    installer_sha256: FPT_INSTALLER_SHA256,
    installer_size: FPT_INSTALLER_SIZE,
    signer_subject: FPT_SIGNER_SUBJECT,
    allowed_pkcs11_sha256: FPT_ALLOWED_PKCS11_SHA256,
    module_prefix: "fptca",
    canonical_module: "fptca_v4.dll",
    baseline_fingerprints: FPT_VENDOR_BASELINE_FINGERPRINTS,
};

pub const CKCA_PROFILE: TokenProfile = TokenProfile {
    id: "ckca-origsign",
    product: CKCA_PRODUCT,
    version: CKCA_VERSION,
    installer_sha256: CKCA_INSTALLER_SHA256,
    installer_size: CKCA_INSTALLER_SIZE,
    signer_subject: CKCA_SIGNER_SUBJECT,
    allowed_pkcs11_sha256: CKCA_ALLOWED_PKCS11_SHA256,
    module_prefix: "ostc1_csp11",
    canonical_module: "ostc1_csp11.dll",
    baseline_fingerprints: &[],
};

pub const PROFILES: &[TokenProfile] = &[FPT_PROFILE, CKCA_PROFILE];

pub fn profile_by_id(id: &str) -> Option<&'static TokenProfile> {
    PROFILES.iter().find(|profile| profile.id == id)
}

/// True for the file name of a PKCS#11 payload or companion of any profile.
pub fn is_module_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.ends_with(".dll")
        && PROFILES
            .iter()
            .any(|profile| name.starts_with(profile.module_prefix))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    Valid,
    /// The file carries no embedded Authenticode signature.
    Unsigned,
    Invalid(i32),
    Unavailable(String),
}

impl SignatureStatus {
    pub fn is_valid(&self) -> bool {
        matches!(self, Self::Valid)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Authenticode {
    pub status: SignatureStatus,
    pub signer_subject: Option<String>,
    /// True when the file has no embedded signature but the reference policy
    /// accepts a catalog-backed signature. The initial FPT policy does not.
    pub catalog_signature: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageAssessment {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub hash_matches: bool,
    pub size_matches: bool,
    pub signature: Authenticode,
    pub signer_matches: bool,
    pub trusted: bool,
    pub reasons: Vec<String>,
    pub product: String,
    pub version: String,
    /// `TokenProfile::id` the installer was assessed against.
    pub profile: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleDecision {
    Allowed,
    NotInReferencePolicy,
    ArchitectureMismatch { module: String, process: String },
    SignatureInvalid,
    NotPkcs11Candidate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CachePolicy {
    /// Persistent caching is disabled until the operator establishes the right
    /// to store and reuse the vendor payload. Session extraction still works.
    pub persistent_cache_allowed: bool,
    pub operator_approval_required_for_persistence: bool,
}

impl Default for CachePolicy {
    fn default() -> Self {
        Self {
            persistent_cache_allowed: false,
            operator_approval_required_for_persistence: true,
        }
    }
}

pub fn pinned_installer() -> bool {
    true
}

pub(super) fn sha256_file(path: &Path, limit: u64) -> std::io::Result<(u64, String)> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "installer exceeds the reference size limit",
            ));
        }
        hasher.update(&buffer[..read]);
    }
    Ok((total, hex::encode(hasher.finalize()).to_ascii_uppercase()))
}

/// Applies the complete reference policy to the installer found on the token.
/// The installer is matched to a profile by its SHA-256; an installer that
/// matches none is assessed against the FPT profile so the reasons stay precise.
pub fn assess_installer(path: &Path) -> std::io::Result<PackageAssessment> {
    let limit = PROFILES
        .iter()
        .map(|profile| profile.installer_size)
        .max()
        .unwrap_or(FPT_INSTALLER_SIZE);
    let (size, sha256) = sha256_file(path, limit)?;
    let profile = PROFILES
        .iter()
        .find(|profile| sha256.eq_ignore_ascii_case(profile.installer_sha256))
        .unwrap_or(&FPT_PROFILE);
    let signature = authenticode(path);
    let signer_matches = signature.signer_subject.as_deref().is_some_and(|subject| {
        subject
            .to_ascii_uppercase()
            .contains(&profile.signer_subject.to_ascii_uppercase())
    });
    let hash_matches = sha256.eq_ignore_ascii_case(profile.installer_sha256);
    let size_matches = size == profile.installer_size;
    let signature_valid = signature.status.is_valid();
    let mut reasons = Vec::new();
    if !hash_matches {
        reasons.push("installer SHA-256 is not a recorded reference".to_string());
    }
    if !size_matches {
        reasons.push(format!(
            "installer size {size} does not match the recorded {}",
            profile.installer_size
        ));
    }
    if !signature_valid {
        reasons.push(format!(
            "Authenticode did not verify: {:?}",
            signature.status
        ));
    }
    if !signer_matches {
        reasons.push("Authenticode signer is not the recorded publisher".to_string());
    }
    Ok(PackageAssessment {
        path: path.display().to_string(),
        size,
        sha256,
        hash_matches,
        size_matches,
        signature,
        signer_matches,
        trusted: hash_matches && size_matches && signature_valid && signer_matches,
        reasons,
        product: profile.product.into(),
        version: profile.version.into(),
        profile: profile.id.into(),
    })
}

/// Applies the FPT policy to one extracted candidate.
pub fn assess_candidate(candidate: &CandidateFile) -> ModuleDecision {
    assess_candidate_for(&FPT_PROFILE, candidate)
}

/// Applies a profile's policy to one extracted candidate. Only the recorded
/// payloads for the running process architecture may be loaded.
pub fn assess_candidate_for(profile: &TokenProfile, candidate: &CandidateFile) -> ModuleDecision {
    if !candidate.pkcs11_entrypoint_hint {
        return ModuleDecision::NotPkcs11Candidate;
    }
    // The reference payload is Authenticode-signed by the vendor. Fail closed on
    // Windows if the signature is missing or invalid; the hash allow-list is
    // still required below.
    if cfg!(windows) && !candidate.signature.status.is_valid() {
        return ModuleDecision::SignatureInvalid;
    }
    let allowed = profile
        .allowed_pkcs11_sha256
        .iter()
        .any(|hash| hash.eq_ignore_ascii_case(&candidate.sha256));
    if !allowed {
        return ModuleDecision::NotInReferencePolicy;
    }
    if !runs_on_this_process(&candidate.architecture) {
        return ModuleDecision::ArchitectureMismatch {
            module: candidate.architecture.clone(),
            process: std::env::consts::ARCH.into(),
        };
    }
    ModuleDecision::Allowed
}

/// The one FPT middleware the resolver may select from the reference package.
pub fn select_reference_candidate(candidates: &[CandidateFile]) -> Option<&CandidateFile> {
    select_candidate(&FPT_PROFILE, candidates)
}

/// The one middleware the resolver may select from a profile's package.
pub fn select_candidate<'a>(
    profile: &TokenProfile,
    candidates: &'a [CandidateFile],
) -> Option<&'a CandidateFile> {
    let allowed: Vec<_> = candidates
        .iter()
        .filter(|candidate| assess_candidate_for(profile, candidate) == ModuleDecision::Allowed)
        .collect();
    // Prefer the payload whose own name is the vendor's canonical module name;
    // for FPT `fptca_v464.dll` is a byte-identical duplicate of the x64 module.
    allowed
        .iter()
        .find(|candidate| {
            candidate
                .archive_path
                .rsplit(['\\', '/'])
                .next()
                .is_some_and(|name| name.eq_ignore_ascii_case(profile.canonical_module))
        })
        .copied()
        .or_else(|| allowed.first().copied())
}

/// Architecture test shared by every policy: a payload is only loaded by a
/// process of the same architecture.
pub fn runs_on_this_process(architecture: &str) -> bool {
    match architecture {
        "x64" => cfg!(target_arch = "x86_64"),
        "x86" => cfg!(target_arch = "x86"),
        "arm64" => cfg!(target_arch = "aarch64"),
        _ => false,
    }
}

/// Architecture name, as `std::env::consts::ARCH` spells it, of the process that
/// loads a payload with this architecture. Empty for an unknown architecture.
pub(super) fn process_arch_name(architecture: &str) -> &'static str {
    match architecture {
        "x64" => "x86_64",
        "x86" => "x86",
        "arm64" => "aarch64",
        _ => "",
    }
}

/// Profile id of an installer that no pinned profile matches. Only the
/// development opt-in below produces it, and the id is never persisted.
pub const UNPINNED_PROFILE_ID: &str = "unpinned-development";

/// Temporary development opt-in, `DIGICORE_UNPINNED_TOKEN_SOFTWARE=1`. It lets
/// the resolver unpack and load the PKCS#11 payloads of a token's setup package
/// without a pin, so code from an unknown package can run in the isolated
/// worker. Off by default. Remove it once pinned profiles cover the tokens.
pub fn unpinned_token_software_allowed() -> bool {
    std::env::var("DIGICORE_UNPINNED_TOKEN_SOFTWARE").as_deref() == Ok("1")
}

/// Reads an explicit operator approval for persistent caching. This is not
/// required for the temporary session path.
pub fn operator_approval_path() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|root| {
        PathBuf::from(root)
            .join("DigiCore")
            .join("middleware-trust")
            .join("fptca-v4.approved")
    })
}

pub fn has_operator_approval() -> bool {
    let Some(path) = operator_approval_path() else {
        return false;
    };
    fs::read_to_string(path)
        .ok()
        .is_some_and(|value| value.trim().eq_ignore_ascii_case(FPT_INSTALLER_SHA256))
}

#[cfg(windows)]
pub fn authenticode(path: &Path) -> Authenticode {
    windows_trust::verify(path)
}

#[cfg(not(windows))]
pub fn authenticode(_path: &Path) -> Authenticode {
    Authenticode {
        status: SignatureStatus::Unavailable("Authenticode requires Windows".into()),
        signer_subject: None,
        catalog_signature: false,
    }
}

#[cfg(windows)]
mod windows_trust {
    use super::{Authenticode, SignatureStatus};
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use windows_sys::Win32::Foundation::TRUST_E_NOSIGNATURE;
    use windows_sys::Win32::Security::Cryptography::{
        CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
        WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
        WTD_UI_NONE, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    };

    fn wide(path: &Path) -> Vec<u16> {
        OsStr::new(path).encode_wide().chain(Some(0)).collect()
    }

    fn verify_utf8(path: &Path) -> Authenticode {
        let path = wide(path);
        let mut file = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: path.as_ptr(),
            hFile: std::ptr::null_mut(),
            pgKnownSubject: std::ptr::null_mut(),
        };
        let mut data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            pPolicyCallbackData: std::ptr::null_mut(),
            pSIPClientData: std::ptr::null_mut(),
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
            dwStateAction: WTD_STATEACTION_VERIFY,
            hWVTStateData: std::ptr::null_mut(),
            pwszURLReference: std::ptr::null_mut(),
            dwProvFlags: 0,
            dwUIContext: 0,
            pSignatureSettings: std::ptr::null_mut(),
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = unsafe {
            WinVerifyTrust(
                std::ptr::null_mut(),
                &mut action,
                &mut data as *mut _ as *mut core::ffi::c_void,
            )
        };
        let mut signer_subject = None;
        if status == 0 && !data.hWVTStateData.is_null() {
            let provider = unsafe { WTHelperProvDataFromStateData(data.hWVTStateData) };
            if !provider.is_null() {
                let signer = unsafe { WTHelperGetProvSignerFromChain(provider, 0, 0, 0) };
                if !signer.is_null() {
                    let chain = unsafe { (*signer).pasCertChain };
                    if !chain.is_null() {
                        let cert = unsafe { (*chain).pCert };
                        if !cert.is_null() {
                            let mut buffer = [0u16; 512];
                            let length = unsafe {
                                CertGetNameStringW(
                                    cert,
                                    CERT_NAME_SIMPLE_DISPLAY_TYPE,
                                    0,
                                    std::ptr::null(),
                                    buffer.as_mut_ptr(),
                                    buffer.len() as u32,
                                )
                            };
                            if length > 1 {
                                let text = String::from_utf16_lossy(
                                    &buffer[..(length as usize - 1).min(buffer.len())],
                                );
                                signer_subject = Some(text);
                            }
                        }
                    }
                }
            }
        }
        // Free the provider state even when verification failed.
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        unsafe {
            WinVerifyTrust(
                std::ptr::null_mut(),
                &mut action,
                &mut data as *mut _ as *mut core::ffi::c_void,
            );
        }
        Authenticode {
            status: if status == 0 {
                SignatureStatus::Valid
            } else if status == TRUST_E_NOSIGNATURE {
                SignatureStatus::Unsigned
            } else {
                SignatureStatus::Invalid(status)
            },
            signer_subject,
            catalog_signature: false,
        }
    }

    pub(super) fn verify(path: &Path) -> Authenticode {
        std::panic::catch_unwind(|| verify_utf8(path)).unwrap_or(Authenticode {
            status: SignatureStatus::Unavailable("Authenticode verification panicked".into()),
            signer_subject: None,
            catalog_signature: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_signature() -> Authenticode {
        Authenticode {
            status: SignatureStatus::Valid,
            signer_subject: Some("MOBILE-ID".into()),
            catalog_signature: false,
        }
    }

    #[test]
    fn policy_constants_are_the_observed_reference_values() {
        assert_eq!(FPT_INSTALLER_SHA256.len(), 64);
        assert_eq!(FPT_INSTALLER_SIZE, 1_934_664);
        assert!(FPT_SIGNER_SUBJECT.contains("MOBILE-ID"));
        assert_eq!(FPT_ALLOWED_PKCS11_SHA256.len(), 2);
        assert!(!CachePolicy::default().persistent_cache_allowed);
    }

    // The bundled FPT modules are x86 and x64 builds, so only those hosts can load one.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[test]
    fn architecture_and_policy_gate_each_candidate() {
        let candidate = CandidateFile {
            entry_id: "1:x".into(),
            archive_path: "x".into(),
            staged_name: "x".into(),
            size: 1,
            sha256: if cfg!(target_arch = "x86_64") {
                FPT_PKCS11_X64_SHA256.into()
            } else {
                FPT_PKCS11_X86_SHA256.into()
            },
            architecture: if cfg!(target_arch = "x86_64") {
                "x64"
            } else {
                "x86"
            }
            .into(),
            machine: 0,
            imports: vec![],
            pkcs11_entrypoint_hint: true,
            signature: valid_signature(),
            duplicate_group_size: 1,
            identical_to: vec![],
        };
        assert_eq!(assess_candidate(&candidate), ModuleDecision::Allowed);
        let mut wrong = candidate.clone();
        wrong.architecture = if cfg!(target_arch = "x86_64") {
            "x86"
        } else {
            "x64"
        }
        .into();
        assert!(matches!(
            assess_candidate(&wrong),
            ModuleDecision::ArchitectureMismatch { .. }
        ));
        let mut invalid_signature = candidate.clone();
        invalid_signature.signature.status = SignatureStatus::Invalid(-1);
        // Authenticode is checked on Windows only, where the module is loaded.
        let expected = if cfg!(windows) {
            ModuleDecision::SignatureInvalid
        } else {
            ModuleDecision::Allowed
        };
        assert_eq!(assess_candidate(&invalid_signature), expected);
        let mut unsigned = candidate;
        unsigned.sha256 = "00".repeat(32);
        assert_eq!(
            assess_candidate(&unsigned),
            ModuleDecision::NotInReferencePolicy
        );
    }

    #[test]
    fn process_architecture_names_follow_the_payload() {
        assert_eq!(process_arch_name("x64"), "x86_64");
        assert_eq!(process_arch_name("x86"), "x86");
        assert_eq!(process_arch_name("arm64"), "aarch64");
        assert_eq!(process_arch_name("unknown"), "");
    }

    #[test]
    fn non_pkcs11_payloads_are_never_selected() {
        let candidate = CandidateFile {
            entry_id: "1:x".into(),
            archive_path: "x".into(),
            staged_name: "x".into(),
            size: 1,
            sha256: FPT_PKCS11_X64_SHA256.into(),
            architecture: "x64".into(),
            machine: 0,
            imports: vec![],
            pkcs11_entrypoint_hint: false,
            signature: valid_signature(),
            duplicate_group_size: 1,
            identical_to: vec![],
        };
        assert_eq!(
            assess_candidate(&candidate),
            ModuleDecision::NotPkcs11Candidate
        );
    }
}
