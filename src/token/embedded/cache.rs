//! User-scoped, integrity-checked middleware cache.
//!
//! The default policy is deliberately disabled: local extraction, persistent
//! storage and redistribution are separate rights. The temporary session path
//! in `resolver` works without this module. When an operator establishes the
//! right to keep the payload, `Cache::persist` promotes it atomically and every
//! later use re-hashes the file before a worker is allowed to load it.
use crate::token::embedded::archive::PreparedExtraction;
use crate::token::embedded::trust::{CachePolicy, FPT_VERSION, has_operator_approval};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheRecord {
    pub installer_sha256: String,
    pub module_sha256: String,
    pub module_file: String,
    pub architecture: String,
    pub product: String,
    pub version: String,
    pub source: String,
    pub device_serial: Option<String>,
    pub created_unix: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CacheError {
    Disabled,
    ApprovalRequired,
    Io(String),
    Integrity(String),
    NotInPolicy(String),
}

impl std::fmt::Display for CacheError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled => {
                formatter.write_str("persistent middleware cache is disabled by policy")
            }
            Self::ApprovalRequired => {
                formatter.write_str("persistent middleware cache needs explicit operator approval")
            }
            Self::Io(detail) => formatter.write_str(detail),
            Self::Integrity(detail) => formatter.write_str(detail),
            Self::NotInPolicy(detail) => formatter.write_str(detail),
        }
    }
}

impl std::error::Error for CacheError {}

impl From<std::io::Error> for CacheError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

fn sha256_file(path: &Path) -> Result<String, CacheError> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn default_root() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("DigiCore")
        .join("middleware-cache")
}

pub struct Cache {
    root: PathBuf,
    policy: CachePolicy,
}

impl Cache {
    pub fn new(root: PathBuf, policy: CachePolicy) -> Self {
        Self { root, policy }
    }

    pub fn user_default() -> Self {
        Self::new(default_root(), CachePolicy::default())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn ensure_enabled(&self) -> Result<(), CacheError> {
        if !self.policy.persistent_cache_allowed {
            return Err(CacheError::Disabled);
        }
        if self.policy.operator_approval_required_for_persistence && !has_operator_approval() {
            return Err(CacheError::ApprovalRequired);
        }
        Ok(())
    }

    /// Promotes one already validated, architecture-compatible candidate.
    /// The copy is written to a sibling temporary directory, re-hashed, and
    /// renamed into place only after the hash matches.
    pub fn persist(
        &self,
        extraction: &PreparedExtraction,
        module_sha256: &str,
        installer_sha256: &str,
        device_serial: Option<&str>,
    ) -> Result<PathBuf, CacheError> {
        self.ensure_enabled()?;
        let source = extraction.path_for(module_sha256).ok_or_else(|| {
            CacheError::NotInPolicy("selected module is not in the staging area".into())
        })?;
        let candidate = extraction
            .report
            .candidates
            .iter()
            .find(|candidate| candidate.sha256.eq_ignore_ascii_case(module_sha256))
            .ok_or_else(|| CacheError::NotInPolicy("unknown module hash".into()))?;
        if !candidate.pkcs11_entrypoint_hint {
            return Err(CacheError::NotInPolicy(
                "module is not a PKCS#11 candidate".into(),
            ));
        }
        fs::create_dir_all(&self.root)?;
        let target = self.root.join(module_sha256.to_ascii_lowercase());
        if target.is_dir() {
            // Re-check an existing record instead of trusting its directory name.
            match self.verify(module_sha256, installer_sha256) {
                Ok(path) => return Ok(path),
                Err(_) => {
                    let _ = fs::remove_dir_all(&target);
                }
            }
        }
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or_default();
        let temporary = self
            .root
            .join(format!(".tmp-{}-{nonce}", std::process::id()));
        fs::create_dir(&temporary)?;
        let module_file = "fptca_v4.dll";
        let destination = temporary.join(module_file);
        fs::copy(&source, &destination)?;
        let copied_hash = sha256_file(&destination)?;
        if !copied_hash.eq_ignore_ascii_case(module_sha256) {
            let _ = fs::remove_dir_all(&temporary);
            return Err(CacheError::Integrity(
                "copied module hash does not match the validated candidate".into(),
            ));
        }
        let record = CacheRecord {
            installer_sha256: installer_sha256.to_ascii_uppercase(),
            module_sha256: module_sha256.to_ascii_uppercase(),
            module_file: module_file.into(),
            architecture: candidate.architecture.clone(),
            product: crate::token::embedded::trust::FPT_PRODUCT.into(),
            version: FPT_VERSION.into(),
            source: "usb_embedded".into(),
            device_serial: device_serial.map(str::to_owned),
            created_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or_default(),
        };
        fs::write(
            temporary.join("metadata.json"),
            serde_json::to_vec_pretty(&record)
                .map_err(|error| CacheError::Io(error.to_string()))?,
        )?;
        match fs::rename(&temporary, &target) {
            Ok(()) => Ok(target.join(module_file)),
            Err(error) => {
                let _ = fs::remove_dir_all(&temporary);
                Err(CacheError::Io(error.to_string()))
            }
        }
    }

    /// Re-hashes the cached module and checks its metadata before use. A failed
    /// check invalidates the record; the caller must fall back, never ignore it.
    pub fn verify(
        &self,
        module_sha256: &str,
        installer_sha256: &str,
    ) -> Result<PathBuf, CacheError> {
        let directory = self.root.join(module_sha256.to_ascii_lowercase());
        let metadata = directory.join("metadata.json");
        let record: CacheRecord = serde_json::from_slice(&fs::read(&metadata)?)
            .map_err(|error| CacheError::Integrity(format!("invalid cache metadata: {error}")))?;
        if !record.module_sha256.eq_ignore_ascii_case(module_sha256)
            || !record
                .installer_sha256
                .eq_ignore_ascii_case(installer_sha256)
        {
            let _ = fs::remove_dir_all(&directory);
            return Err(CacheError::Integrity(
                "cache metadata does not match the requested package".into(),
            ));
        }
        let module = directory.join(&record.module_file);
        let canonical_root = directory
            .canonicalize()
            .map_err(|error| CacheError::Integrity(error.to_string()))?;
        let canonical_module = module
            .canonicalize()
            .map_err(|error| CacheError::Integrity(error.to_string()))?;
        if !canonical_module.starts_with(&canonical_root) {
            let _ = fs::remove_dir_all(&directory);
            return Err(CacheError::Integrity(
                "cache path escaped its directory".into(),
            ));
        }
        let actual = sha256_file(&canonical_module)?;
        if !actual.eq_ignore_ascii_case(module_sha256) {
            let _ = fs::remove_dir_all(&directory);
            return Err(CacheError::Integrity(
                "cached module changed; the record was removed".into(),
            ));
        }
        Ok(canonical_module)
    }

    pub fn invalidate(&self, module_sha256: &str) {
        let _ = fs::remove_dir_all(self.root.join(module_sha256.to_ascii_lowercase()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::embedded::archive::ExtractionReport;
    use crate::token::embedded::archive::{CandidateFile, ExtractorOrigin};

    #[test]
    fn cache_is_disabled_by_default_and_cannot_bypass_policy() {
        let cache = Cache::new(
            std::env::temp_dir().join("digicore-cache-test"),
            CachePolicy::default(),
        );
        assert_eq!(cache.ensure_enabled(), Err(CacheError::Disabled));
    }

    #[test]
    fn a_tampered_cached_file_is_removed_before_use() {
        let root =
            std::env::temp_dir().join(format!("digicore-cache-tamper-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let directory = root.join("aa".repeat(32));
        fs::create_dir_all(&directory).unwrap();
        let record = CacheRecord {
            installer_sha256: "BB".repeat(32),
            module_sha256: "AA".repeat(32),
            module_file: "fptca_v4.dll".into(),
            architecture: "x64".into(),
            product: "test".into(),
            version: "1".into(),
            source: "test".into(),
            device_serial: None,
            created_unix: 0,
        };
        fs::write(
            directory.join("metadata.json"),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
        fs::write(directory.join("fptca_v4.dll"), b"tampered").unwrap();
        let cache = Cache::new(
            root.clone(),
            CachePolicy {
                persistent_cache_allowed: true,
                operator_approval_required_for_persistence: false,
            },
        );
        let hash = "AA".repeat(32);
        assert!(matches!(
            cache.verify(&hash, &"BB".repeat(32)),
            Err(CacheError::Integrity(_))
        ));
        assert!(!directory.exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn candidate_fixture_type_is_kept_in_sync_with_the_report() {
        let candidate = CandidateFile {
            entry_id: "1:x".into(),
            archive_path: "x".into(),
            staged_name: "x".into(),
            size: 1,
            sha256: "AA".repeat(32),
            architecture: "x64".into(),
            machine: 0,
            imports: vec![],
            pkcs11_entrypoint_hint: true,
            signature: crate::token::embedded::trust::Authenticode {
                status: crate::token::embedded::trust::SignatureStatus::Valid,
                signer_subject: Some("TEST".into()),
                catalog_signature: false,
            },
            duplicate_group_size: 1,
            identical_to: vec![],
        };
        let report = ExtractionReport {
            extractor: "x".into(),
            extractor_origin: ExtractorOrigin::SystemInstalled,
            archive_entries: 1,
            candidate_count: 1,
            staged_bytes: 1,
            candidates: vec![candidate],
            rejected_entries: vec![],
            stage_cleaned: false,
        };
        assert_eq!(report.candidates[0].sha256.len(), 64);
    }
}
