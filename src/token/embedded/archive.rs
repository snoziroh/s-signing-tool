//! Safe extraction of the FPT NSIS installer and identification of its
//! `fptca*.dll` payloads.
//!
//! The extractor is an external, packaged 7-Zip compatible executable. 7-Zip
//! never executes the installer; this module passes only `l` and `x` verbs and
//! never runs the extracted files. A locally installed 7-Zip is accepted for
//! development, but the resolver reports where the backend came from so a
//! production package can require the app-local copy.
use super::{
    msi,
    trust::{self, Authenticode},
};
use crate::token::pe::{self, PeInfo};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const REFERENCE_INSTALLER_SIZE: u64 = 1_934_664;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveLimits {
    pub max_archive_bytes: u64,
    pub max_entries: usize,
    pub max_path_depth: usize,
    pub max_path_length: usize,
    pub max_total_extracted_bytes: u64,
    pub max_single_file_bytes: u64,
    pub timeout_seconds: u64,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_archive_bytes: 32 * 1024 * 1024,
            max_entries: 512,
            max_path_depth: 8,
            max_path_length: 240,
            max_total_extracted_bytes: 256 * 1024 * 1024,
            max_single_file_bytes: 64 * 1024 * 1024,
            timeout_seconds: 60,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtractorOrigin {
    EnvironmentOverride,
    AppLocal,
    SystemInstalled,
}

impl ExtractorOrigin {
    pub fn label(self) -> &'static str {
        match self {
            Self::EnvironmentOverride => "environment override",
            Self::AppLocal => "app-local packaged 7-Zip",
            Self::SystemInstalled => "Windows-installed 7-Zip",
        }
    }

    pub fn production_suitable(self) -> bool {
        matches!(self, Self::AppLocal)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extractor {
    pub executable: PathBuf,
    pub origin: ExtractorOrigin,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveEntry {
    pub index: usize,
    pub archive_path: String,
    pub safe_path: String,
    pub packed_size: Option<u64>,
    pub declared_size: Option<u64>,
    pub duplicate_group_size: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CandidateFile {
    pub entry_id: String,
    pub archive_path: String,
    pub staged_name: String,
    pub size: u64,
    pub sha256: String,
    pub architecture: String,
    pub machine: u16,
    pub imports: Vec<String>,
    pub pkcs11_entrypoint_hint: bool,
    /// Authenticode result for the extracted file itself, where available.
    pub signature: Authenticode,
    pub duplicate_group_size: usize,
    /// SHA-256 values shared by another extracted candidate name.
    pub identical_to: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtractionReport {
    pub extractor: String,
    pub extractor_origin: ExtractorOrigin,
    pub archive_entries: usize,
    pub candidate_count: usize,
    pub staged_bytes: u64,
    pub candidates: Vec<CandidateFile>,
    pub rejected_entries: Vec<String>,
    /// The staging directory is removed when this report is returned; only
    /// hashes and metadata survive until a caller promotes a validated file.
    pub stage_cleaned: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExtractError {
    ExtractorUnavailable(String),
    ArchiveTooLarge(u64),
    ProcessFailed(String),
    Timeout,
    OutputTooLarge,
    InvalidPath(String),
    TooManyEntries(usize),
    DuplicateOverwrite(String),
    ExtractedTooLarge(u64),
    FileTooLarge(String),
    Io(String),
    NoCandidates,
}

impl std::fmt::Display for ExtractError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ExtractorUnavailable(detail) => {
                write!(f, "no packaged archive extractor is available: {detail}")
            }
            Self::ArchiveTooLarge(size) => {
                write!(f, "installer exceeds archive limit: {size} bytes")
            }
            Self::ProcessFailed(detail) => write!(f, "archive extractor failed: {detail}"),
            Self::Timeout => f.write_str("archive extraction timed out"),
            Self::OutputTooLarge => f.write_str("archive extractor output exceeded its limit"),
            Self::InvalidPath(path) => write!(f, "unsafe archive entry path: {path}"),
            Self::TooManyEntries(count) => write!(f, "archive has too many entries: {count}"),
            Self::DuplicateOverwrite(path) => {
                write!(
                    f,
                    "archive contains duplicate names that cannot be preserved: {path}"
                )
            }
            Self::ExtractedTooLarge(size) => {
                write!(f, "extracted data exceeds limit: {size} bytes")
            }
            Self::FileTooLarge(name) => write!(f, "extracted file exceeds limit: {name}"),
            Self::Io(detail) => f.write_str(detail),
            Self::NoCandidates => f.write_str("no recognised PKCS#11 DLL was found in the archive"),
        }
    }
}

impl std::error::Error for ExtractError {}

impl From<std::io::Error> for ExtractError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

fn app_local_candidates(directory: &Path) -> Vec<PathBuf> {
    let mut local = Vec::new();
    for name in ["7za.exe", "7zr.exe", "7z.exe"] {
        local.push(directory.join(name));
        local.push(directory.join("resources").join("7-Zip").join(name));
        local.push(directory.join("7-Zip").join(name));
    }
    local
}

fn find_app_local(directory: &Path) -> Option<Extractor> {
    app_local_candidates(directory)
        .into_iter()
        .find(|path| path.is_absolute() && path.is_file())
        .map(|executable| Extractor {
            executable,
            origin: ExtractorOrigin::AppLocal,
        })
}

/// Locates an extractor. App-local candidates come first; a system installation
/// is accepted but is marked as not production-suitable.
pub fn find_extractor() -> Result<Extractor, ExtractError> {
    if let Some(configured) = std::env::var_os("DIGICORE_7Z_PATH") {
        let path = PathBuf::from(configured);
        if path.is_absolute() && path.is_file() {
            return Ok(Extractor {
                executable: path,
                origin: ExtractorOrigin::EnvironmentOverride,
            });
        }
        return Err(ExtractError::ExtractorUnavailable(
            "DIGICORE_7Z_PATH does not name an absolute existing file".into(),
        ));
    }
    if let Ok(executable) = std::env::current_exe()
        && let Some(directory) = executable.parent()
        && let Some(found) = find_app_local(directory)
    {
        return Ok(found);
    }
    let mut system = Vec::new();
    for variable in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(root) = std::env::var_os(variable) {
            system.push(PathBuf::from(root).join("7-Zip").join("7z.exe"));
        }
    }
    system.push(PathBuf::from(r"C:\Program Files\7-Zip\7z.exe"));
    system.push(PathBuf::from(r"C:\Program Files (x86)\7-Zip\7z.exe"));
    for path in system {
        if path.is_absolute() && path.is_file() {
            return Ok(Extractor {
                executable: path,
                origin: ExtractorOrigin::SystemInstalled,
            });
        }
    }
    Err(ExtractError::ExtractorUnavailable(
        "install a packaged 7za/7zr/7z next to DigiCore; do not rely on a user-installed 7-Zip"
            .into(),
    ))
}

/// Rejects traversal, absolute paths, NTFS streams, device names and paths that
/// are too deep or too long. Returns the slash-normalized path.
pub fn safe_archive_path(
    archive_path: &str,
    limits: &ArchiveLimits,
) -> Result<String, ExtractError> {
    if archive_path.is_empty() || archive_path.len() > limits.max_path_length {
        return Err(ExtractError::InvalidPath(archive_path.into()));
    }
    if archive_path.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(ExtractError::InvalidPath(archive_path.into()));
    }
    let normalized = archive_path.replace('\\', "/");
    if normalized.starts_with('/') || normalized.starts_with("//") {
        return Err(ExtractError::InvalidPath(archive_path.into()));
    }
    if normalized.len() >= 2 && normalized.as_bytes()[1] == b':' {
        return Err(ExtractError::InvalidPath(archive_path.into()));
    }
    let mut depth = 0;
    for component in normalized.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(ExtractError::InvalidPath(archive_path.into()));
        }
        if component.contains(':') || component.ends_with('.') || component.ends_with(' ') {
            return Err(ExtractError::InvalidPath(archive_path.into()));
        }
        let stem = component
            .split('.')
            .next()
            .unwrap_or(component)
            .trim()
            .to_ascii_lowercase();
        if matches!(
            stem.as_str(),
            "con"
                | "prn"
                | "aux"
                | "nul"
                | "com1"
                | "com2"
                | "com3"
                | "com4"
                | "com5"
                | "com6"
                | "com7"
                | "com8"
                | "com9"
                | "lpt1"
                | "lpt2"
                | "lpt3"
                | "lpt4"
                | "lpt5"
                | "lpt6"
                | "lpt7"
                | "lpt8"
                | "lpt9"
        ) {
            return Err(ExtractError::InvalidPath(archive_path.into()));
        }
        depth += 1;
        if depth > limits.max_path_depth {
            return Err(ExtractError::InvalidPath(archive_path.into()));
        }
    }
    Ok(normalized)
}

fn parse_listing(text: &str) -> Vec<(String, Option<u64>, Option<u64>)> {
    let mut entries = Vec::new();
    let mut current: Vec<(String, String)> = Vec::new();
    let mut flush = |record: &mut Vec<(String, String)>| {
        if record.is_empty() {
            return;
        }
        let field = |key: &str| {
            record
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.clone())
        };
        let path = field("Path").unwrap_or_default();
        // Archive headers have a `Type` (PE/Nsis) or a `[0]` stream name.
        if path.is_empty()
            || path.starts_with('[')
            || field("Type").is_some()
            || field("Folder").as_deref() == Some("+")
        {
            record.clear();
            return;
        }
        let number = |key: &str| field(key).and_then(|value| value.trim().parse::<u64>().ok());
        entries.push((path, number("Size"), number("Packed Size")));
        record.clear();
    };
    for line in text.lines() {
        let line = line.trim_end();
        if line.is_empty() {
            flush(&mut current);
            continue;
        }
        if let Some((key, value)) = line.split_once(" = ") {
            current.push((key.trim().into(), value.trim().into()));
        }
    }
    flush(&mut current);
    entries
}

fn run(
    extractor: &Extractor,
    arguments: &[String],
    timeout: Duration,
    max_output: usize,
) -> Result<Vec<u8>, ExtractError> {
    let mut command = Command::new(&extractor.executable);
    command
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    let mut child = command.spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| ExtractError::Io("missing extractor stdout".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| ExtractError::Io("missing extractor stderr".into()))?;
    let (sender, receiver) = mpsc::sync_channel(2);
    fn spawn_reader<R: Read + Send + 'static>(
        mut stream: R,
        sender: mpsc::SyncSender<(bool, Vec<u8>)>,
        is_stderr: bool,
        max_output: usize,
    ) {
        thread::spawn(move || {
            let mut output = Vec::new();
            let _ = stream
                .by_ref()
                .take(max_output as u64 + 1)
                .read_to_end(&mut output);
            let _ = sender.send((is_stderr, output));
        });
    }
    spawn_reader(stdout, sender.clone(), false, max_output);
    spawn_reader(stderr, sender.clone(), true, max_output);
    drop(sender);
    let deadline = Instant::now() + timeout;
    let mut stdout = None;
    let mut stderr = Vec::new();
    let mut status = None;
    while status.is_none() || stdout.is_none() {
        while let Ok((is_stderr, bytes)) = receiver.try_recv() {
            if is_stderr {
                stderr = bytes;
            } else {
                stdout = Some(bytes);
            }
        }
        if status.is_none()
            && let Some(current) = child.try_wait()?
        {
            status = Some(current);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(ExtractError::Timeout);
        }
        if status.is_some() && stdout.is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let status =
        status.ok_or_else(|| ExtractError::ProcessFailed("extractor did not finish".into()))?;
    let stdout = stdout.ok_or_else(|| ExtractError::Io("missing extractor output".into()))?;
    if stdout.len() > max_output {
        return Err(ExtractError::OutputTooLarge);
    }
    if !status.success() {
        let detail = String::from_utf8_lossy(&stderr);
        return Err(ExtractError::ProcessFailed(
            detail
                .lines()
                .next()
                .unwrap_or("unknown extractor error")
                .trim()
                .to_string(),
        ));
    }
    Ok(stdout)
}

struct Stage(PathBuf);

impl Stage {
    fn create() -> Result<Self, ExtractError> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or_default();
        let path = std::env::temp_dir().join(format!("digicore-mw-{}-{nonce}", std::process::id()));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn walk(
    root: &Path,
    directory: &Path,
    depth: usize,
    files: &mut Vec<(String, PathBuf, u64)>,
) -> Result<(), ExtractError> {
    if depth > 8 {
        return Err(ExtractError::InvalidPath(
            "extracted directory depth".into(),
        ));
    }
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if file_type.is_symlink() || is_reparse_point(&metadata) {
            return Err(ExtractError::InvalidPath(format!(
                "reparse point in staged output: {}",
                path.display()
            )));
        }
        if file_type.is_dir() {
            walk(root, &path, depth + 1, files)?;
        } else if file_type.is_file() {
            let relative = path
                .strip_prefix(root)
                .map_err(|_| ExtractError::InvalidPath(path.display().to_string()))?
                .to_string_lossy()
                .replace('\\', "/");
            let size = entry.metadata()?.len();
            files.push((relative, path, size));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_metadata: &fs::Metadata) -> bool {
    false
}

fn sha256_file(path: &Path, limit: u64) -> Result<String, ExtractError> {
    let file = fs::File::open(path)?;
    let mut reader = file.take(limit + 1);
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > limit {
            return Err(ExtractError::FileTooLarge(path.display().to_string()));
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Entries grouped by their safe path in lower case, in listing order. An archive
/// can list one path more than once.
fn group_entries(entries: &[ArchiveEntry]) -> HashMap<String, Vec<&ArchiveEntry>> {
    let mut groups: HashMap<String, Vec<&ArchiveEntry>> = HashMap::new();
    for entry in entries {
        groups
            .entry(entry.safe_path.to_ascii_lowercase())
            .or_default()
            .push(entry);
    }
    groups
}

/// The entry that an extracted file came from. 7-Zip keeps the first copy of a
/// name and renames each later copy with a counter before the extension
/// (`name.dll`, then `name_1.dll`). The counter is read only when the name it was
/// made from is an entry, so a name that ends in digits, such as a language code
/// (`CA2_certd_1033.lng`), is never taken for a counter.
fn entry_for_extracted<'a>(
    relative: &str,
    groups: &HashMap<String, Vec<&'a ArchiveEntry>>,
) -> Option<&'a ArchiveEntry> {
    if let Some(group) = groups.get(&relative.to_ascii_lowercase()) {
        return group.first().copied();
    }
    let (directory, file) = match relative.rfind('/') {
        Some(index) => relative.split_at(index + 1),
        None => ("", relative),
    };
    let (stem, extension) = match file.rfind('.') {
        Some(index) if index > 0 => file.split_at(index),
        _ => (file, ""),
    };
    let (base, digits) = stem.rsplit_once('_')?;
    if base.is_empty() || digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let counter: usize = digits.parse().ok()?;
    if counter == 0 {
        return None;
    }
    let original = format!("{directory}{base}{extension}").to_ascii_lowercase();
    groups.get(&original)?.get(counter).copied()
}

/// Lists the archive, validates every path, and enforces entry limits.
pub fn list(
    installer: &Path,
    limits: &ArchiveLimits,
) -> Result<(Extractor, Vec<ArchiveEntry>, Vec<String>), ExtractError> {
    let metadata = fs::metadata(installer)?;
    if metadata.len() > limits.max_archive_bytes {
        return Err(ExtractError::ArchiveTooLarge(metadata.len()));
    }
    let extractor = find_extractor()?;
    let output = run(
        &extractor,
        &[
            "l".into(),
            "-slt".into(),
            "-sccUTF-8".into(),
            installer.display().to_string(),
        ],
        Duration::from_secs(limits.timeout_seconds),
        4 * 1024 * 1024,
    )?;
    let text = String::from_utf8_lossy(&output);
    let raw = parse_listing(&text);
    if raw.len() > limits.max_entries {
        return Err(ExtractError::TooManyEntries(raw.len()));
    }
    let mut entries = Vec::new();
    let mut rejected = Vec::new();
    for (index, (path, declared_size, packed_size)) in raw.into_iter().enumerate() {
        match safe_archive_path(&path, limits) {
            Ok(safe_path) => entries.push(ArchiveEntry {
                index,
                archive_path: path,
                safe_path,
                packed_size,
                declared_size,
                duplicate_group_size: 0,
            }),
            Err(_) => rejected.push(path),
        }
    }
    // Count duplicate logical names; extraction must preserve them.
    let mut groups: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for entry in &entries {
        *groups
            .entry(entry.safe_path.to_ascii_lowercase())
            .or_default() += 1;
    }
    for entry in &mut entries {
        entry.duplicate_group_size = groups[&entry.safe_path.to_ascii_lowercase()];
    }
    Ok((extractor, entries, rejected))
}

/// Extraction plus the live staging directory. The caller must validate and
/// probe a candidate before this guard is dropped. Dropping it deletes every
/// extracted file.
pub struct PreparedExtraction {
    pub report: ExtractionReport,
    stage: Stage,
    entries: Vec<ArchiveEntry>,
    staged: Vec<(usize, String)>,
}

impl PreparedExtraction {
    /// Every regular file in the stage, with reparse points left out. The files
    /// stay where they are until this value is dropped.
    pub fn stage_files(&self) -> Vec<PathBuf> {
        let mut files = Vec::new();
        Self::collect_files(self.stage.path(), 0, &mut files);
        files
    }

    fn collect_files(directory: &Path, depth: usize, files: &mut Vec<PathBuf>) {
        const MAX_FILES: usize = 1024;
        const MAX_DEPTH: usize = 6;
        let Ok(entries) = fs::read_dir(directory) else {
            return;
        };
        for entry in entries.flatten() {
            if files.len() >= MAX_FILES {
                return;
            }
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if metadata.file_type().is_symlink() || is_reparse_point(&metadata) {
                continue;
            }
            if metadata.is_dir() && depth < MAX_DEPTH {
                Self::collect_files(&entry.path(), depth + 1, files);
            } else if metadata.is_file() {
                files.push(entry.path());
            }
        }
    }

    /// Absolute staged path for a candidate hash, re-checked against the stage.
    pub fn path_for(&self, sha256: &str) -> Option<PathBuf> {
        let candidate = self
            .report
            .candidates
            .iter()
            .find(|candidate| candidate.sha256.eq_ignore_ascii_case(sha256))?;
        let path = self
            .stage
            .path()
            .join(candidate.staged_name.replace('/', "\\"));
        let canonical_root = self.stage.path().canonicalize().ok()?;
        let canonical = path.canonicalize().ok()?;
        canonical.starts_with(&canonical_root).then_some(canonical)
    }

    pub fn root(&self) -> &Path {
        self.stage.path()
    }

    /// Gives archive members the names that the installer's `File` table records
    /// (see `msi`), in the entries and in the candidates, so the module folder
    /// carries those names too.
    pub fn apply_installer_names(&mut self, names: &HashMap<String, String>) {
        for entry in &mut self.entries {
            if let Some(name) = msi::installer_name(&entry.archive_path, names) {
                entry.archive_path = name;
            }
        }
        for candidate in &mut self.report.candidates {
            if let Some(name) = msi::installer_name(&candidate.archive_path, names) {
                candidate.archive_path = name;
            }
        }
    }

    /// Consumes the extraction, reports that the stage was deleted, and drops
    /// the staging directory before returning.
    pub fn into_report(self) -> ExtractionReport {
        let PreparedExtraction {
            mut report, stage, ..
        } = self;
        report.stage_cleaned = true;
        drop(stage);
        report
    }

    /// Builds a layout that matches the archive's own directory: the selected
    /// payload keeps its original basename and its siblings are restored with
    /// their original names. This is required because the FPT middleware loads
    /// companion modules by name; flattening duplicate names would substitute
    /// the wrong architecture.
    pub fn prepare_module_dir(&self, sha256: &str) -> Option<PathBuf> {
        self.prepare_module_dir_for(sha256, std::env::consts::ARCH)
    }

    /// Builds the vendor module directory for an explicit process architecture.
    /// The embedded path uses the running architecture, while the x86 evidence
    /// probe asks for `x86` so companion modules are selected consistently.
    pub fn prepare_module_dir_for(&self, sha256: &str, process_arch: &str) -> Option<PathBuf> {
        let candidate = self
            .report
            .candidates
            .iter()
            .filter(|candidate| candidate.sha256.eq_ignore_ascii_case(sha256))
            .min_by_key(|candidate| {
                let name = candidate
                    .archive_path
                    .rsplit(['\\', '/'])
                    .next()
                    .unwrap_or_default();
                if trust::PROFILES
                    .iter()
                    .any(|profile| name.eq_ignore_ascii_case(profile.canonical_module))
                {
                    0
                } else {
                    1
                }
            })?;
        let selected_index = candidate
            .entry_id
            .split_once(':')
            .and_then(|(index, _)| index.parse::<usize>().ok())?;
        let selected_entry = self
            .entries
            .iter()
            .find(|entry| entry.index == selected_index)?;
        let directory = selected_entry
            .safe_path
            .rsplit_once('/')
            .map(|(directory, _)| directory)
            .unwrap_or("");
        let top = directory.split('/').next().unwrap_or(directory);
        let target = self
            .stage
            .path()
            .join("modules")
            .join(sha256.to_ascii_lowercase());
        std::fs::create_dir_all(&target).ok()?;

        // Choose one staged file per original basename. The selected payload
        // wins; otherwise prefer the payload architecture we are about to run.
        let candidate_arch = |index: usize| {
            self.report
                .candidates
                .iter()
                .find(|candidate| {
                    candidate
                        .entry_id
                        .split_once(':')
                        .and_then(|(value, _)| value.parse::<usize>().ok())
                        == Some(index)
                })
                .map(|candidate| candidate.architecture.as_str())
        };
        let mut chosen: std::collections::BTreeMap<String, (usize, String)> =
            std::collections::BTreeMap::new();
        for entry in &self.entries {
            if entry.index == usize::MAX {
                continue;
            }
            let entry_directory = entry
                .safe_path
                .rsplit_once('/')
                .map(|(directory, _)| directory)
                .unwrap_or("");
            if !top.is_empty() && entry_directory.split('/').next() != Some(top) {
                continue;
            }
            if !directory.is_empty() && entry_directory != directory {
                continue;
            }
            let Some((_, staged_name)) =
                self.staged.iter().find(|(index, _)| *index == entry.index)
            else {
                continue;
            };
            let Some(basename) = entry.archive_path.rsplit(['\\', '/']).next() else {
                continue;
            };
            let basename = basename.to_ascii_lowercase();
            let better = match chosen.get(&basename) {
                None => true,
                Some((existing, _)) => {
                    if entry.index == selected_index {
                        true
                    } else if *existing == selected_index {
                        false
                    } else if let Some(architecture) = candidate_arch(entry.index) {
                        let preferred = match architecture {
                            "x64" => process_arch == "x86_64",
                            "x86" => process_arch == "x86",
                            "arm64" => process_arch == "aarch64",
                            _ => false,
                        };
                        preferred && *existing < entry.index
                    } else {
                        // A duplicated companion that is not itself a payload (for
                        // example a detached `.sig`) belongs to the architecture
                        // block of the selected module: installers list a block's
                        // companions just before its payload, so take the nearest
                        // entry that precedes it.
                        let distance = |index: usize| {
                            if index <= selected_index {
                                selected_index - index
                            } else {
                                usize::MAX / 2 + (index - selected_index)
                            }
                        };
                        distance(entry.index) < distance(*existing)
                    }
                }
            };
            if better {
                chosen.insert(basename, (entry.index, staged_name.clone()));
            }
        }
        for (basename, (_, staged_name)) in chosen {
            let source = self.stage.path().join(staged_name.replace('/', "\\"));
            let destination = target.join(&basename);
            if std::fs::copy(&source, &destination).is_err() {
                return None;
            }
        }
        // The loader may resolve its own companion by the canonical name.
        let selected_basename = selected_entry
            .archive_path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or("fptca_v4.dll")
            .to_ascii_lowercase();
        let module = target.join(selected_basename);
        module.is_file().then_some(module)
    }
}

/// Extracts to a controlled staging directory, hashes and inspects every
/// `fptca*.dll` candidate, and removes the staging directory when the report
/// is dropped.
pub fn extract_and_inspect(
    installer: &Path,
    limits: &ArchiveLimits,
) -> Result<ExtractionReport, ExtractError> {
    let prepared = extract_prepared(installer, limits)?;
    let mut report = prepared.report.clone();
    report.stage_cleaned = true;
    drop(prepared);
    Ok(report)
}

/// Which extracted files are candidates. A pinned profile only looks at its own
/// module names. The development opt-in keeps every file so that nested
/// containers (MSI, cabinet) can be opened; each PKCS#11 payload is still probed
/// in the worker before anything is reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleScope {
    PinnedProfiles,
    AnyFile,
}

impl ModuleScope {
    fn matches(self, file_name: &str) -> bool {
        match self {
            Self::PinnedProfiles => trust::is_module_name(file_name),
            Self::AnyFile => true,
        }
    }
}

/// Extracts to a live staging directory. The caller is responsible for
/// dropping the returned guard after probing.
pub fn extract_prepared(
    installer: &Path,
    limits: &ArchiveLimits,
) -> Result<PreparedExtraction, ExtractError> {
    extract_prepared_in(installer, limits, ModuleScope::PinnedProfiles)
}

/// Like `extract_prepared`, with the candidate scope chosen by the caller.
pub fn extract_prepared_in(
    installer: &Path,
    limits: &ArchiveLimits,
    scope: ModuleScope,
) -> Result<PreparedExtraction, ExtractError> {
    let (extractor, entries, rejected) = list(installer, limits)?;
    let duplicate_paths: Vec<_> = {
        let mut paths: Vec<_> = entries
            .iter()
            .filter(|entry| {
                entry.duplicate_group_size > 1
                    && entry
                        .safe_path
                        .rsplit('/')
                        .next()
                        .is_some_and(|name| scope.matches(name))
            })
            .map(|entry| entry.safe_path.clone())
            .collect();
        paths.sort();
        paths.dedup();
        paths
    };
    let stage = Stage::create()?;
    let stage_path = stage.path().to_path_buf();
    run(
        &extractor,
        &[
            "x".into(),
            "-y".into(),
            "-aou".into(),
            "-bd".into(),
            "-bso0".into(),
            "-bsp0".into(),
            "-sccUTF-8".into(),
            format!("-o{}", stage_path.display()),
            installer.display().to_string(),
        ],
        Duration::from_secs(limits.timeout_seconds),
        4 * 1024 * 1024,
    )?;

    let mut files = Vec::new();
    walk(&stage_path, &stage_path, 0, &mut files)?;
    let total: u64 = files.iter().map(|(_, _, size)| *size).sum();
    if total > limits.max_total_extracted_bytes {
        return Err(ExtractError::ExtractedTooLarge(total));
    }
    for (relative, path, size) in &files {
        if *size > limits.max_single_file_bytes {
            return Err(ExtractError::FileTooLarge(relative.clone()));
        }
        if safe_archive_path(relative, limits).is_err() {
            return Err(ExtractError::InvalidPath(relative.clone()));
        }
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() {
            return Err(ExtractError::InvalidPath(relative.clone()));
        }
    }

    let groups = group_entries(&entries);
    let mut staged = Vec::new();
    for (relative, _, _) in &files {
        if let Some(entry) = entry_for_extracted(relative, &groups) {
            staged.push((entry.index, relative.clone()));
        }
    }

    let candidate_files: Vec<_> = files
        .iter()
        .filter(|(relative, _, _)| scope.matches(relative.rsplit('/').next().unwrap_or(relative)))
        .collect();
    if candidate_files.is_empty() {
        return Err(ExtractError::NoCandidates);
    }

    let mut candidates = Vec::new();
    for (relative, path, size) in candidate_files {
        let sha256 = sha256_file(path, limits.max_single_file_bytes)?;
        let bytes = {
            let file = fs::File::open(path)?;
            let mut bytes = Vec::new();
            file.take(limits.max_single_file_bytes + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > limits.max_single_file_bytes {
                return Err(ExtractError::FileTooLarge(relative.clone()));
            }
            bytes
        };
        let info: Result<PeInfo, _> = pe::inspect(&bytes);
        drop(bytes);
        let (entry_id, archive_path, duplicate_group_size) =
            match entry_for_extracted(relative, &groups) {
                Some(entry) => (
                    format!("{}:{}", entry.index, entry.archive_path),
                    entry.archive_path.clone(),
                    entry.duplicate_group_size,
                ),
                None => (format!("unmapped:{relative}"), relative.clone(), 0),
            };
        let (architecture, machine, imports, pkcs11_entrypoint_hint) = match info {
            Ok(info) => (
                info.architecture.label().to_string(),
                info.machine,
                info.imports,
                info.pkcs11_entrypoint_hint,
            ),
            Err(_) => ("not-pe".into(), 0, Vec::new(), false),
        };
        candidates.push(CandidateFile {
            entry_id,
            archive_path,
            staged_name: relative.clone(),
            size: *size,
            sha256,
            architecture,
            machine,
            imports,
            pkcs11_entrypoint_hint,
            signature: trust::authenticode(path),
            duplicate_group_size,
            identical_to: Vec::new(),
        });
    }
    // Detect identical payloads under different names.
    for index in 0..candidates.len() {
        for other in 0..candidates.len() {
            if index != other && candidates[index].sha256 == candidates[other].sha256 {
                let name = candidates[other].archive_path.clone();
                if !candidates[index].identical_to.contains(&name) {
                    candidates[index].identical_to.push(name);
                }
            }
        }
    }
    let mapped: HashSet<usize> = staged.iter().map(|(index, _)| *index).collect();
    let duplicate_overwrite_risk = duplicate_paths.iter().find(|path| {
        groups
            .get(&path.to_ascii_lowercase())
            .is_some_and(|group| group.iter().any(|entry| !mapped.contains(&entry.index)))
    });
    if let Some(path) = duplicate_overwrite_risk {
        // The duplicate we expected is not represented by an extracted file.
        // Do not silently accept whichever copy won an overwrite race.
        return Err(ExtractError::DuplicateOverwrite(path.clone()));
    }
    let report = ExtractionReport {
        extractor: extractor.executable.display().to_string(),
        extractor_origin: extractor.origin,
        archive_entries: entries.len(),
        candidate_count: candidates.len(),
        staged_bytes: total,
        candidates,
        rejected_entries: rejected,
        stage_cleaned: false,
    };
    Ok(PreparedExtraction {
        report,
        stage,
        entries,
        staged,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_paths_reject_traversal_and_devices() {
        let limits = ArchiveLimits::default();
        for path in [
            r"..\evil.dll",
            r"C:\Windows\evil.dll",
            r"\\server\share\evil.dll",
            r"\absolute\evil.dll",
            r"dir\..\evil.dll",
            "dir/evil.dll:stream",
            r"CON\evil.dll",
            r"dir\LPT1.txt",
        ] {
            assert!(safe_archive_path(path, &limits).is_err(), "{path}");
        }
        assert!(safe_archive_path(&"a".repeat(300), &limits).is_err());
        for path in [
            r"$PLUGINSDIR\System.dll",
            r"$_2_\fptca_v4.dll",
            r"CCID\usbccid.sys",
        ] {
            assert!(safe_archive_path(path, &limits).is_ok(), "{path}");
        }
    }

    #[test]
    fn app_local_extractor_is_preferred_and_marked_production_suitable() {
        let root = std::env::temp_dir().join(format!(
            "digicore-7z-discovery-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let resources = root.join("resources").join("7-Zip");
        fs::create_dir_all(&resources).unwrap();
        fs::write(resources.join("7z.exe"), b"fixture").unwrap();
        let found = find_app_local(&root).expect("app-local extractor");
        assert_eq!(found.origin, ExtractorOrigin::AppLocal);
        assert!(found.origin.production_suitable());
        assert!(found.executable.ends_with("resources/7-Zip/7z.exe"));
        assert!(!ExtractorOrigin::SystemInstalled.production_suitable());
        assert!(!ExtractorOrigin::EnvironmentOverride.production_suitable());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn extracted_copies_map_back_to_their_entries() {
        let entry = |index: usize, path: &str| ArchiveEntry {
            index,
            archive_path: path.into(),
            safe_path: path.replace('\\', "/"),
            packed_size: None,
            declared_size: None,
            duplicate_group_size: 1,
        };
        let entries = [
            entry(16, r"lang\CA2_certd_1033.lng"),
            entry(19, r"lang\CA2_certd_1033.lng"),
            entry(24, r"$SYSDIR\CA2_csp11.dll"),
            entry(28, r"$SYSDIR\CA2_csp11.dll"),
            entry(30, r"$SYSDIR\CA2_csp11_s.dll"),
        ];
        let groups = group_entries(&entries);
        let index =
            |relative: &str| entry_for_extracted(relative, &groups).map(|found| found.index);
        assert_eq!(index("lang/CA2_certd_1033.lng"), Some(16));
        assert_eq!(index("lang/CA2_certd_1033_1.lng"), Some(19));
        assert_eq!(index("$SYSDIR/CA2_csp11.dll"), Some(24));
        assert_eq!(index("$SYSDIR/CA2_csp11_1.dll"), Some(28));
        assert_eq!(index("$SYSDIR/CA2_csp11_2.dll"), None);
        assert_eq!(index("$SYSDIR/CA2_csp11_s_1.dll"), None);
        assert_eq!(index("$SYSDIR/CA2_csp11_s.dll"), Some(30));
    }

    #[test]
    fn module_scope_is_pinned_unless_the_opt_in_widens_it() {
        assert!(ModuleScope::PinnedProfiles.matches("fptca_v4.dll"));
        assert!(!ModuleScope::PinnedProfiles.matches("Safe-ca.dll"));
        assert!(ModuleScope::AnyFile.matches("Setup.msi"));
    }

    #[test]
    fn listing_parser_discards_archive_headers_and_keeps_files() {
        let text = "Path = C:\\a.exe\nType = PE\n\nPath = [0]\nSize = 1\n\n----------\nPath = a\\fptca_v4.dll\nSize = 100\nPacked Size = 50\n\nPath = b.txt\nSize = 3\nPacked Size = 3\n";
        let entries = parse_listing(text);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].0, "a\\fptca_v4.dll");
        assert_eq!(entries[0].1, Some(100));
        assert_eq!(entries[0].2, Some(50));
    }
}
