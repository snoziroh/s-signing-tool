//! Read-only inventory of the setup packages on a token's own volume.
//!
//! Many USB tokens ship their middleware as a setup package on a small virtual
//! CD-ROM or disk. This module lists those packages so a token can be
//! recognized whatever its CA or product version is. It only reads: nothing it
//! lists is executed, extracted or loaded, and being listed grants no trust.
//! Trust stays with the pinned profiles in `trust`.
use crate::token::{
    embedded::trust::{self, Authenticode, SignatureStatus},
    pe,
};
use serde::Serialize;
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

/// Volumes larger than this hold data, not a token, and are never inspected.
pub const MAX_VOLUME_BYTES: u64 = 64 * 1024 * 1024;
/// Bytes read from the start of a program to recognize its installer engine.
const FORMAT_SCAN_BYTES: usize = 4 * 1024 * 1024;
/// `autorun.inf` is a few lines; a longer file is not an autorun script.
const MAX_AUTORUN_BYTES: u64 = 4 * 1024;
const MAX_ENTRIES: usize = 256;
const MAX_PACKAGES: usize = 64;
/// The root plus two levels of folders, for example `Setup\x64\setup.exe`.
const MAX_DEPTH: usize = 2;
const OLE_MAGIC: [u8; 8] = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
const ZIP_MAGIC: &[u8] = b"PK\x03\x04";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageKind {
    /// Windows Installer, MSIX or APPX package.
    Installer,
    /// Program file. Its signature and architecture are checked.
    Executable,
    /// Driver information file (`.inf`), the entry point of a driver package.
    DriverInfo,
    /// Command or script (`.bat`, `.vbs`, `.ps1` ...) that may run a setup.
    Script,
    /// Compressed archive. It may hold a setup but is not one by itself.
    Archive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallerFormat {
    /// Windows Installer `.msi` (OLE compound file).
    WindowsInstaller,
    /// MSIX or APPX package (zip container).
    AppPackage,
    /// Nullsoft NSIS installer.
    Nsis,
    /// Inno Setup installer.
    InnoSetup,
    /// InstallShield installer.
    InstallShield,
    /// Windows program whose installer engine is not recognized.
    Pe,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Autorun {
    /// Program the volume offers to open (`OPEN=` or `shellexecute=`), with
    /// its arguments removed.
    pub open: Option<String>,
    pub label: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetupPackage {
    /// Path relative to the volume root, for example `Setup\setup.exe`.
    pub name: String,
    /// Full path on the associated drive, for example `E:\Setup\setup.exe`.
    pub path: String,
    pub kind: PackageKind,
    /// True when `autorun.inf` names this file as the program to open.
    pub launched_by_autorun: bool,
    pub size: u64,
    /// `None` only when the file could not be read.
    pub sha256: Option<String>,
    /// Set for installers and programs; `None` for scripts, drivers and archives.
    pub format: Option<InstallerFormat>,
    /// `x86`, `x64` or `arm64` for a Windows program.
    pub architecture: Option<String>,
    pub signature: Authenticode,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetupInventory {
    pub drive: String,
    pub capacity_bytes: Option<u64>,
    /// Why the volume was not inspected, for example because it is too large.
    pub skipped: Option<String>,
    pub autorun: Option<Autorun>,
    /// Launch program first, then installers, programs, drivers, scripts and archives.
    pub packages: Vec<SetupPackage>,
    /// True when the volume had more entries or packages than the limits allow.
    pub truncated: bool,
}

impl SetupInventory {
    /// A token volume carries at least one setup package other than an archive.
    /// The vendor, CA and version never enter this decision.
    pub fn is_token_volume(&self) -> bool {
        self.packages
            .iter()
            .any(|package| package.kind != PackageKind::Archive)
    }
}

/// Lists the setup packages on `drive` (for example `E:`). Read-only.
pub fn inventory(drive: &str) -> SetupInventory {
    let root = PathBuf::from(format!("{}\\", drive.trim_end_matches(['\\', '/'])));
    inventory_at(drive, &root, capacity(&root))
}

fn inventory_at(drive: &str, root: &Path, capacity_bytes: Option<u64>) -> SetupInventory {
    let mut inventory = SetupInventory {
        drive: drive.to_string(),
        capacity_bytes,
        skipped: None,
        autorun: None,
        packages: Vec::new(),
        truncated: false,
    };
    match capacity_bytes {
        None => inventory.skipped = Some("the capacity of the volume is unavailable".into()),
        Some(bytes) if bytes > MAX_VOLUME_BYTES => {
            inventory.skipped = Some(format!(
                "the volume holds {bytes} bytes; only volumes up to {MAX_VOLUME_BYTES} bytes are inspected"
            ));
        }
        Some(_) => {}
    }
    if inventory.skipped.is_some() {
        return inventory;
    }
    let mut walk = Walk::default();
    walk_dir(root, "", 0, &mut walk);
    inventory.truncated = walk.truncated;
    inventory.autorun = walk
        .files
        .iter()
        .find(|file| file.name.eq_ignore_ascii_case("autorun.inf"))
        .and_then(|file| read_autorun(&file.path, file.size));
    let opened = inventory
        .autorun
        .as_ref()
        .and_then(|autorun| autorun.open.clone());
    for file in &walk.files {
        if file.name.eq_ignore_ascii_case("autorun.inf") {
            continue;
        }
        let base = file.name.rsplit('\\').next().unwrap_or(&file.name);
        let Some(kind) = classify(base) else {
            continue;
        };
        if inventory.packages.len() == MAX_PACKAGES {
            inventory.truncated = true;
            break;
        }
        let launched = opened
            .as_deref()
            .is_some_and(|open| open.eq_ignore_ascii_case(&file.name));
        inventory.packages.push(describe(file, kind, launched));
    }
    inventory.packages.sort_by_cached_key(|package| {
        (
            !package.launched_by_autorun,
            package.kind,
            package.name.to_ascii_lowercase(),
        )
    });
    inventory
}

/// Package kind from a file name, or `None` for anything that is not a setup
/// package. `autorun.inf` is handled separately, as the volume's launch script.
pub fn classify(file_name: &str) -> Option<PackageKind> {
    let lower = file_name.to_ascii_lowercase();
    if lower == "autorun.inf" {
        return None;
    }
    let (stem, extension) = lower.rsplit_once('.')?;
    Some(match extension {
        // A program named for setting up software is an installer; an uninstaller is not.
        "exe"
            if (stem.contains("setup") || stem.contains("install"))
                && !stem.contains("uninstall") =>
        {
            PackageKind::Installer
        }
        "exe" => PackageKind::Executable,
        "msi" | "msp" | "msix" | "msixbundle" | "appx" | "appxbundle" => PackageKind::Installer,
        "inf" => PackageKind::DriverInfo,
        "bat" | "cmd" | "vbs" | "vbe" | "js" | "jse" | "wsf" | "ps1" => PackageKind::Script,
        "zip" | "7z" | "rar" | "cab" => PackageKind::Archive,
        _ => return None,
    })
}

/// Reads the launch entries of an `autorun.inf`. Only the `[autorun]` section
/// counts; the result is data about what the volume offers, never a command.
pub fn parse_autorun(text: &str) -> Autorun {
    let mut autorun = Autorun {
        open: None,
        label: None,
    };
    let mut in_autorun = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if let Some(section) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            in_autorun = section.trim().eq_ignore_ascii_case("autorun");
            continue;
        }
        if !in_autorun {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim().to_ascii_lowercase().as_str() {
            "open" | "shellexecute" if autorun.open.is_none() => {
                autorun.open = program_of(value);
            }
            "label" if autorun.label.is_none() && !value.is_empty() => {
                autorun.label = Some(value.to_string());
            }
            _ => {}
        }
    }
    autorun
}

/// The file an autorun command starts, without quotes, arguments or a leading
/// `.\`, using the backslash separator of the volume.
fn program_of(command: &str) -> Option<String> {
    let program = match command.strip_prefix('"') {
        Some(quoted) => quoted.split('"').next().unwrap_or_default(),
        None => command.split_whitespace().next().unwrap_or_default(),
    };
    let program = program.replace('/', "\\");
    let program = program.trim_start_matches(".\\").trim_start_matches('\\');
    (!program.is_empty()).then(|| program.to_string())
}

#[derive(Default)]
struct Walk {
    files: Vec<FoundFile>,
    entries: usize,
    truncated: bool,
}

struct FoundFile {
    /// Path relative to the volume root.
    name: String,
    path: PathBuf,
    size: u64,
}

fn walk_dir(directory: &Path, prefix: &str, depth: usize, walk: &mut Walk) {
    let Ok(read) = fs::read_dir(directory) else {
        return;
    };
    let mut children: Vec<_> = read.flatten().collect();
    children.sort_by_key(|child| child.file_name());
    for child in children {
        if walk.entries == MAX_ENTRIES {
            walk.truncated = true;
            return;
        }
        walk.entries += 1;
        // `DirEntry::metadata` does not follow links, and reparse points are skipped.
        let Ok(metadata) = child.metadata() else {
            continue;
        };
        if is_reparse_point(&metadata) {
            continue;
        }
        let own = child.file_name().to_string_lossy().into_owned();
        let name = if prefix.is_empty() {
            own
        } else {
            format!("{prefix}\\{own}")
        };
        if metadata.is_dir() {
            if depth < MAX_DEPTH {
                walk_dir(&child.path(), &name, depth + 1, walk);
            }
        } else if metadata.is_file() {
            walk.files.push(FoundFile {
                name,
                path: child.path(),
                size: metadata.len(),
            });
        }
    }
}

fn read_autorun(path: &Path, size: u64) -> Option<Autorun> {
    if size > MAX_AUTORUN_BYTES {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    Some(parse_autorun(&String::from_utf8_lossy(&bytes)))
}

fn describe(file: &FoundFile, kind: PackageKind, launched_by_autorun: bool) -> SetupPackage {
    let head = read_head(&file.path);
    // The program engine applies to every `.exe`, including a setup named one;
    // MSI and MSIX packages are read by their container instead.
    let (format, architecture) = if matches!(
        kind,
        PackageKind::DriverInfo | PackageKind::Script | PackageKind::Archive
    ) {
        (None, None)
    } else if file.name.to_ascii_lowercase().ends_with(".exe") {
        (
            Some(executable_format(&head)),
            pe::architecture_of_header(&head).map(|architecture| architecture.label().to_string()),
        )
    } else {
        (Some(installer_format(&head)), None)
    };
    SetupPackage {
        name: file.name.clone(),
        path: file.path.display().to_string(),
        kind,
        launched_by_autorun,
        size: file.size,
        sha256: trust::sha256_file(&file.path, MAX_VOLUME_BYTES)
            .ok()
            .map(|(_, digest)| digest),
        format,
        architecture,
        signature: signature_of(&file.path, kind),
    }
}

fn read_head(path: &Path) -> Vec<u8> {
    let Ok(file) = fs::File::open(path) else {
        return Vec::new();
    };
    let mut head = Vec::new();
    let _ = file.take(FORMAT_SCAN_BYTES as u64).read_to_end(&mut head);
    head
}

fn installer_format(head: &[u8]) -> InstallerFormat {
    if head.starts_with(&OLE_MAGIC) {
        InstallerFormat::WindowsInstaller
    } else if head.starts_with(ZIP_MAGIC) {
        InstallerFormat::AppPackage
    } else {
        InstallerFormat::Unknown
    }
}

fn executable_format(head: &[u8]) -> InstallerFormat {
    if contains(head, b"NullsoftInst") {
        InstallerFormat::Nsis
    } else if contains(head, b"Inno Setup Setup Data") {
        InstallerFormat::InnoSetup
    } else if contains(head, b"InstallShield") {
        InstallerFormat::InstallShield
    } else if pe::architecture_of_header(head).is_some() {
        InstallerFormat::Pe
    } else {
        InstallerFormat::Unknown
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn signature_of(path: &Path, kind: PackageKind) -> Authenticode {
    match kind {
        PackageKind::Executable | PackageKind::Installer => trust::authenticode(path),
        PackageKind::DriverInfo | PackageKind::Script | PackageKind::Archive => Authenticode {
            status: SignatureStatus::Unavailable("not a signed program type".into()),
            signer_subject: None,
            catalog_signature: false,
        },
    }
}

#[cfg(windows)]
fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const REPARSE_POINT: u32 = 0x400;
    metadata.file_attributes() & REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_metadata: &fs::Metadata) -> bool {
    false
}

/// Total size of the volume, as Windows reports it for the mounted drive.
#[cfg(windows)]
fn capacity(root: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let wide: Vec<u16> = root.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut total = 0u64;
    // SAFETY: `wide` is NUL-terminated and alive for the call; the optional
    // out-pointers are null, which the API accepts.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            std::ptr::null_mut(),
            &mut total,
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(total)
}

#[cfg(not(windows))]
fn capacity(_root: &Path) -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn scratch(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "digicore-setup-{name}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&directory).unwrap();
        directory
    }

    /// Minimal PE header: `MZ`, `e_lfanew`, `PE\0\0` and the COFF machine. No sections.
    fn pe_header(machine: u16) -> Vec<u8> {
        let mut head = vec![0u8; 0x100];
        head[..2].copy_from_slice(b"MZ");
        head[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        head[0x80..0x84].copy_from_slice(b"PE\0\0");
        head[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
        head
    }

    #[test]
    fn classify_names_setup_packages_and_skips_autorun_and_data() {
        assert_eq!(classify("SAFE-CA.exe"), Some(PackageKind::Executable));
        assert_eq!(classify("setup.exe"), Some(PackageKind::Installer));
        assert_eq!(classify("TokenInstall.exe"), Some(PackageKind::Installer));
        assert_eq!(classify("uninstall.exe"), Some(PackageKind::Executable));
        assert_eq!(classify("Setup.MSI"), Some(PackageKind::Installer));
        assert_eq!(classify("token.msixbundle"), Some(PackageKind::Installer));
        assert_eq!(classify("ePass.inf"), Some(PackageKind::DriverInfo));
        assert_eq!(classify("install.ps1"), Some(PackageKind::Script));
        assert_eq!(classify("drivers.cab"), Some(PackageKind::Archive));
        assert_eq!(classify("autorun.inf"), None);
        assert_eq!(classify("icon.ico"), None);
        assert_eq!(classify("README"), None);
    }

    #[test]
    fn autorun_names_the_program_it_opens_without_arguments() {
        let autorun = parse_autorun(
            "[autorun]\r\nOPEN=loader.exe\r\nicon=icon.ico\r\nlabel=SAFE-CA TOKEN\r\n",
        );
        assert_eq!(autorun.open.as_deref(), Some("loader.exe"));
        assert_eq!(autorun.label.as_deref(), Some("SAFE-CA TOKEN"));
        let quoted = parse_autorun("[AutoRun]\nshellexecute=\"My Setup\\setup.exe\" /silent\n");
        assert_eq!(quoted.open.as_deref(), Some("My Setup\\setup.exe"));
        let relative = parse_autorun("[autorun]\nopen=.\\Setup\\setup.exe\n");
        assert_eq!(relative.open.as_deref(), Some("Setup\\setup.exe"));
        assert_eq!(parse_autorun("[other]\nopen=evil.exe\n").open, None);
    }

    #[test]
    fn formats_come_from_the_installer_engine_markers() {
        assert_eq!(executable_format(&pe_header(0x8664)), InstallerFormat::Pe);
        let mut nsis = pe_header(0x014c);
        nsis.extend_from_slice(b"...NullsoftInst...");
        assert_eq!(executable_format(&nsis), InstallerFormat::Nsis);
        let mut inno = pe_header(0x014c);
        inno.extend_from_slice(b"Inno Setup Setup Data (5.5.7)");
        assert_eq!(executable_format(&inno), InstallerFormat::InnoSetup);
        assert_eq!(
            executable_format(b"not a program"),
            InstallerFormat::Unknown
        );
        assert_eq!(
            installer_format(&OLE_MAGIC),
            InstallerFormat::WindowsInstaller
        );
        assert_eq!(installer_format(ZIP_MAGIC), InstallerFormat::AppPackage);
        assert_eq!(
            pe::architecture_of_header(&pe_header(0x8664)).map(|architecture| architecture.label()),
            Some("x64")
        );
    }

    #[test]
    fn a_token_volume_is_inventoried_with_its_autorun_program_marked() {
        let root = scratch("token");
        fs::write(root.join("autorun.inf"), "[autorun]\r\nOPEN=loader.exe\r\n").unwrap();
        fs::write(root.join("loader.exe"), pe_header(0x014c)).unwrap();
        fs::write(root.join("SAFE-CA.exe"), pe_header(0x014c)).unwrap();
        fs::write(root.join("icon.ico"), b"icon").unwrap();
        fs::create_dir(root.join("Setup")).unwrap();
        let mut msi = OLE_MAGIC.to_vec();
        msi.extend_from_slice(&[0u8; 64]);
        fs::write(root.join("Setup").join("setup.msi"), &msi).unwrap();

        let inventory = inventory_at("T:", &root, Some(1_054_720));
        assert!(inventory.skipped.is_none());
        assert!(inventory.is_token_volume());
        assert_eq!(
            inventory
                .autorun
                .as_ref()
                .and_then(|autorun| autorun.open.as_deref()),
            Some("loader.exe")
        );
        let order: Vec<_> = inventory
            .packages
            .iter()
            .map(|package| (package.name.as_str(), package.launched_by_autorun))
            .collect();
        assert_eq!(
            order,
            vec![
                ("loader.exe", true),
                ("Setup\\setup.msi", false),
                ("SAFE-CA.exe", false),
            ]
        );
        let loader = inventory
            .packages
            .iter()
            .find(|package| package.name == "loader.exe")
            .unwrap();
        assert_eq!(loader.format, Some(InstallerFormat::Pe));
        assert_eq!(loader.architecture.as_deref(), Some("x86"));
        let digest = hex::encode(Sha256::digest(pe_header(0x014c))).to_ascii_uppercase();
        assert_eq!(loader.sha256.as_deref(), Some(digest.as_str()));
        assert!(!loader.signature.status.is_valid());
        let msi_package = inventory
            .packages
            .iter()
            .find(|package| package.name == "Setup\\setup.msi")
            .unwrap();
        assert_eq!(msi_package.format, Some(InstallerFormat::WindowsInstaller));
        assert_eq!(msi_package.architecture, None);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_large_volume_is_skipped_not_scanned() {
        let root = scratch("large");
        fs::write(root.join("setup.exe"), pe_header(0x014c)).unwrap();
        let inventory = inventory_at("D:", &root, Some(MAX_VOLUME_BYTES + 1));
        assert!(inventory.skipped.is_some());
        assert!(inventory.packages.is_empty());
        assert!(!inventory.is_token_volume());
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn an_archive_alone_is_not_a_token_volume() {
        let root = scratch("archive");
        fs::write(root.join("drivers.zip"), b"PK\x03\x04").unwrap();
        assert!(!inventory_at("E:", &root, Some(1024)).is_token_volume());
        fs::write(root.join("setup.exe"), pe_header(0x8664)).unwrap();
        assert!(inventory_at("E:", &root, Some(1024)).is_token_volume());
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_setup_program_is_an_installer_read_as_a_program() {
        let root = scratch("setup-exe");
        let mut nsis = pe_header(0x014c);
        nsis.extend_from_slice(b"NullsoftInst");
        fs::write(root.join("setup.exe"), &nsis).unwrap();
        let inventory = inventory_at("E:", &root, Some(1024));
        let setup = &inventory.packages[0];
        assert_eq!(setup.kind, PackageKind::Installer);
        assert_eq!(setup.format, Some(InstallerFormat::Nsis));
        assert_eq!(setup.architecture.as_deref(), Some("x86"));
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn nested_packages_are_found_to_two_levels_only() {
        let root = scratch("depth");
        fs::create_dir_all(root.join("Setup").join("x64")).unwrap();
        fs::create_dir_all(root.join("a").join("b").join("c")).unwrap();
        fs::write(
            root.join("Setup").join("x64").join("setup.exe"),
            pe_header(0x8664),
        )
        .unwrap();
        fs::write(
            root.join("a").join("b").join("c").join("deep.exe"),
            pe_header(0x8664),
        )
        .unwrap();
        let names: Vec<_> = inventory_at("E:", &root, Some(1024))
            .packages
            .into_iter()
            .map(|package| package.name)
            .collect();
        assert_eq!(names, vec!["Setup\\x64\\setup.exe".to_string()]);
        fs::remove_dir_all(&root).ok();
    }
}
