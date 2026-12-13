//! Minimal, read-only Windows PE inspection.
//!
//! This module never loads a library. It answers the questions the embedded
//! middleware path needs before a worker is allowed to load a candidate:
//! is it a PE file, which machine is it for, which DLLs does it import, and
//! does it advertise the PKCS#11 entry point string.
use std::fmt;

const MAX_IMPORT_DESCRIPTORS: usize = 256;
const MAX_IMPORTED_DLLS: usize = 256;
const MAX_IMPORT_NAME: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Architecture {
    X86,
    X64,
    Arm64,
    Other(u16),
}

impl Architecture {
    pub fn label(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X64 => "x64",
            Self::Arm64 => "arm64",
            Self::Other(_) => "unknown",
        }
    }

    pub fn matches_running_process(self) -> bool {
        matches!(
            (self, std::env::consts::ARCH),
            (Self::X86, "x86") | (Self::X64, "x86_64") | (Self::Arm64, "aarch64")
        )
    }
}

impl fmt::Display for Architecture {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Other(machine) => write!(formatter, "unknown(0x{machine:04x})"),
            other => formatter.write_str(other.label()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeInfo {
    pub machine: u16,
    pub architecture: Architecture,
    pub pe32_plus: bool,
    pub is_dll: bool,
    pub imports: Vec<String>,
    pub pkcs11_entrypoint_hint: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeError {
    TooShort,
    NotPe,
    Malformed(&'static str),
}

impl fmt::Display for PeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => formatter.write_str("file is too short to be a PE image"),
            Self::NotPe => formatter.write_str("file is not a Windows PE image"),
            Self::Malformed(reason) => write!(formatter, "malformed PE image: {reason}"),
        }
    }
}

impl std::error::Error for PeError {}

fn u16_at(data: &[u8], offset: usize) -> Option<u16> {
    data.get(offset..offset + 2)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u16::from_le_bytes)
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    data.get(offset..offset + 4)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_le_bytes)
}

struct Section {
    virtual_address: u32,
    virtual_size: u32,
    raw_size: u32,
    raw_pointer: u32,
}

impl Section {
    fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        let span = self.virtual_size.max(self.raw_size);
        if rva < self.virtual_address || rva >= self.virtual_address.saturating_add(span) {
            return None;
        }
        let delta = rva - self.virtual_address;
        if delta >= self.raw_size {
            return None;
        }
        Some(self.raw_pointer.saturating_add(delta) as usize)
    }
}

fn c_string(data: &[u8], offset: usize) -> Option<String> {
    let tail = data.get(offset..)?;
    let length = tail
        .iter()
        .take(MAX_IMPORT_NAME)
        .position(|byte| *byte == 0)?;
    let text = std::str::from_utf8(&tail[..length]).ok()?.trim();
    if text.is_empty() {
        return None;
    }
    Some(text.to_ascii_lowercase())
}

/// Parses the PE headers and import table. No section is executed or mapped.
pub fn inspect(data: &[u8]) -> Result<PeInfo, PeError> {
    if data.len() < 64 {
        return Err(PeError::TooShort);
    }
    if &data[..2] != b"MZ" {
        return Err(PeError::NotPe);
    }
    let pe_offset = u32_at(data, 0x3c).ok_or(PeError::TooShort)? as usize;
    if data.get(pe_offset..pe_offset + 4) != Some(b"PE\0\0") {
        return Err(PeError::NotPe);
    }
    let coff = pe_offset + 4;
    let machine = u16_at(data, coff).ok_or(PeError::Malformed("COFF header"))?;
    let number_of_sections =
        u16_at(data, coff + 2).ok_or(PeError::Malformed("section count"))? as usize;
    let optional_size =
        u16_at(data, coff + 16).ok_or(PeError::Malformed("optional header size"))? as usize;
    let characteristics = u16_at(data, coff + 18).ok_or(PeError::Malformed("characteristics"))?;
    let optional = coff + 20;
    let magic = u16_at(data, optional).ok_or(PeError::Malformed("optional header"))?;
    let pe32_plus = match magic {
        0x10b => false,
        0x20b => true,
        _ => return Err(PeError::Malformed("optional header magic")),
    };
    let directories = optional + if pe32_plus { 112 } else { 96 };
    let import_rva = u32_at(data, directories + 8).unwrap_or(0);
    let import_size = u32_at(data, directories + 12).unwrap_or(0);

    let section_table = optional + optional_size;
    if number_of_sections > 96 {
        return Err(PeError::Malformed("too many sections"));
    }
    let mut sections = Vec::with_capacity(number_of_sections);
    for index in 0..number_of_sections {
        let base = section_table + index * 40;
        sections.push(Section {
            virtual_size: u32_at(data, base + 8).ok_or(PeError::Malformed("section size"))?,
            virtual_address: u32_at(data, base + 12)
                .ok_or(PeError::Malformed("section address"))?,
            raw_size: u32_at(data, base + 16).ok_or(PeError::Malformed("raw size"))?,
            raw_pointer: u32_at(data, base + 20).ok_or(PeError::Malformed("raw pointer"))?,
        });
    }

    let mut imports = Vec::new();
    if import_rva != 0 && import_size != 0 {
        let import_offset = sections
            .iter()
            .find_map(|section| section.rva_to_offset(import_rva))
            .ok_or(PeError::Malformed("import directory"))?;
        for index in 0..MAX_IMPORT_DESCRIPTORS {
            let base = import_offset + index * 20;
            let descriptor = data
                .get(base..base + 20)
                .ok_or(PeError::Malformed("import descriptor"))?;
            if descriptor.iter().all(|byte| *byte == 0) {
                break;
            }
            let name_rva = u32_at(descriptor, 12).ok_or(PeError::Malformed("import name"))?;
            if name_rva == 0 {
                continue;
            }
            let Some(name_offset) = sections
                .iter()
                .find_map(|section| section.rva_to_offset(name_rva))
            else {
                continue;
            };
            if let Some(name) = c_string(data, name_offset)
                && imports.len() < MAX_IMPORTED_DLLS
                && !imports.contains(&name)
            {
                imports.push(name);
            }
        }
    }

    Ok(PeInfo {
        machine,
        architecture: architecture_for(machine),
        pe32_plus,
        is_dll: characteristics & 0x2000 != 0,
        imports,
        pkcs11_entrypoint_hint: contains_pkcs11_entrypoint(data),
    })
}

/// Architecture from the PE and COFF headers only. Imports are not read, so a
/// truncated buffer is enough. `None` for anything that is not a PE image.
pub fn architecture_of_header(data: &[u8]) -> Option<Architecture> {
    if data.get(..2)? != b"MZ" {
        return None;
    }
    let pe_offset = u32_at(data, 0x3c)? as usize;
    if data.get(pe_offset..pe_offset + 4)? != b"PE\0\0" {
        return None;
    }
    Some(architecture_for(u16_at(data, pe_offset + 4)?))
}

fn architecture_for(machine: u16) -> Architecture {
    match machine {
        0x014c => Architecture::X86,
        0x8664 => Architecture::X64,
        0xaa64 => Architecture::Arm64,
        other => Architecture::Other(other),
    }
}

fn contains_pkcs11_entrypoint(data: &[u8]) -> bool {
    data.windows(b"C_GetFunctionList\0".len())
        .any(|window| window == b"C_GetFunctionList\0")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_short_and_non_pe_files() {
        assert_eq!(inspect(b"MZ"), Err(PeError::TooShort));
        assert_eq!(inspect(&[0; 128]), Err(PeError::NotPe));
        let mut fake = vec![0u8; 128];
        fake[..2].copy_from_slice(b"MZ");
        fake[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        assert_eq!(inspect(&fake), Err(PeError::NotPe));
    }

    #[test]
    fn architecture_labels_are_explicit() {
        assert_eq!(Architecture::X86.label(), "x86");
        assert_eq!(Architecture::X64.label(), "x64");
        assert_eq!(Architecture::Other(0).to_string(), "unknown(0x0000)");
        // An x86 or x64 process matches exactly one of the two; an Arm64 process neither.
        if cfg!(any(target_arch = "x86", target_arch = "x86_64")) {
            assert!(
                Architecture::X86.matches_running_process()
                    != Architecture::X64.matches_running_process()
            );
        } else {
            assert!(!Architecture::X86.matches_running_process());
            assert!(!Architecture::X64.matches_running_process());
        }
    }

    #[test]
    fn entrypoint_hint_is_only_a_string_hint() {
        assert!(contains_pkcs11_entrypoint(
            b"prefix C_GetFunctionList\0 suffix"
        ));
        assert!(!contains_pkcs11_entrypoint(b"C_GetFunctionList"));
    }
}
