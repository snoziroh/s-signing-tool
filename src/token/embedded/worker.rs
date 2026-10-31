//! Isolated evidence worker. This code runs only in a short-lived child
//! process; it is the only place the embedded path loads an extracted DLL.
use crate::token::worker_protocol::{
    EvidenceCertificate, EvidenceSlot, EvidenceToken, WorkerEvidence,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Instant,
};

const EVIDENCE_PROTOCOL: u32 = 1;

fn sha256(path: &Path) -> Result<String, String> {
    let mut file = fs::File::open(path).map_err(|error| format!("open module: {error}"))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| format!("read module: {error}"))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn pe_architecture(path: &Path) -> (String, u16) {
    let Ok(bytes) = fs::read(path) else {
        return ("unknown".into(), 0);
    };
    match crate::token::pe::inspect(&bytes) {
        Ok(info) => (info.architecture.label().to_string(), info.machine),
        Err(_) => ("not-pe".into(), 0),
    }
}

fn empty_evidence(module: &Path, expected: &str, error: String) -> WorkerEvidence {
    let (architecture, pe_machine) = pe_architecture(module);
    WorkerEvidence {
        protocol: EVIDENCE_PROTOCOL,
        worker_architecture: std::env::consts::ARCH.into(),
        module_path: module.display().to_string(),
        module_sha256_before: expected.into(),
        module_sha256_after: expected.into(),
        architecture,
        pe_machine,
        function_list_loaded: false,
        initialized: false,
        slots: Vec::new(),
        token: None,
        certificates: Vec::new(),
        finalized: false,
        elapsed_ms: 0,
        error: Some(error),
    }
}

fn certificates_for(
    ctx: &Pkcs11,
    slot: cryptoki::slot::Slot,
) -> Result<Vec<EvidenceCertificate>, String> {
    use cryptoki::object::{Attribute, AttributeType, ObjectClass};
    let session = ctx
        .open_ro_session(slot)
        .map_err(|error| format!("open session: {error}"))?;
    let objects = session
        .find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE)])
        .map_err(|error| format!("find certificates: {error}"))?;
    let mut certificates = Vec::new();
    for object in objects {
        let attributes = session
            .get_attributes(
                object,
                &[
                    AttributeType::Id,
                    AttributeType::Label,
                    AttributeType::Value,
                ],
            )
            .map_err(|error| format!("read certificate attributes: {error}"))?;
        let mut id = Vec::new();
        let mut label = Vec::new();
        let mut der = Vec::new();
        for attribute in attributes {
            match attribute {
                Attribute::Id(value) => id = value,
                Attribute::Label(value) => label = value,
                Attribute::Value(value) => der = value,
                _ => {}
            }
        }
        if der.is_empty() {
            continue;
        }
        let summary = match crate::crypto::certificate::summary(&der) {
            Ok(summary) => summary,
            Err(_) => continue,
        };
        let Some(fingerprint) = summary["fingerprint_sha256"].as_str() else {
            continue;
        };
        certificates.push(EvidenceCertificate {
            slot: slot.id(),
            id_hex: hex::encode(&id),
            label: String::from_utf8_lossy(&label)
                .trim_end_matches('\0')
                .to_owned(),
            der_base64: STANDARD.encode(&der),
            fingerprint_sha256: fingerprint.to_owned(),
        });
    }
    Ok(certificates)
}

fn collect(module: &Path, expected: &str) -> WorkerEvidence {
    let start = Instant::now();
    let canonical = match module.canonicalize() {
        Ok(path) => path,
        Err(error) => {
            return empty_evidence(module, expected, format!("canonicalize module: {error}"));
        }
    };
    let before = match sha256(&canonical) {
        Ok(hash) => hash,
        Err(error) => return empty_evidence(&canonical, expected, error),
    };
    if !before.eq_ignore_ascii_case(expected) {
        return empty_evidence(
            &canonical,
            &before,
            "module SHA-256 changed after integrity verification; refusing to load".into(),
        );
    }
    #[cfg(windows)]
    let _preflight_library = crate::token::loader::WindowsModule::load(&canonical).ok();
    let ctx = match Pkcs11::new(&canonical) {
        Ok(ctx) => ctx,
        Err(error) => {
            return empty_evidence(
                &canonical,
                &before,
                format!("C_GetFunctionList or library load failed: {error}"),
            );
        }
    };
    if let Err(error) = ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
        return WorkerEvidence {
            function_list_loaded: true,
            error: Some(format!("C_Initialize failed: {error}")),
            module_sha256_before: before.clone(),
            module_sha256_after: sha256(&canonical).unwrap_or_else(|_| before.clone()),
            module_path: canonical.display().to_string(),
            ..empty_evidence(&canonical, &before, String::new())
        };
    }

    let mut slots = Vec::new();
    let mut token = None;
    let mut certificates = Vec::new();
    let mut error = None;
    match ctx.get_slots_with_token() {
        Ok(found) => {
            for slot in found {
                slots.push(EvidenceSlot {
                    slot: slot.id(),
                    token_present: true,
                });
                match ctx.get_token_info(slot) {
                    Ok(info) => {
                        if token.is_none() {
                            token = Some(EvidenceToken {
                                slot: slot.id(),
                                label: info.label().trim_end_matches('\0').trim().to_owned(),
                                manufacturer: info
                                    .manufacturer_id()
                                    .trim_end_matches('\0')
                                    .trim()
                                    .to_owned(),
                                model: info.model().trim_end_matches('\0').trim().to_owned(),
                                serial: info
                                    .serial_number()
                                    .trim_end_matches('\0')
                                    .trim()
                                    .to_owned(),
                                login_required: info.login_required(),
                                protected_authentication_path: info.protected_authentication_path(),
                                user_pin_locked: info.user_pin_locked(),
                            });
                            match certificates_for(&ctx, slot) {
                                Ok(found) => certificates.extend(found),
                                Err(detail) => error = Some(detail),
                            }
                        }
                    }
                    Err(detail) => error = Some(format!("C_GetTokenInfo failed: {detail}")),
                }
            }
            if slots.is_empty() {
                error = Some("C_GetSlotList returned no token-present slot".into());
            }
        }
        Err(detail) => error = Some(format!("C_GetSlotList failed: {detail}")),
    }
    let after = sha256(&canonical).unwrap_or_else(|_| before.clone());
    let finalized = ctx.finalize().is_ok();
    WorkerEvidence {
        protocol: EVIDENCE_PROTOCOL,
        worker_architecture: std::env::consts::ARCH.into(),
        module_path: canonical.display().to_string(),
        module_sha256_before: before,
        module_sha256_after: after,
        architecture: pe_architecture(&canonical).0,
        pe_machine: pe_architecture(&canonical).1,
        function_list_loaded: true,
        initialized: true,
        slots,
        token,
        certificates,
        finalized,
        elapsed_ms: start.elapsed().as_millis() as u64,
        error,
    }
}

/// Parses `module expected_sha256` from the child process arguments.
pub fn run(arguments: &[String]) -> i32 {
    if arguments.len() != 2 {
        eprintln!("token evidence worker: expected absolute module path and SHA-256");
        return 1;
    }
    let module = PathBuf::from(&arguments[0]);
    let expected = &arguments[1];
    if !module.is_absolute()
        || !module.is_file()
        || expected.len() != 64
        || !expected.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        eprintln!("token evidence worker: invalid module path or SHA-256 argument");
        return 1;
    }
    let evidence = collect(&module, expected);
    let Ok(body) = serde_json::to_vec(&evidence) else {
        eprintln!("token evidence worker: could not encode evidence");
        return 1;
    };
    let mut stdout = std::io::stdout().lock();
    if stdout.write_all(&body).is_err() {
        return 1;
    }
    let _ = stdout.flush();
    0
}
