// IPC commands for the React UI. Slow work (token probing, signing, which may
// show a vendor PIN dialog, and verification) runs on blocking threads.
use crate::{
    AppState, TokenCert,
    saved::TokenRef,
    stamp::{self, CertFields, SignatureTemplate},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use digicore_signing::{
    activity::{self, Call, Channel},
    config::Settings,
    ctsign::{
        certificate,
        signing::{self, Source},
    },
    esign::{online::Algorithm, reader},
    pdf, selftest,
    services::Status,
    token::provider::{
        TokenProvider,
        registry::{self, SelectionPolicy},
        vendor::VendorPkcs11Provider,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::{atomic::Ordering, Arc},
};
use tauri::{AppHandle, Manager, State};

type CmdResult<T> = Result<T, String>;
/// Archive extractions that `ensure_loaded` hands back with the certificate.
type PreparedExtractions = Arc<Vec<digicore_signing::token::embedded::archive::PreparedExtraction>>;

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

async fn blocking<T: Send + 'static>(
    app: AppHandle,
    f: impl FnOnce(&AppState) -> CmdResult<T> + Send + 'static,
) -> CmdResult<T> {
    tauri::async_runtime::spawn_blocking(move || f(&app.state::<AppState>()))
        .await
        .map_err(err)?
}

// ---- App -----------------------------------------------------------------------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    version: String,
    platform: String,
    config_path: String,
    fixture_mode: bool,
}

#[tauri::command]
pub fn app_info(state: State<'_, AppState>) -> AppInfo {
    AppInfo {
        version: env!("CARGO_PKG_VERSION").into(),
        platform: std::env::consts::OS.into(),
        config_path: state.settings_path.display().to_string(),
        fixture_mode: state.fixture_mode,
    }
}

/// A PDF passed on the command line ("Open with"), handed out once.
#[tauri::command]
pub fn take_initial_file(state: State<'_, AppState>) -> Option<String> {
    state.initial_file.lock().ok()?.take()
}

// ---- Certificates ------------------------------------------------------------

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct CertDto {
    /// Certificate serial (hex), used as the identifier everywhere.
    pub(crate) id: String,
    fields: CertFields,
    subject: String,
    issuer: String,
    issuer_name: String,
    valid_from: String,
    valid_to: String,
    valid_now: bool,
    /// "file" | "token-session" | "token" | "saved"
    source: String,
    needs_pin: bool,
    /// The USB token this certificate sits on (or was last read from).
    token: Option<TokenRef>,
}

/// A certificate read from a token earlier whose token is not plugged in now.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedCertDto {
    /// Names the entry when the user removes it from the list.
    key: String,
    certificate: CertDto,
    token: TokenRef,
    first_read: String,
    last_seen: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CertList {
    /// Certificates usable right now: on a plugged USB token, or loaded from a file.
    certificates: Vec<CertDto>,
    /// Certificates read before whose token is not plugged in.
    saved: Vec<SavedCertDto>,
    /// False until the first token scan of this run has finished.
    scanned: bool,
    reader_status: String,
}

fn issuer_cn(der: &[u8]) -> String {
    x509_parser::parse_x509_certificate(der)
        .ok()
        .and_then(|(_, c)| {
            c.issuer()
                .iter_common_name()
                .next()
                .and_then(|a| a.as_str().ok().map(String::from))
        })
        .unwrap_or_default()
}

fn dto(der: &[u8], source: &str, needs_pin: bool) -> Option<CertDto> {
    let info = certificate::describe(der).ok()?;
    let valid_now = x509_parser::parse_x509_certificate(der)
        .map(|(_, c)| c.validity().is_valid())
        .unwrap_or(false);
    Some(CertDto {
        id: info.serinumber.clone(),
        fields: CertFields::from_der(der),
        subject: info.subject,
        issuer: info.issuer,
        issuer_name: issuer_cn(der),
        valid_from: info.valid_from,
        valid_to: info.valid_to,
        valid_now,
        source: source.into(),
        needs_pin,
        token: None,
    })
}

pub(crate) fn same_serial(a: &str, b: &str) -> bool {
    certificate::normalize_serial(a).ok() == certificate::normalize_serial(b).ok()
}

fn current_list(state: &AppState) -> CertList {
    let mut certificates = Vec::new();
    let tokens = state.tokens.lock().map(|t| t.clone()).unwrap_or_default();
    let plugged = |der: &[u8]| tokens.iter().find(|t| t.der == der);
    if let Ok(identities) = state.signing.identities.lock() {
        for identity in identities.iter() {
            let source = match identity.source() {
                Source::File => "file",
                Source::Token => "token-session",
            };
            // A session identity of a token that has been pulled out is no longer available.
            let on_token = plugged(identity.der());
            if identity.source() == Source::Token && on_token.is_none() {
                continue;
            }
            if let Some(mut d) = dto(identity.der(), source, false) {
                d.token = on_token.map(|t| t.token.clone());
                certificates.push(d);
            }
        }
    }
    for token in &tokens {
        if let Some(mut d) = dto(&token.der, "token", true)
            && !certificates.iter().any(|c| same_serial(&c.id, &d.id))
        {
            d.token = Some(token.token.clone());
            certificates.push(d);
        }
    }
    let saved = state
        .saved
        .lock()
        .map(|s| s.items().to_vec())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|item| {
            let der = item.der()?;
            if plugged(&der).is_some() {
                return None;
            }
            let mut certificate = dto(&der, "saved", false)?;
            certificate.token = Some(item.token.clone());
            Some(SavedCertDto {
                key: item.key(),
                certificate,
                token: item.token,
                first_read: item.first_read,
                last_seen: item.last_seen,
            })
        })
        .collect();
    CertList {
        certificates,
        saved,
        scanned: state.scanned.load(Ordering::SeqCst),
        reader_status: state
            .reader_status
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default(),
    }
}

/// Token details out of a PKCS#11 inventory entry (`label`, `manufacturer`, `model`, `serial`).
fn token_ref(meta: &serde_json::Value) -> TokenRef {
    let text = |k: &str| meta[k].as_str().unwrap_or("").to_owned();
    TokenRef::clean(&text("label"), &text("manufacturer"), &text("model"), &text("serial"))
}

/// Remembers every certificate of the last scan, so it can be listed when its token is out.
fn remember_tokens(state: &AppState, tokens: &[TokenCert]) {
    if tokens.is_empty() {
        return;
    }
    let now = chrono::Local::now().to_rfc3339();
    if let Ok(mut saved) = state.saved.lock() {
        for token in tokens {
            saved.record(&token.der, &token.token, &now);
        }
        if let Err(e) = saved.save() {
            eprintln!("read certificates not saved: {e}");
        }
    }
}

pub(crate) fn scan_tokens(state: &AppState) {
    if state.fixture_mode {
        return;
    }
    let readers = match reader::readers() {
        Ok(list) => {
            let inserted: Vec<String> = list
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or(&[])
                .iter()
                .filter(|r| r["card_present"].as_bool() == Some(true))
                .filter_map(|r| r["reader"].as_str().map(String::from))
                .collect();
            if inserted.is_empty() {
                "Chưa thấy USB token trong đầu đọc".to_owned()
            } else {
                format!("Đã nhận USB token: {}", inserted.join(", "))
            }
        }
        Err(e) => format!("Không đọc được đầu đọc thẻ: {e}"),
    };
    let mut found = Vec::new();
    let mut devices = Vec::new();
    let mut certificate_error = None;
    // Discovery and enumeration go through the same provider contract the
    // compatibility registry uses, so the desktop never has a second, divergent
    // certificate path. Signing still uses the verified `pkcs11`/`Identity` code.
    let topology = digicore_signing::token::embedded::discover_topology();
    let volumes: Vec<_> = topology.volumes.iter().filter(|v| {
        v.status == digicore_signing::token::embedded::topology::AssociationStatus::Verified
            && digicore_signing::token::embedded::setup::inventory(&v.drive).is_token_volume()
    }).collect();
    for volume in &volumes {
        let resolved = digicore_signing::token::embedded::resolve(
            &volume.reader, &topology, &digicore_signing::token::embedded::ResolveOptions::default(),
        );
        let report = &resolved.report;
        if report.status != digicore_signing::token::embedded::resolver::ResolutionStatus::Resolved {
            certificate_error.get_or_insert_with(|| format!("{}: {}", volume.reader, report.errors.join("; ")));
            continue;
        }
        let (Some(module), Some(evidence)) = (&report.selected_module, &report.evidence) else { continue };
        let path = PathBuf::from(&module.path);
        let stages = Arc::new(resolved.stages);
        let token_info = evidence
            .token
            .as_ref()
            .map(|t| TokenRef::clean(&t.label, &t.manufacturer, &t.model, &t.serial))
            .unwrap_or_default();
        if let Some(token) = &evidence.token {
            devices.push(serde_json::json!({
                "module": path, "slot": token.slot, "label": token.label,
                "manufacturer": token.manufacturer, "model": token.model, "serial": token.serial,
                "user_pin_locked": token.user_pin_locked
            }));
        }
        for cert in &evidence.certificates {
            if let (Ok(der), Ok(key_id)) = (STANDARD.decode(&cert.der_base64), digicore_signing::token::pkcs11::decode_hex(&cert.id_hex))
                && !key_id.is_empty()
            {
                found.push(TokenCert { module: path.clone(), slot: cert.slot, key_id, der, token: token_info.clone(), stages: Some(stages.clone()) });
            }
        }
    }
    // If a token exposes setup software, do not silently switch to a host DLL.
    // This keeps a failed or untrusted USB package visible to the operator.
    let provider = VendorPkcs11Provider::with_modules(if digicore_signing::token::embedded::should_scan_host(!volumes.is_empty()) {
        digicore_signing::token::discovery::modules()
    } else { Vec::new() });
    match provider.discover() {
        Ok(list) => {
            for device in list {
                let (Some(module), Some(slot)) = (device.module.clone(), device.slot) else {
                    continue;
                };
                devices.push(device.metadata.clone());
                let token_info = token_ref(&device.metadata);
                match provider.certificates(&device.id) {
                    Ok(certificates) => {
                        for certificate in certificates {
                            if let Some(key_id) = certificate.key_id {
                                found.push(TokenCert {
                                    module: module.clone(),
                                    slot,
                                    key_id,
                                    der: certificate.der,
                                    token: token_info.clone(),
                                    stages: None,
                                });
                            }
                        }
                    }
                    Err(error) => {
                        certificate_error.get_or_insert_with(|| format!("{module:?}: {error}"));
                    }
                }
            }
        }
        Err(error) => {
            certificate_error.get_or_insert_with(|| error.to_string());
        }
    }
    remember_tokens(state, &found);
    if let Ok(mut tokens) = state.tokens.lock() {
        *tokens = found;
    }
    if let Ok(mut d) = state.token_devices.lock() {
        *d = devices;
    }
    if let Ok(mut status) = state.reader_status.lock() {
        *status = match certificate_error {
            Some(error) => format!("{readers} · Không đọc được chứng thư: {error}"),
            None => readers,
        };
    }
    state.scanned.store(true, Ordering::SeqCst);
}

/// Certificates offered for a browser signing request: those `accepts` allows
/// (valid now, matching the serial / MST the page asked for). Tokens are
/// scanned only when nothing loaded so far qualifies.
pub(crate) fn browser_candidates(
    state: &AppState,
    accepts: impl Fn(&[u8]) -> bool,
) -> Vec<CertDto> {
    let allowed = |state: &AppState| -> Vec<String> {
        let mut ders: Vec<Vec<u8>> = state
            .signing
            .identities
            .lock()
            .map(|ids| ids.iter().map(|i| i.der().to_vec()).collect())
            .unwrap_or_default();
        if let Ok(tokens) = state.tokens.lock() {
            ders.extend(tokens.iter().map(|t| t.der.clone()));
        }
        ders.iter()
            .filter(|der| accepts(der))
            .filter_map(|der| certificate::describe(der).ok().map(|i| i.serinumber))
            .collect()
    };
    let mut serials = allowed(state);
    if serials.is_empty() {
        scan_tokens(state);
        serials = allowed(state);
    }
    current_list(state)
        .certificates
        .into_iter()
        .filter(|c| serials.iter().any(|s| same_serial(s, &c.id)))
        .collect()
}

/// Certificates on the plugged USB tokens (and files loaded this session) plus the
/// ones read before. With `rescan` the tokens are read again first; otherwise the
/// last scan is reported as it is.
#[tauri::command]
pub async fn list_certificates(app: AppHandle, rescan: bool) -> CmdResult<CertList> {
    blocking(app, move |state| {
        if rescan {
            scan_tokens(state);
        }
        Ok(current_list(state))
    })
    .await
}

/// Removes one certificate from the "read" list. It comes back the next time its
/// token is plugged in and read.
#[tauri::command]
pub fn forget_certificate(state: State<'_, AppState>, key: String) -> CmdResult<CertList> {
    {
        let mut saved = state.saved.lock().map_err(err)?;
        if saved.forget(&key) {
            saved.save()?;
        }
    }
    Ok(current_list(&state))
}

/// Makes the certificate usable, logging in to its token first if needed.
/// A token certificate is always signed on the token with the PIN typed in DigiCore.
pub(crate) fn ensure_loaded(
    state: &AppState,
    serial: &str,
    pin: Option<&str>,
) -> CmdResult<(Vec<u8>, Option<PreparedExtractions>)> {
    let pin = pin.filter(|p| !p.is_empty());
    let loaded = state
        .signing
        .with_identity(serial, |i| Ok(i.der().to_vec()))
        .ok()
        .flatten();
    if let Some(der) = loaded {
        return Ok((der, None));
    }
    let token = state
        .tokens
        .lock()
        .map_err(err)?
        .iter()
        .find(|t| {
            certificate::describe(&t.der)
                .map(|i| same_serial(&i.serinumber, serial))
                .unwrap_or(false)
        })
        .cloned()
        .ok_or("Không tìm thấy chứng thư đã chọn — hãy cắm token và bấm Tìm lại")?;
    let identity =
        signing::open_token(&token.module, token.slot, &token.key_id, pin).map_err(err)?;
    let der = identity.der().to_vec();
    if der != token.der {
        return Err("Chứng thư trên token đã thay đổi — hãy bấm Tìm lại".into());
    }
    state.signing.add(vec![identity]).map_err(err)?;
    Ok((der, token.stages.clone()))
}

// ---- PDF -------------------------------------------------------------------

#[tauri::command]
pub async fn read_file(path: String) -> CmdResult<tauri::ipc::Response> {
    let target = path.clone();
    tauri::async_runtime::spawn_blocking(move || std::fs::read(&target))
        .await
        .map_err(err)?
        .map(tauri::ipc::Response::new)
        .map_err(|e| format!("Không đọc được {path}: {e}"))
}

#[tauri::command]
pub fn default_output(path: String) -> String {
    let p = Path::new(&path);
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("document");
    p.with_file_name(format!("{stem}-signed.pdf"))
        .to_string_lossy()
        .into_owned()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignRequest {
    input: String,
    output: String,
    cert_id: String,
    pin: Option<String>,
    /// 1-based page.
    page: u32,
    x: f32,
    y: f32,
    /// 0 signature, 1 note, 2 invisible.
    mode: usize,
    template: SignatureTemplate,
    note: String,
    reason: Option<String>,
    location: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignResult {
    output: String,
    signatures: usize,
}

#[tauri::command]
pub async fn sign_pdf(app: AppHandle, request: SignRequest) -> CmdResult<SignResult> {
    let call = Call::start(Channel::App, "Ký PDF", "")
        .signing(true)
        .target(request.input.clone())
        .certificate(request.cert_id.clone());
    let result = blocking(app, move |state| sign_pdf_now(state, request)).await;
    match &result {
        Ok((signer, r)) => {
            call.signer(signer.as_str())
                .finish(true, "OK", format!("Đã lưu {}", r.output))
        }
        Err(e) => call.finish(false, "Lỗi", e.as_str()),
    }
    result.map(|(_, r)| r)
}

/// Signs and saves; returns the signer (name and serial) for the history.
fn sign_pdf_now(state: &AppState, request: SignRequest) -> CmdResult<(String, SignResult)> {
    let _identity_scope = state.signing.request_scope(&request.cert_id).map_err(err)?;
    {
        let output = PathBuf::from(request.output.trim());
        if !output
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("pdf"))
        {
            return Err("Tệp lưu phải có đuôi .pdf".into());
        }
        if output == Path::new(&request.input) {
            return Err("Chọn tên tệp lưu khác tệp gốc".into());
        }
        let (der, _stages) = ensure_loaded(state, &request.cert_id, request.pin.as_deref())?;
        let original = std::fs::read(&request.input).map_err(err)?;
        let fields = CertFields::from_der(&der);
        let appearance = stamp::appearance(
            &original,
            request.page,
            request.x,
            request.y,
            request.mode,
            &request.template,
            &fields,
            &request.note,
        )?;
        let options = pdf::SignOptions {
            appearance,
            reason: request.reason.unwrap_or_default(),
            location: request.location.unwrap_or_default(),
            field_name: None,
        };
        let signed = state
            .signing
            .with_identity(&request.cert_id, |identity| {
                pdf::sign(&original, std::slice::from_ref(&der), &options, |data| {
                    identity
                        .sign(data, Algorithm::Sha256Rsa)
                        .map_err(|e| e.to_string())
                })
                .map_err(|e| anyhow::anyhow!(e))
            })
            .map_err(err)?
            .ok_or("Chứng thư không còn khả dụng")?;
        let reports = pdf::verify(&signed);
        if !reports
            .last()
            .is_some_and(|r| r.valid() && r.covers_whole_file)
        {
            return Err("Chữ ký vừa tạo không vượt qua bước tự kiểm tra; tệp chưa được lưu".into());
        }
        std::fs::write(&output, signed).map_err(err)?;
        Ok((
            fields.common_name,
            SignResult {
                output: output.display().to_string(),
                signatures: reports.len(),
            },
        ))
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportDto {
    signer: String,
    issuer: String,
    serial: String,
    signing_time: String,
    covers_whole_file: bool,
    digest_ok: bool,
    signature_ok: bool,
    certificate_valid_now: bool,
    valid: bool,
    error: Option<String>,
}

#[tauri::command]
pub async fn verify_pdf(path: String) -> CmdResult<Vec<ReportDto>> {
    tauri::async_runtime::spawn_blocking(move || {
        let bytes = std::fs::read(&path).map_err(err)?;
        Ok(pdf::verify(&bytes)
            .into_iter()
            .map(|r| ReportDto {
                valid: r.valid(),
                signer: r.signer,
                issuer: r.issuer,
                serial: r.serial,
                signing_time: r.signing_time,
                covers_whole_file: r.covers_whole_file,
                digest_ok: r.digest_ok,
                signature_ok: r.signature_ok,
                certificate_valid_now: r.certificate_valid_now,
                error: r.error,
            })
            .collect())
    })
    .await
    .map_err(err)?
}

// ---- Settings & services ------------------------------------------------------

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> CmdResult<Settings> {
    Ok(state.settings.lock().map_err(err)?.clone())
}

#[tauri::command]
pub fn save_settings(state: State<'_, AppState>, settings: Settings) -> CmdResult<()> {
    settings.save(&state.settings_path)?;
    *state.settings.lock().map_err(err)? = settings;
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceDto {
    available: bool,
    unavailable_reason: Option<String>,
    running: bool,
    address: Option<String>,
    error: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServicesDto {
    esign: ServiceDto,
    ctsign: ServiceDto,
    api_signing: bool,
}

fn service_dto(status: Status) -> ServiceDto {
    match status {
        Status::Running(a) => ServiceDto {
            available: true,
            unavailable_reason: None,
            running: true,
            address: Some(a.to_string()),
            error: None,
        },
        Status::Stopped => ServiceDto {
            available: true,
            unavailable_reason: None,
            running: false,
            address: None,
            error: None,
        },
        Status::Failed(e) => ServiceDto {
            available: true,
            unavailable_reason: None,
            running: false,
            address: None,
            error: Some(e),
        },
    }
}

fn services(state: &AppState) -> CmdResult<ServicesDto> {
    Ok(ServicesDto {
        esign: service_dto(state.esign.lock().map_err(err)?.status()),
        ctsign: service_dto(state.ctsign.lock().map_err(err)?.status()),
        api_signing: state.signing.api_signing_enabled.load(Ordering::SeqCst),
    })
}

#[tauri::command]
pub fn services_status(state: State<'_, AppState>) -> CmdResult<ServicesDto> {
    services(&state)
}

#[tauri::command]
pub fn set_service(
    state: State<'_, AppState>,
    name: String,
    running: bool,
) -> CmdResult<ServicesDto> {
    let settings = state.settings.lock().map_err(err)?.clone();
    match (name.as_str(), running) {
        ("esign", true) => {
            state.esign.lock().map_err(err)?.start(&settings.esign)?;
        }
        ("esign", false) => state.esign.lock().map_err(err)?.stop(),
        ("ctsign", true) => {
            state.ctsign.lock().map_err(err)?.start(&settings.ctsign)?;
        }
        ("ctsign", false) => state.ctsign.lock().map_err(err)?.stop(),
        _ => return Err(format!("Dịch vụ không hợp lệ: {name}")),
    }
    services(&state)
}

// ---- Signature templates and PDF preferences ---------------------------------

#[derive(Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Preferences {
    templates: Vec<SignatureTemplate>,
    default_template: usize,
    timestamp_enabled: bool,
    timestamp_url: String,
    reason: String,
    location: String,
    /// Start with Windows, minimised to the tray. On by default.
    pub launch_at_startup: bool,
    /// Set once the user has tapped the logo in About ten times.
    developer_unlocked: bool,
    /// Shows the developer-only pages (connection services). Needs `developer_unlocked`.
    developer_mode: bool,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            templates: vec![SignatureTemplate::default()],
            default_template: 0,
            timestamp_enabled: false,
            timestamp_url: String::new(),
            reason: String::new(),
            location: String::new(),
            launch_at_startup: true,
            developer_unlocked: false,
            developer_mode: false,
        }
    }
}

fn preferences_path(state: &AppState) -> PathBuf {
    state.settings_path.with_file_name("app-preferences.json")
}

/// Reads the saved preferences next to the settings file; defaults when missing or unreadable.
pub fn read_preferences(path: &Path) -> Preferences {
    let mut prefs: Preferences = std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    if prefs.templates.is_empty() {
        prefs.templates.push(SignatureTemplate::default());
    }
    prefs.default_template = prefs.default_template.min(prefs.templates.len() - 1);
    prefs
}

#[tauri::command]
pub fn get_preferences(state: State<'_, AppState>) -> Preferences {
    read_preferences(&preferences_path(&state))
}

#[tauri::command]
pub fn save_preferences(state: State<'_, AppState>, preferences: Preferences) -> CmdResult<()> {
    if preferences.timestamp_enabled
        && !["https://", "http://"]
            .iter()
            .any(|p| preferences.timestamp_url.starts_with(p))
    {
        return Err("Địa chỉ TSA phải bắt đầu bằng https:// hoặc http://".into());
    }
    crate::startup::set_launch_at_startup(preferences.launch_at_startup)
        .map_err(|e| format!("Không đổi được mục khởi động cùng Windows: {e}"))?;
    let path = preferences_path(&state);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(err)?;
    }
    std::fs::write(path, serde_json::to_vec_pretty(&preferences).map_err(err)?).map_err(err)
}

// ---- Activity history ------------------------------------------------------------

#[tauri::command]
pub fn activity_list() -> Vec<activity::Entry> {
    activity::entries()
}

#[tauri::command]
pub fn activity_clear() {
    activity::clear();
}

// ---- Self-test and test signing ----------------------------------------------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckDto {
    module: String,
    name: String,
    outcome: String,
    detail: String,
}

#[tauri::command]
pub async fn run_selftest(app: AppHandle, module: String) -> CmdResult<Vec<CheckDto>> {
    blocking(app, move |state| {
        if !["all", "esign", "ctsign"].contains(&module.as_str()) {
            return Err(format!("Mô-đun không hợp lệ: {module}"));
        }
        let settings = state.settings.lock().map_err(err)?.clone();
        let mut checks = Vec::new();
        if module == "all" || module == "esign" {
            let live = selftest::live_address(&state.esign.lock().map_err(err)?.status());
            checks.extend(selftest::esign(&settings.esign, live));
        }
        if module == "all" || module == "ctsign" {
            let live = selftest::live_address(&state.ctsign.lock().map_err(err)?.status());
            checks.extend(selftest::ctsign(&state.signing, live));
        }
        Ok(checks
            .into_iter()
            .map(|c| CheckDto {
                module: c.module.into(),
                name: c.name,
                outcome: match c.outcome {
                    selftest::Outcome::Pass => "pass",
                    selftest::Outcome::Fail => "fail",
                    selftest::Outcome::Skip => "skip",
                }
                .into(),
                detail: c.detail,
            })
            .collect())
    })
    .await
}

/// Test signing. Without `cert_id` the TEST ONLY sample certificate is used.
#[tauri::command]
pub async fn sample_sign(
    app: AppHandle,
    module: String,
    text: String,
    cert_id: Option<String>,
    pin: Option<String>,
) -> CmdResult<String> {
    blocking(app, move |state| {
        let data = text.into_bytes();
        let value = match (module.as_str(), cert_id) {
            ("esign", None) => selftest::esign_sample_sign(&data, "ONLINE_XML_CER_001")?,
            ("ctsign", None) => {
                let sample = selftest::ctsign_sample_state()?;
                let serial = sample
                    .certificates()
                    .map_err(err)?
                    .first()
                    .map(|c| c.serinumber.clone())
                    .unwrap_or_default();
                selftest::ctsign_sample_sign(&sample, &serial, &data)
            }
            ("esign", Some(serial)) => {
                let _identity_scope = state.signing.request_scope(&serial).map_err(err)?;
                let (der, _stages) = ensure_loaded(state, &serial, pin.as_deref())?;
                let request = serde_json::json!({
                    "CODE": "ONLINE_XML_CER_001", "BASE64_VALUE": STANDARD.encode(&data),
                    "SERIAL_NUMBER": "", "CHECK_CERT_SERIAL": "false", "CHECK_TIN": "false",
                    "TIN_VALID": "", "DATE_SIGNING": "", "TIMEZONE_SIGNING": "", "PIN_CODE": "",
                    "PKCS_11_LIBRARY_NAME_LIST": ""
                });
                state
                    .signing
                    .with_identity(&serial, |identity| {
                        digicore_signing::esign::legacy::sign_request(
                            &request,
                            &der,
                            true,
                            |payloads, alg| {
                                payloads
                                    .iter()
                                    .map(|p| {
                                        identity.sign(p, alg).map_err(|e| e.to_string().into())
                                    })
                                    .collect()
                            },
                        )
                        .map_err(|e| anyhow::anyhow!(e.to_string()))
                    })
                    .map_err(err)?
                    .ok_or("Chứng thư không còn khả dụng")?
            }
            ("ctsign", Some(serial)) => {
                let _identity_scope = state.signing.request_scope(&serial).map_err(err)?;
                let (_der, _stages) = ensure_loaded(state, &serial, pin.as_deref())?;
                selftest::ctsign_sample_sign(&state.signing, &serial, &data)
            }
            _ => return Err(format!("Mô-đun không hợp lệ: {module}")),
        };
        serde_json::to_string_pretty(&value).map_err(err)
    })
    .await
}

/// eSigner "Ký tệp offline": what can be done with the chosen file.
#[tauri::command]
pub fn offline_status(path: String) -> String {
    let p = Path::new(path.trim());
    if path.trim().is_empty() {
        return "Chọn tệp tờ khai XML, XLSX hoặc DOCX.".into();
    }
    if !p.is_file() {
        return "Tệp không tồn tại hoặc không đọc được.".into();
    }
    match p
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "xml" => "Đã chọn XML. Ký XMLDSig tờ khai chưa được triển khai.".into(),
        "xlsx" | "docx" => "Đã chọn OOXML. Ký gói OOXML chưa được triển khai.".into(),
        _ => "Định dạng này không thuộc cửa sổ ký tệp offline của eSigner.".into(),
    }
}

// ---- Token devices ------------------------------------------------------------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenDevice {
    label: String,
    manufacturer: String,
    model: String,
    serial: String,
    slot: u64,
    pin_locked: bool,
    pin_final_try: bool,
    pin_count_low: bool,
    certificates: Vec<CertDto>,
}

/// USB tokens from the last scan, each with the certificates it holds.
#[tauri::command]
pub fn token_devices(state: State<'_, AppState>) -> CmdResult<Vec<TokenDevice>> {
    let devices = state.token_devices.lock().map_err(err)?.clone();
    let tokens = state.tokens.lock().map_err(err)?.clone();
    let loaded = current_list(&state).certificates;
    let mut out = Vec::new();
    for d in devices {
        let module = d["module"].as_str().unwrap_or("").to_owned();
        let slot = d["slot"].as_u64().unwrap_or(0);
        let certificates = tokens
            .iter()
            .filter(|t| t.module.to_string_lossy() == module && t.slot == slot)
            .filter_map(|t| dto(&t.der, "token", true))
            .map(|mut c| {
                if let Some(l) = loaded.iter().find(|l| same_serial(&l.id, &c.id)) {
                    c.source = l.source.clone();
                    c.needs_pin = l.needs_pin;
                }
                c
            })
            .collect();
        let text = |k: &str| {
            d[k].as_str()
                .unwrap_or("")
                .trim_end_matches('\0')
                .trim()
                .to_owned()
        };
        out.push(TokenDevice {
            label: text("label"),
            manufacturer: text("manufacturer"),
            model: text("model"),
            serial: text("serial"),
            slot,
            pin_locked: d["user_pin_locked"].as_bool().unwrap_or(false),
            pin_final_try: d["user_pin_final_try"].as_bool().unwrap_or(false),
            pin_count_low: d["user_pin_count_low"].as_bool().unwrap_or(false),
            certificates,
        });
    }
    Ok(out)
}

/// Live provider and capability state for the desktop UI.
///
/// Discovery only: no authentication, no APDU and no signing. The
/// `DIGICORE_NATIVE_ONLY=1` feature flag switches to the diagnostic policy,
/// which reports `policyRefusal` instead of falling back to vendor middleware.
#[tauri::command]
pub async fn provider_status(app: AppHandle) -> CmdResult<registry::UnifiedStatus> {
    blocking(app, move |_state| {
        Ok(registry::unified_status(SelectionPolicy::from_env()))
    })
    .await
}

/// USB-embedded → DigiCore-bundled → Windows-installed middleware resolution.
///
/// The embedded path extracts and probes the token's own installer in an
/// isolated worker. `connected` is true only after certificate DER was actually
/// returned by that worker. No PIN or signature is involved.
#[tauri::command]
pub async fn middleware_status(
    app: AppHandle,
) -> CmdResult<Vec<digicore_signing::token::embedded::MiddlewareStatus>> {
    blocking(app, move |_state| {
        Ok(digicore_signing::token::embedded::middleware_status())
    })
    .await
}

/// "Tìm lại" for the USB-embedded middleware: scans the token again and reconnects
/// it, instead of returning the last result.
#[tauri::command]
pub async fn rescan_middleware(
    app: AppHandle,
) -> CmdResult<Vec<digicore_signing::token::embedded::MiddlewareStatus>> {
    blocking(app, move |_state| {
        Ok(digicore_signing::token::embedded::rescan_middleware())
    })
    .await
}

/// Tokens that show only a virtual CD-ROM or disk holding a setup package (no
/// PC/SC reader). It reads the token's volume but never extracts, runs or loads
/// anything.
#[tauri::command]
pub async fn readerless_tokens(app: AppHandle) -> CmdResult<Vec<String>> {
    blocking(app, move |_state| {
        Ok(digicore_signing::token::embedded::readerless_tokens())
    })
    .await
}

#[tauri::command]
pub async fn readerless_snapshots(app: AppHandle) -> CmdResult<Vec<digicore_signing::token::embedded::desktop::ReaderlessToken>> {
    blocking(app, move |_state| Ok(digicore_signing::token::embedded::readerless_snapshots())).await
}
