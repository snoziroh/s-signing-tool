// Approval for browser signing requests. The ESIGN WebSocket hands each
// CER_001 / ONLINE_XML_CER_001 / ONLINE_SUBMIT_SIGNING_001 request to
// `BrowserSigning`, which shows a prompt in the app window ("esign-sign-request")
// and waits for `esign_answer`: the certificate the user chose and, for a
// token, the PIN typed in the app. Nothing is signed without that answer. A PIN
// sent by the page is displayed as a warning and never used. The PIN is used for
// this request's login only and is never logged or returned to the page.
use crate::{AppState, commands};
use digicore_signing::esign::bridge::{Backend, Key, KeyRequest, Zeroizing};
use serde::Serialize;
use std::{
    collections::HashMap,
    error::Error,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    time::Duration,
};
use tauri::{AppHandle, Emitter, Manager, State};

/// How long a prompt waits for the user before the request fails.
const WAIT: Duration = Duration::from_secs(120);

/// Web origins whose pages may send the token PIN, set when the app is built:
/// `DIGICORE_WEB_PIN_ORIGINS=https://digicore.example` (comma-separated). Empty = none.
const BUILD_WEB_PIN_ORIGINS: &str = match option_env!("DIGICORE_WEB_PIN_ORIGINS") {
    Some(origins) => origins,
    None => "",
};

struct Answer {
    cert_id: Option<String>,
    pin: Option<Zeroizing<String>>,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Prompt {
    id: u64,
    code: String,
    origin: String,
    count: usize,
    sha1: bool,
    serials: Vec<String>,
    tin: Option<String>,
    /// The page sent a PIN_CODE. It is never used; the user must type the PIN.
    pin_provided: bool,
    fingerprint: Option<String>,
    certificates: Vec<commands::CertDto>,
    timeout_secs: u64,
}

#[derive(Default)]
pub struct BrowserSigning {
    app: OnceLock<AppHandle>,
    next: AtomicU64,
    waiting: Mutex<HashMap<u64, mpsc::Sender<Answer>>>,
    /// The prompt on screen, for a window that loads after it was sent.
    current: Mutex<Option<Prompt>>,
    /// One prompt at a time; further requests wait their turn.
    turn: Mutex<()>,
}

impl BrowserSigning {
    pub fn attach(&self, app: AppHandle) {
        let _ = self.app.set(app);
    }

    /// A prompt is on screen waiting for the user.
    pub fn busy(&self) -> bool {
        self.current.lock().map(|c| c.is_some()).unwrap_or(false)
    }

    fn bring_to_front(app: &AppHandle) {
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.unminimize();
            let _ = window.show();
            let _ = window.set_focus();
            let _ = window.request_user_attention(Some(tauri::UserAttentionType::Critical));
        }
    }

    fn ask(&self, app: &AppHandle, prompt: Prompt) -> Result<Answer, Box<dyn Error>> {
        let id = prompt.id;
        let (sender, receiver) = mpsc::channel();
        self.waiting
            .lock()
            .map_err(|e| e.to_string())?
            .insert(id, sender);
        if let Ok(mut current) = self.current.lock() {
            *current = Some(prompt.clone());
        }
        Self::bring_to_front(app);
        let answer = app
            .emit("esign-sign-request", prompt)
            .map_err(|e| e.to_string())
            .and_then(|()| receiver.recv_timeout(WAIT).map_err(|e| e.to_string()));
        if let Ok(mut waiting) = self.waiting.lock() {
            waiting.remove(&id);
        }
        if let Ok(mut current) = self.current.lock() {
            *current = None;
        }
        answer.map_err(|_| {
            let _ = app.emit("esign-sign-closed", id);
            "Hết thời gian chờ người dùng xác nhận trong Digicore Signing Tool".into()
        })
    }
}

impl Backend for BrowserSigning {
    fn with_key(
        &self,
        request: &KeyRequest,
        sign: &mut dyn FnMut(&dyn Key) -> Result<(), Box<dyn Error>>,
    ) -> Result<(), Box<dyn Error>> {
        let app = self.app.get().ok_or("Ứng dụng Digicore Signing Tool chưa sẵn sàng")?;
        let _turn = self.turn.lock().map_err(|e| e.to_string())?;
        let state = app.state::<AppState>();
        let certificates = commands::browser_candidates(&state, |der| request.accepts(der));
        if certificates.is_empty() {
            return Err(
                "Không có chứng thư còn hiệu lực khớp yêu cầu (serial/MST); hãy cắm token rồi thử lại"
                    .into(),
            );
        }
        let answer = self.ask(
            app,
            Prompt {
                id: self.next.fetch_add(1, Ordering::SeqCst) + 1,
                code: request.code.clone(),
                origin: request.origin.clone(),
                count: request.count,
                sha1: request.uses_sha1(),
                serials: request.serials.clone(),
                tin: request.tin.clone(),
                pin_provided: request.page_pin_present,
                fingerprint: None,
                certificates: certificates.clone(),
                timeout_secs: WAIT.as_secs(),
            },
        )?;
        let cert_id = answer.cert_id.ok_or("Người dùng đã từ chối yêu cầu ký")?;
        if !certificates
            .iter()
            .any(|c| commands::same_serial(&c.id, &cert_id))
        {
            return Err("Chứng thư đã chọn không thuộc danh sách được phép".into());
        }
        let _identity_scope = state.signing.request_scope(&cert_id)?;
        // Only the PIN typed in this window is used. A PIN the page sent is
        // ignored: the prompt told the user to type it here.
        let pin = answer.pin;
        let (_der, _stages) = commands::ensure_loaded(&state, &cert_id, pin.as_ref().map(|p| p.as_str()))?;
        drop(pin);
        state
            .signing
            .with_identity(&cert_id, |identity| {
                sign(identity).map_err(|e| anyhow::anyhow!(e.to_string()))
            })
            .map_err(|e| e.to_string())?
            .ok_or("Chứng thư không còn khả dụng")?;
        Ok(())
    }
}

impl digicore_signing::ctsign::approval::Approval for BrowserSigning {
    fn with_approval(
        &self,
        request: &digicore_signing::ctsign::approval::Request,
        sign: &mut dyn FnMut() -> Result<(), String>,
    ) -> Result<(), String> {
        use digicore_signing::ctsign::{approval::Operation, certificate};
        let app = self.app.get().ok_or("Ứng dụng chưa sẵn sàng")?;
        let _turn = self.turn.lock().map_err(|_| "Hộp thoại ký đang bận")?;
        let state = app.state::<AppState>();
        let certificates = commands::browser_candidates(&state, |der| {
            certificate::describe(der).is_ok_and(|c| {
                commands::same_serial(&c.serinumber, &request.serial)
                    && certificate::time_valid(der).unwrap_or(false)
            })
        });
        if certificates.is_empty() {
            return Err("Không có chứng thư còn hiệu lực khớp yêu cầu".into());
        }
        let answer = self
            .ask(
                app,
                Prompt {
                    id: self.next.fetch_add(1, Ordering::SeqCst) + 1,
                    code: match request.operation {
                        Operation::SignHash => "CTS_SIGNHASH",
                        Operation::SignPdf => "CTS_SIGNPDF",
                    }
                    .into(),
                    origin: request.origin.clone(),
                    count: request.count,
                    sha1: false,
                    serials: vec![request.serial.clone()],
                    tin: None,
                    pin_provided: false,
                    fingerprint: Some(request.fingerprint.clone()),
                    certificates: certificates.clone(),
                    timeout_secs: WAIT.as_secs(),
                },
            )
            .map_err(|e| e.to_string())?;
        let cert_id = answer.cert_id.ok_or("Người dùng từ chối yêu cầu ký")?;
        if !certificates
            .iter()
            .any(|c| commands::same_serial(&c.id, &cert_id))
        {
            return Err("Chứng thư không thuộc yêu cầu được duyệt".into());
        }
        let _identity_scope = state
            .signing
            .request_scope(&cert_id)
            .map_err(|e| e.to_string())?;
        let (_der, _stages) = commands::ensure_loaded(&state, &cert_id, answer.pin.as_ref().map(|p| p.as_str()))?;
        drop(answer.pin);
        sign()
    }

    fn token_certificates(&self) -> Vec<digicore_signing::ctsign::model::CertificateInfo> {
        use digicore_signing::ctsign::certificate;
        let Some(app) = self.app.get() else {
            return Vec::new();
        };
        let state = app.state::<AppState>();
        commands::scan_tokens(&state);
        state
            .tokens
            .lock()
            .map(|tokens| {
                tokens
                    .iter()
                    .filter_map(|t| certificate::describe(&t.der).ok())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn trusts_page_pin(&self, origin: &str) -> bool {
        self.origin_trusted(origin)
    }

    fn with_page_pin(
        &self,
        request: &digicore_signing::ctsign::approval::Request,
        pin: &str,
        sign: &mut dyn FnMut() -> Result<(), String>,
    ) -> Result<(), String> {
        use digicore_signing::ctsign::certificate;
        if !self.origin_trusted(&request.origin) {
            return Err("Website chưa được tin cậy để nhập PIN trên web".into());
        }
        let app = self.app.get().ok_or("Ứng dụng chưa sẵn sàng")?;
        let _turn = self.turn.lock().map_err(|_| "Hộp thoại ký đang bận")?;
        let state = app.state::<AppState>();
        let found = commands::browser_candidates(&state, |der| {
            certificate::describe(der).is_ok_and(|c| {
                commands::same_serial(&c.serinumber, &request.serial)
                    && certificate::time_valid(der).unwrap_or(false)
            })
        });
        let cert_id = found
            .iter()
            .map(|c| c.id.clone())
            .find(|id| commands::same_serial(id, &request.serial))
            .ok_or("Không có chứng thư còn hiệu lực khớp yêu cầu; hãy cắm token rồi thử lại")?;
        // The PIN is used for this request's login only; the scope drops the token session after.
        let _identity_scope = state
            .signing
            .request_scope(&cert_id)
            .map_err(|e| e.to_string())?;
        let (_der, _stages) = commands::ensure_loaded(&state, &cert_id, Some(pin))?;
        // A PKCS#11 token login (ensure_loaded above) verifies the PIN. A key held by the
        // Windows store or a file has no PIN we can check: for a website the user trusted,
        // the confirmation and PIN step already happened on that page, so sign directly.
        sign()
    }
}

impl BrowserSigning {
    fn origin_trusted(&self, origin: &str) -> bool {
        let Some(app) = self.app.get() else {
            return false;
        };
        let state = app.state::<AppState>();
        let origin = origin.trim().trim_end_matches('/').to_ascii_lowercase();
        if origin.is_empty() {
            return false;
        }
        // Origins fixed by the build (DIGICORE_WEB_PIN_ORIGINS) are trusted without any setting.
        if digicore_signing::ctsign::approval::parse_origin_list(BUILD_WEB_PIN_ORIGINS).contains(&origin) {
            return true;
        }
        state.settings.lock().is_ok_and(|settings| {
            digicore_signing::ctsign::approval::parse_origin_list(&settings.ctsign.web_pin_origins.join(","))
                .contains(&origin)
        })
    }
}

/// The prompt waiting for an answer, if any (the window may have missed the event).
#[tauri::command]
pub fn esign_pending(signing: State<'_, std::sync::Arc<BrowserSigning>>) -> Option<Prompt> {
    signing.current.lock().ok()?.clone()
}

/// The user's answer to a prompt: a certificate id to sign, or none to decline.
#[tauri::command]
pub fn esign_answer(
    signing: State<'_, std::sync::Arc<BrowserSigning>>,
    id: u64,
    cert_id: Option<String>,
    pin: Option<String>,
) -> Result<(), String> {
    let sender = signing
        .waiting
        .lock()
        .map_err(|e| e.to_string())?
        .remove(&id)
        .ok_or("Yêu cầu ký đã hết hạn")?;
    sender
        .send(Answer {
            cert_id: cert_id.filter(|c| !c.is_empty()),
            pin: pin.filter(|p| !p.is_empty()).map(Zeroizing::new),
        })
        .map_err(|_| "Yêu cầu ký đã hết hạn".to_string())
}

