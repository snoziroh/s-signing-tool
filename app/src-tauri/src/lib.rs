// Tauri shell around the `digicore_signing` signing core.
mod bridge;
mod commands;
mod stamp;
mod updater;
mod usb;

use digicore_signing::{
    config::{self, Settings},
    ctsign::signing::SigningState,
    services::{CtsignService, EsignService},
};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

/// One certificate found on a USB token via PKCS#11 (not logged in yet).
#[derive(Clone)]
pub struct TokenCert {
    pub module: PathBuf,
    pub slot: u64,
    pub key_id: Vec<u8>,
    pub der: Vec<u8>,
    pub stages: Option<Arc<Vec<digicore_signing::token::embedded::archive::PreparedExtraction>>>,
}

pub struct AppState {
    pub fixture_mode: bool,
    pub signing: SigningState,
    pub esign: Mutex<EsignService>,
    pub ctsign: Mutex<CtsignService>,
    pub settings: Mutex<Settings>,
    pub settings_path: PathBuf,
    pub tokens: Mutex<Vec<TokenCert>>,
    /// Token devices from the last PKCS#11 scan (label, maker, PIN state…).
    pub token_devices: Mutex<Vec<serde_json::Value>>,
    pub reader_status: Mutex<String>,
    pub initial_file: Mutex<Option<String>>,
}

pub fn run(initial_file: Option<String>) {
    let fixture_mode = cfg!(feature = "test-fixtures")
        && std::env::var("DIGICORE_TEST_FIXTURES").as_deref() == Ok("1");
    let settings_path = config::default_path();
    let settings = Settings::load(&settings_path).unwrap_or_default();
    digicore_signing::activity::open(settings_path.with_file_name("activity.jsonl"));
    // Browser signing requests are approved by the user in this window.
    let browser = Arc::new(bridge::BrowserSigning::default());
    let mut signing = if fixture_mode {
        digicore_signing::selftest::ctsign_sample_state().expect("synthetic fixture identity")
    } else {
        SigningState::default()
    };
    signing.api_approval = Some(browser.clone());
    if fixture_mode {
        // Isolated QA build still requires the real UI decision for each call.
        signing.api_signing_enabled.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    let ctsign = CtsignService::new(signing.clone()).expect("tokio runtime");
    let state = AppState {
        fixture_mode,
        signing,
        esign: Mutex::new(EsignService::with_backend(browser.clone())),
        ctsign: Mutex::new(ctsign),
        settings: Mutex::new(settings.clone()),
        settings_path,
        tokens: Mutex::new(Vec::new()),
        token_devices: Mutex::new(Vec::new()),
        reader_status: Mutex::new(String::new()),
        initial_file: Mutex::new(initial_file),
    };
    // Services the user enabled start with the app; failures surface in the UI.
    // ESIGN starts in setup, once its prompts have a window to show in.
    if settings.ctsign.enabled {
        let _ = state.ctsign.lock().unwrap().start(&settings.ctsign);
    }
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(state)
        .manage(usb::UsbState::default())
        .manage(browser.clone())
        .setup(move |app| {
            if !fixture_mode {
                usb::spawn(app.handle().clone());
            } else if let Some(window) = tauri::Manager::get_webview_window(app, "main") {
                let _ = window.set_title("Digicore Signing Tool — TEST FIXTURES ONLY");
            }
            browser.attach(app.handle().clone());
            if !fixture_mode {
                updater::spawn(app.handle().clone(), browser.clone());
            }
            if settings.esign.enabled {
                let state = tauri::Manager::state::<AppState>(app);
                let _ = state.esign.lock().unwrap().start(&settings.esign);
            }
            // Token PIN dialogs (Windows store keys) open in front of our window.
            #[cfg(windows)]
            if let Some(hwnd) =
                tauri::Manager::get_webview_window(app, "main").and_then(|w| w.hwnd().ok())
            {
                digicore_signing::certstore::set_owner_window(hwnd.0 as isize);
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::app_info,
            commands::take_initial_file,
            commands::list_certificates,
            commands::import_certificate,
            commands::read_file,
            commands::default_output,
            commands::sign_pdf,
            commands::verify_pdf,
            commands::get_settings,
            commands::save_settings,
            commands::services_status,
            commands::set_service,
            commands::set_api_signing,
            commands::get_preferences,
            commands::save_preferences,
            commands::run_selftest,
            commands::sample_sign,
            commands::offline_status,
            commands::activity_list,
            commands::activity_clear,
            commands::token_devices,
            commands::provider_status,
            commands::middleware_status,
            commands::rescan_middleware,
            commands::readerless_tokens,
            commands::readerless_snapshots,
            bridge::esign_answer,
            bridge::esign_pending,
            usb::token_status,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Digicore Signing Tool");
}

