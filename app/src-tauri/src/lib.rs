// Tauri shell around the `digicore_signing` signing core.
mod bridge;
mod commands;
mod saved;
mod stamp;
mod startup;
mod updater;
mod usb;

use digicore_signing::{
    config::{self, Settings},
    ctsign::signing::SigningState,
    services::{CtsignService, EsignService},
};
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering as AtomicOrdering},
    },
};
use tauri::{AppHandle, Manager};

/// True once the tray icon exists; closing the window only hides it when there is a way back.
static TRAY_READY: AtomicBool = AtomicBool::new(false);

/// One certificate found on a USB token via PKCS#11 (not logged in yet).
#[derive(Clone)]
pub struct TokenCert {
    pub module: PathBuf,
    pub slot: u64,
    pub key_id: Vec<u8>,
    pub der: Vec<u8>,
    /// The token it was read from (label, maker, model, serial).
    pub token: saved::TokenRef,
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
    /// Certificates read from USB tokens before, kept between runs.
    pub saved: Mutex<saved::SavedStore>,
    /// True once a token scan has finished at least once in this run.
    pub scanned: AtomicBool,
    /// Token devices from the last PKCS#11 scan (label, maker, PIN state…).
    pub token_devices: Mutex<Vec<serde_json::Value>>,
    pub reader_status: Mutex<String>,
    pub initial_file: Mutex<Option<String>>,
}

/// Brings the main window to the front (from the tray, or when a PDF is opened).
pub fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// Notification-area icon: left click opens the window; the menu has "Thoát" (quit).
fn build_tray(app: &AppHandle) {
    use tauri::menu::{Menu, MenuItem};
    use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
    let result = (|| -> tauri::Result<()> {
        let open = MenuItem::with_id(app, "open", "Mở Digicore Signing Tool", true, None::<&str>)?;
        let quit = MenuItem::with_id(app, "quit", "Thoát", true, None::<&str>)?;
        let menu = Menu::with_items(app, &[&open, &quit])?;
        let mut builder = TrayIconBuilder::with_id("main")
            .tooltip("Digicore Signing Tool")
            .menu(&menu)
            .show_menu_on_left_click(false)
            .on_menu_event(|app, event| match event.id.as_ref() {
                "open" => show_main_window(app),
                "quit" => app.exit(0),
                _ => {}
            })
            .on_tray_icon_event(|tray, event| {
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = event
                {
                    show_main_window(tray.app_handle());
                }
            });
        if let Some(icon) = app.default_window_icon() {
            builder = builder.icon(icon.clone());
        }
        builder.build(app)?;
        Ok(())
    })();
    match result {
        Ok(()) => TRAY_READY.store(true, AtomicOrdering::SeqCst),
        Err(e) => eprintln!("tray icon unavailable: {e}"),
    }
}

pub fn run(initial_file: Option<String>) {
    let fixture_mode = cfg!(feature = "test-fixtures")
        && std::env::var("DIGICORE_TEST_FIXTURES").as_deref() == Ok("1");
    let settings_path = config::default_path();
    let settings = Settings::load(&settings_path).unwrap_or_default();
    let prefs = commands::read_preferences(&settings_path.with_file_name("app-preferences.json"));
    // Keep the Run entry in step with the saved choice (on by default for new installs).
    if let Err(e) = startup::set_launch_at_startup(prefs.launch_at_startup) {
        eprintln!("startup entry: {e}");
    }
    let autostarted = std::env::args().any(|a| a == startup::AUTOSTART_ARG);
    let show_at_launch = !autostarted || initial_file.is_some();
    digicore_signing::activity::open(settings_path.with_file_name("activity.jsonl"));
    // Browser signing requests are approved by the user in this window.
    let browser = Arc::new(bridge::BrowserSigning::default());
    let mut signing = if fixture_mode {
        digicore_signing::selftest::ctsign_sample_state().expect("synthetic fixture identity")
    } else {
        SigningState::default()
    };
    signing.api_approval = Some(browser.clone());
    // Web signing (SignHash/signpdf) is always available while the desktop app runs;
    // each request is still approved by the user in this window, so no global switch.
    signing.api_signing_enabled.store(true, std::sync::atomic::Ordering::SeqCst);
    let saved_path = settings_path.with_file_name("read-certificates.json");
    let ctsign = CtsignService::new(signing.clone()).expect("tokio runtime");
    let state = AppState {
        fixture_mode,
        signing,
        esign: Mutex::new(EsignService::with_backend(browser.clone())),
        ctsign: Mutex::new(ctsign),
        settings: Mutex::new(settings.clone()),
        settings_path,
        tokens: Mutex::new(Vec::new()),
        saved: Mutex::new(saved::SavedStore::load(saved_path)),
        scanned: AtomicBool::new(false),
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
        .on_window_event(|window, event| {
            // Closing the window keeps the app running in the tray; "Thoát" in the tray menu quits.
            if let tauri::WindowEvent::CloseRequested { api, .. } = event
                && window.label() == "main"
                && TRAY_READY.load(AtomicOrdering::SeqCst)
            {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .manage(usb::UsbState::default())
        .manage(browser.clone())
        .setup(move |app| {
            // The window starts hidden (tauri.conf.json). Show it unless started at sign-in.
            if show_at_launch {
                show_main_window(app.handle());
            }
            build_tray(app.handle());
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
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::app_info,
            commands::take_initial_file,
            commands::list_certificates,
            commands::forget_certificate,
            commands::read_file,
            commands::default_output,
            commands::sign_pdf,
            commands::verify_pdf,
            commands::get_settings,
            commands::save_settings,
            commands::services_status,
            commands::set_service,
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

