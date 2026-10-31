use digicore_signing::{
    cli_esign, config,
    ctsign::signing::SigningState,
    selftest::{self, Outcome},
    services::{CtsignService, EsignService},
    token::provider::registry::{self, SelectionPolicy},
};

const HELP: &str = "Digicore Signing Tool — ESIGN + CTSIGN trong một ứng dụng Rust.
Cách dùng:
  digicore-signing-tool serve [--esign] [--ctsign]
                                 Chạy dịch vụ không giao diện. Không có cờ: chạy
                                 các dịch vụ đang bật trong cấu hình
  digicore-signing-tool selftest             Tự kiểm tra cả hai mô-đun (mã thoát 1 nếu lỗi)
  digicore-signing-tool config               In đường dẫn và nội dung cấu hình
  digicore-signing-tool esign ...            Công cụ dòng lệnh ESIGN (xem `digicore-signing-tool esign --help`)
  digicore-signing-tool ctsign --headless    Chỉ chạy API CTSIGN (CTSIGN_PORT ghi đè cổng)
  digicore-signing-tool provider-status [--native-only]
                                 In trạng thái nhà cung cấp và khả năng của thiết bị.
                                 --native-only bật chẩn đoán chỉ native (không fallback).
  digicore-signing-tool middleware-status
                                 In chuỗi USB Embedded -> DigiCore Bundled -> Windows Installed.

Biến môi trường: DIGICORE_SIGNING_TOOL_CONFIG đặt đường dẫn tệp cấu hình.
                 DIGICORE_NATIVE_ONLY=1 bật chính sách chỉ native (không fallback).";

fn serve(args: &[String]) -> Result<(), String> {
    let path = config::default_path();
    let settings = config::Settings::load(&path)?;
    let (esign_on, ctsign_on) = if args.is_empty() {
        (settings.esign.enabled, settings.ctsign.enabled)
    } else {
        let mut flags = (false, false);
        for arg in args {
            match arg.as_str() {
                "--esign" => flags.0 = true,
                "--ctsign" => flags.1 = true,
                other => return Err(format!("Tùy chọn không hợp lệ: {other}")),
            }
        }
        flags
    };
    if !esign_on && !ctsign_on {
        return Err(format!(
            "Không có dịch vụ nào được bật. Dùng --esign/--ctsign hoặc bật trong {}",
            path.display()
        ));
    }
    let mut esign = EsignService::default();
    let mut ctsign = CtsignService::new(SigningState::default()).map_err(|e| e.to_string())?;
    if esign_on {
        let address = esign.start(&settings.esign)?;
        eprintln!("ESIGN WebSocket: ws://{address}/plugin/sign");
    }
    if ctsign_on {
        let address = ctsign.start(&settings.ctsign)?;
        eprintln!("CTSIGN API: http://{address} (chưa nạp khóa, ký hash bị tắt)");
    }
    eprintln!("Nhấn Ctrl+C để dừng.");
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?
        .block_on(tokio::signal::ctrl_c())
        .map_err(|e| e.to_string())?;
    esign.stop();
    ctsign.stop();
    Ok(())
}

fn run_selftest() -> Result<(), String> {
    let settings = config::Settings::load(&config::default_path())?;
    let mut checks = selftest::esign(&settings.esign, None);
    checks.extend(selftest::ctsign(&SigningState::default(), None));
    let mut failed = 0;
    for check in &checks {
        let mark = match check.outcome {
            Outcome::Pass => "PASS",
            Outcome::Fail => {
                failed += 1;
                "FAIL"
            }
            Outcome::Skip => "SKIP",
        };
        println!(
            "[{mark}] {:<6} {} — {}",
            check.module, check.name, check.detail
        );
    }
    if failed > 0 {
        Err(format!("{failed} kiểm tra thất bại"))
    } else {
        Ok(())
    }
}

fn ctsign_headless() -> Result<(), String> {
    let mut settings = config::Settings::load(&config::default_path())?.ctsign;
    if let Ok(port) = std::env::var("CTSIGN_PORT") {
        settings.port = port
            .parse()
            .ok()
            .filter(|p| *p != 0)
            .ok_or("CTSIGN_PORT phải là số cổng từ 1 đến 65535")?;
    }
    let mut service = CtsignService::new(SigningState::default()).map_err(|e| e.to_string())?;
    let address = service.start(&settings)?;
    eprintln!("CTSign development API: http://{address} (signing disabled)");
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?
        .block_on(tokio::signal::ctrl_c())
        .map_err(|e| e.to_string())?;
    service.stop();
    Ok(())
}

fn provider_status(native_only: bool) -> Result<(), String> {
    let policy = if native_only {
        SelectionPolicy::native_only()
    } else {
        SelectionPolicy::from_env()
    };
    let status = registry::unified_status(policy);
    println!(
        "{}",
        serde_json::to_string_pretty(&status).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("--help" | "-h" | "help") => {
            println!("{HELP}");
            Ok(())
        }
        Some("serve") => serve(&args[1..]),
        Some("selftest") => run_selftest(),
        Some("config") if args.len() == 1 => {
            let path = config::default_path();
            let settings = config::Settings::load(&path)?;
            println!("{}", path.display());
            println!(
                "{}",
                serde_json::to_string_pretty(&settings).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("esign") => cli_esign::run(&args[1..]).map_err(|e| e.to_string()),
        Some("middleware-status") if args.len() == 1 => {
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &digicore_signing::token::embedded::middleware_status()
                )
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("provider-status") => {
            let native_only = args[1..].iter().any(|arg| arg == "--native-only");
            let unknown: Vec<_> = args[1..]
                .iter()
                .filter(|arg| arg.as_str() != "--native-only")
                .collect();
            if !unknown.is_empty() {
                return Err(format!("Tùy chọn không hợp lệ: {}", unknown[0]));
            }
            provider_status(native_only)
        }
        // Spawned by token discovery (see esign::discovery::probe).
        Some("probe-token" | "probe-cert") => cli_esign::run(&args).map_err(|e| e.to_string()),
        Some("ctsign") if args.get(1).map(String::as_str) == Some("--headless") => {
            ctsign_headless()
        }
        _ => Err(format!("Tham số không hợp lệ\n{HELP}")),
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("digicore-signing-tool: {e}");
        std::process::exit(1);
    }
}
