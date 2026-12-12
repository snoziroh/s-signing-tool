//! "Start with Windows": the per-user Run entry that launches the app at sign-in.
//! It starts minimised to the tray (see `AUTOSTART_ARG`).

/// Passed on the command line by the Run entry so the app stays hidden.
pub const AUTOSTART_ARG: &str = "--autostart";

#[cfg(windows)]
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const VALUE_NAME: &str = "Digicore Signing Tool";

/// Adds or removes the Run entry for the current user (no admin rights needed).
#[cfg(windows)]
pub fn set_launch_at_startup(enabled: bool) -> Result<(), String> {
    use winreg::{RegKey, enums::KEY_SET_VALUE, enums::HKEY_CURRENT_USER};
    // A dev build would register its target/debug exe; only release builds touch the Run entry.
    if cfg!(debug_assertions) {
        return Ok(());
    }
    let run = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(RUN_KEY, KEY_SET_VALUE)
        .map_err(|e| e.to_string())?;
    if enabled {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let command = format!("\"{}\" {AUTOSTART_ARG}", exe.display());
        run.set_value(VALUE_NAME, &command).map_err(|e| e.to_string())
    } else {
        match run.delete_value(VALUE_NAME) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

#[cfg(not(windows))]
pub fn set_launch_at_startup(_enabled: bool) -> Result<(), String> {
    Ok(())
}
