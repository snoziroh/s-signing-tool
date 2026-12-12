//! Only one tray copy runs. A second plain launch (desktop icon, Start menu) raises the
//! running window and exits. A launch with a PDF argument keeps its own window, so
//! "Open with" still works.

#[cfg(windows)]
pub fn claim(opening_file: bool) -> bool {
    use windows_sys::Win32::{
        Foundation::{ERROR_ALREADY_EXISTS, GetLastError},
        System::Threading::CreateMutexW,
        UI::WindowsAndMessaging::{FindWindowW, SW_RESTORE, SetForegroundWindow, ShowWindow},
    };
    if opening_file {
        return true;
    }
    let name: Vec<u16> = "Local\\vn.digicore.signingtool.single-instance\0".encode_utf16().collect();
    // The handle is intentionally kept open for the life of the process.
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if handle.is_null() {
        return true;
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        let title: Vec<u16> = "Digicore Signing Tool\0".encode_utf16().collect();
        let hwnd = unsafe { FindWindowW(std::ptr::null(), title.as_ptr()) };
        if !hwnd.is_null() {
            unsafe {
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            }
        }
        return false;
    }
    true
}

#[cfg(not(windows))]
pub fn claim(_opening_file: bool) -> bool {
    true
}
