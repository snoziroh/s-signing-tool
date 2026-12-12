//! USB token discovery through the token's own storage, and the USB-embedded
//! PKCS#11 middleware path.
//!
//! A token is found by its PC/SC reader or, when it has no reader yet, by a
//! mounted USB CD-ROM or disk that carries a setup package. The vendor, CA and
//! version never decide this. Detection only reads: the setup packages are
//! listed by `setup` and never run. Extracting and loading a package stays
//! runs through pinned profiles or the general setup scanner. Middleware is
//! loaded in a worker process; a worker is not a security sandbox.
pub mod archive;
pub mod cache;
pub mod desktop;
pub mod msi;
pub mod resolver;
pub mod setup;
pub mod topology;
pub mod trust;
pub mod unpinned;
pub mod worker;

pub use desktop::{
    MiddlewareStatus, readerless_snapshots, readerless_tokens, rescan as rescan_middleware,
    status as middleware_status,
};
pub use resolver::{Resolution, ResolveOptions, resolve, scan_installer};
pub use setup::{SetupInventory, SetupPackage};
pub use topology::{TopologyReport, discover as discover_topology};

/// A host DLL is a fallback only if no verified token volume contains setup software.
pub fn should_scan_host(has_usb_setup: bool) -> bool {
    !has_usb_setup
}

/// True for paths this module controls (extraction staging or the user cache).
/// The legacy in-process signing path must refuse these paths.
pub fn is_embedded_path(path: &std::path::Path) -> bool {
    let text = path.to_string_lossy().to_ascii_lowercase();
    text.contains("\\digicore-mw-")
        || text.contains("\\digicore-token-worker-")
        || text.contains("\\digicore\\middleware-cache\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usb_setup_prevents_host_middleware_fallback() {
        assert!(!should_scan_host(true));
        assert!(should_scan_host(false));
    }

    #[test]
    fn embedded_paths_are_recognised_by_their_windows_folders() {
        for path in [
            r"C:\Users\a\AppData\Local\Temp\digicore-mw-1-2\fptca_v4.dll",
            r"C:\Users\a\AppData\Local\Temp\Digicore-Token-Worker-7\x.dll",
            r"C:\ProgramData\Digicore\Middleware-Cache\fpt\x.dll",
        ] {
            assert!(is_embedded_path(std::path::Path::new(path)), "{path}");
        }
        assert!(!is_embedded_path(std::path::Path::new(
            r"C:\Windows\System32\eps2003csp11.dll"
        )));
    }

    // The embedded middleware is unpacked under Windows temp folders only.
    #[cfg(windows)]
    #[test]
    fn embedded_paths_are_refused_by_the_shared_context() {
        let directory = std::env::temp_dir().join(format!(
            "digicore-mw-guard-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let module = directory.join("fptca_v4.dll");
        std::fs::write(&module, b"not a real DLL").unwrap();
        assert!(is_embedded_path(&module));
        let error = crate::token::context(&module).unwrap_err().to_string();
        assert!(error.contains("isolated worker"), "{error}");
        std::fs::remove_file(&module).unwrap();
        std::fs::remove_dir(&directory).unwrap();
    }
}
