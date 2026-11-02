# M7-R1 gate decision — USB-embedded PKCS#11 vertical slice

Date: 2026-10-30. Branch `feature/native-token-engine`. Hardware: Feitian
FT ePass2003Auto, PC/SC reader `FT ePass2003Auto 0`, associated virtual CD-ROM
`E:` (not treated as a permanent property), PnP container
`{33ccd155-8fd8-11f1-b6a1-ea6538acad07}`.

## Outcome

The reference path now runs end to end:

```text
PC/SC reader
→ verified PnP container / USBSTOR volume / drive letter
→ FPT NSIS installer discovered on the associated volume
→ pinned hash + Authenticode + signer verified
→ NSIS payload extracted with duplicate-file preservation
→ x64 fptca_v4.dll selected by exact hash and architecture
→ isolated worker C_GetFunctionList / C_Initialize
→ slot 1 token FPT-CA Token serial 54042407232022
→ 2 X.509 DER certificates, fingerprints matching the vendor baseline
```

No PIN, login, signature or installer execution occurred.

The same contract was exercised for the x86 payload: a dedicated 32-bit worker
(`src/token/worker`, target `i686-pc-windows-msvc`) loaded the extracted x86
`fptca_v4.dll` (SHA-256 `0564AC3C…CED99`), initialized and finalized PKCS#11,
and returned the same 2 certificates and baseline fingerprints. The evidence is
validated by the same public `verify_worker_evidence` contract used by the
production resolver; the production architecture gate itself is unchanged.

## Gates

| Gate | Status | Evidence |
|---|---|---|
| R1-A Reader-to-volume association | **PASS** | `topology::discover()` returned reader devnode `USB\VID_096E&PID_080A&MI_01\7&E64BD34&0&0001`, container `{33ccd155-…acad07}`, storage `USBSTOR\CdRom&Ven_FT&Prod_ePass2003Auto&Rev_1.00\8&3aa27e60&0`, drive `E:\`. The drive was attached only after the volume interface's `IOCTL_STORAGE_GET_DEVICE_NUMBER` matched `E:`. Wrong/ambiguous container cases are unit-tested; see M7R1_DEVICE_VOLUME_ASSOCIATION.md. |
| R1-B Installer automatically discovered | **PASS** | The resolver scanned only the verified volume root and found `E:\fptca_v4_installer.exe`, size 1,934,664, SHA-256 `9BA07368BFE8E0AB5990A4E262CEF3028989F68C66C4A316717DFB8B79A2ED55`, NSIS marker present. |
| R1-C NSIS extraction and DLL variants | **PASS** | 43 archive entries; 5 `fptca*` DLL candidates; x86 and x64 variants, duplicate archive names preserved, identical payloads detected. The app-local 7-Zip 26.05 extractor is now vendored (`7z.exe` SHA-256 `94205cfc…d962e`) and the packaging script verifies its hash/licence before shipping it to `resources/7-Zip/`. See M7R1_FPT_NSIS_EXTRACTION.md. |
| R1-D Trust and integrity policy | **PASS** | Exact installer SHA-256/size, Authenticode `Valid`, signer CN `MOBILE-ID TECHNOLOGIES AND SERVICES JOINT STOCK COMPANY`, and an explicit allow-list of the two reference PKCS#11 payload hashes. No "any signed DLL" rule. See M7R1_WORKER_SECURITY.md. |
| R1-E Extracted DLL loads in isolated worker | **PASS** | `digicore-token-worker.exe` loaded a dedicated module directory and reported the absolute path, SHA-256 before/after, PE x64, `C_GetFunctionList`, `C_Initialize`, `C_Finalize`. Tests cover hash mismatch, non-PKCS#11 export, timeout, crash and removal. |
| R1-F Real FPT slot enumeration | **PASS** | Worker evidence: slot 1 present, label `FPT-CA Token`, manufacturer `FPT Certification Authority`, model `FPT-CA Token`, serial `54042407232022`, login required, PIN not locked. |
| R1-G Two DER certificates and baseline fingerprints | **PASS** | Worker returned 2 certificate DER objects: `5d7418b7a512bd36b8da784a616518b49bac5eaf6650e28dd97f95a4c31484dd` and `af8250d616226461336375daeee2909fa79880a1992e30db6c6a89c16d575f08`. Both match the fingerprints previously observed through the FPT vendor middleware. The baseline copy used for comparison (`pkcs11.stale-from-compatibility-build/fptca_v4.dll`) is byte-identical to the extracted x64 payload; this proves the USB path reproduces the vendor result, but it is not an independent implementation. |
| R1-H Desktop UI uses embedded provider | **PASS (runtime visual check pending)** | Added Tauri command `middleware_status`, React `MiddlewarePanel`, `useMiddlewareStatus`, and source labels `USB Embedded`, `DigiCore Bundled`, `Windows Installed`. `middleware-status` CLI returned `sourceLabel=USB Embedded`, `connected=true`. Tauri `cargo check` and release build pass; frontend `tsc`, tests and Vite build pass; the release app launches with a responding window. A screenshot of the running desktop window was not captured. |
| R1-I Strict fallback order | **PASS** | With `DIGICORE_DISABLE_USB_EMBEDDED=1`, a bundled copy produced `DigiCore Bundled`; without a bundled root, an installed copy produced `Windows Installed`. Pure order test and live runs are recorded in M7R1_RESOLVER_INTEGRATION.md. |
| R1-J Regression and security tests | **PASS** | Rust: 111 library + 61 integration + 7 embedded = **179 passed, 3 ignored, 0 failed** (plus example targets with 0 tests). Frontend: 6 passed. Tauri: `cargo check` and release build passed. See M7R1_WORKER_SECURITY.md and M7R1_PKCS11_HARDWARE_PROOF.md. |

## Blockers and limitations (not gate failures)

1. **Persistence/redistribution:** persistent cache is disabled by policy.
   Extraction is temporary and the staging directory is deleted after the
   worker evidence. The right to store or redistribute the FPT payload has not
   been established. No extracted FPT DLL is copied into Git or a
   redistributable installer.
2. **UI visual acceptance:** the Tauri command, React flow and build pass, but
   the screenshot/interactive session must still be captured.
3. **Independent baseline:** the vendor baseline copy used for fingerprint
   comparison is byte-identical to the extracted payload. A genuinely
   independent baseline (installed FPT middleware on a clean VM) remains a
   verification task, not an implementation gap.
4. **Multi-device hardware:** one reader/one virtual drive was available. The
   ambiguous/multiple-container logic is unit-tested; multi-reader hardware
   acceptance remains untested.
5. **Legacy signing:** installed/bundled middleware still has an in-process
   signing path. Migrating it to the worker requires PIN/signing authorization
   and validated signing tests, neither of which is part of R1.
6. **Legal:** local extraction for controlled investigation is the only
   supported right now. Persistent caching and redistribution are separate
   rights and are not authorized by this work.

## M7 gate impact

The original M7 table said all 12 gates were BLOCKED. After R1:

| Old gate | New status | Note |
|---|---|---|
| M7-A | **PASS** | verified PnP container/volume association, live |
| M7-B | **PASS** | automatic scan of the verified volume |
| M7-C | **PASS** | NSIS extraction, duplicates, architecture, hash, imports |
| M7-D | **PASS** | pinned installer + Authenticode + signer + DLL allow-list |
| M7-E | **PARTIAL** | embedded path is worker-only; legacy vendor signing still has an in-process fallback for installed/bundled modules, explicitly gated for embedded paths |
| M7-F | **PASS** | USB Embedded → DigiCore Bundled → Windows Installed, live and unit-tested |
| M7-G | **PARTIAL** | cache implementation and integrity tests exist; persistent cache disabled by policy (temporary lifecycle is the supported mode) |
| M7-H | **PASS (visual pending)** | Tauri command and UI integrated and built |
| M7-I | **PASS** | two DER certificates from the extracted DLL, baseline fingerprints match |
| M7-J | **PARTIAL** | hardware path exercised on the reference device; no clean Windows VM packaging run |
| M7-K | **PASS** | milestone regression/security suites pass; packaged extractor remains a deployment blocker |
| M7-L | **NOT ATTEMPTED** | no PIN, login or signing authorized |

No gate above is marked PASS only because a contract or mock exists; every
hardware claim cites worker output or a live command result.
