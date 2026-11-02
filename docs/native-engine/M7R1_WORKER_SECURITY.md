# M7-R1 — worker trust boundary

Status: **embedded path is worker-only**. Legacy in-process paths for
installed/bundled middleware remain and are reported, not hidden.

## Audit of PKCS#11 loading paths

| Path | Process | Finding | R1 action |
|---|---|---|---|
| `token::context::context` | application | loaded any discovered module in-process | **refuses** every `embedded::is_embedded_path` path |
| `token::context::dedicated` | removed | unused duplicate context helper | removed |
| `ctsign::signing::open_token` | application | used the worker for x86 modules, then fell back to an in-process context for x64 | uses the x64 worker when packaged; **refuses in-process fallback for embedded paths** |
| `ctsign::signing::load_token` | application | enumerates a module in-process | remains for installed/bundled compatibility; not used by the embedded path |
| `provider::vendor::VendorSession` | application | opens a context in-process | `VendorPkcs11Provider::context` refuses embedded paths; installed/bundled path remains legacy |
| `provider::vendor::associate_key` / `is_present` | application | `pkcs11::open` in-process | same guard; legacy only |
| `discovery::probe` | child process | x86 used the worker; x64 spawned `current_exe` with no packaged worker | `WorkerClient::for_module` now finds `digicore-token-worker.exe` for x64; if no worker is packaged it returns an error instead of loading in the desktop process |
| `embedded::resolver` | application | new path | never calls `Pkcs11::new`; only `WorkerClient::evidence` |
| `embedded::worker` | child process | new path | the only place an extracted DLL is loaded |

The compatibility package stages both worker binaries under
`resources/token-worker/`: `digicore-token-worker.exe` (x64) and
`digicore-signing-tool-token-x86.exe` (x86). Both advertise
`probe-evidence` in their `version` response. The x86 worker is the separate
`src/token/worker` crate built for `i686-pc-windows-msvc`; it shares
`embedded/worker.rs`, so there is one evidence implementation.

`vendor.available()` still means "modules were discovered". Device selection
now uses `VendorPkcs11Provider::verified_usable()`, which requires a worker
probe that returned at least one certificate. `provider-status` reports
`available: false` when only unrelated DLLs were discovered.

## Evidence contract

`src/token/worker_protocol.rs` defines `WorkerEvidence`; the worker returns:

* protocol version and worker architecture;
* absolute loaded module path;
* SHA-256 before load and after load;
* PE architecture and machine;
* `function_list_loaded` (C_GetFunctionList), `initialized` (C_Initialize),
  `finalized` (C_Finalize);
* slot list, token identity, certificate DER + fingerprints;
* elapsed time and an error string.

The parent (`embedded::resolver::validate_evidence`) rejects the result unless:

* the reported path canonicalizes to the exact staged module path;
* both hashes equal the selected hash;
* the function list loaded and `C_Initialize` succeeded;
* `C_Finalize` completed;
* no worker error was reported;
* at least one certificate was returned;
* each certificate's DER parses and its recomputed fingerprint equals the
  worker's fingerprint;
* the fingerprint set equals the recorded vendor baseline when one is supplied.

The old `middleware::ProbeEvidence { associated_with_device: bool, .. }`
contract was removed. A caller can no longer assert success with a boolean.

## Worker failure tests

`tests/embedded.rs` runs:

| Test | Result |
|---|---|
| module SHA-256 mismatch before load | worker returns structured evidence, `function_list_loaded=false`, refuses to load |
| library without PKCS#11 exports | worker errors, no certificate, no successful evidence |
| worker timeout (200 ms against `test-hang`) | bounded error, child killed |
| worker crash (`test-crash`) | non-zero failure, no retry |
| module removed before worker start | worker cannot load; error is returned |
| evidence with wrong path / no finalize | resolver rejects (unit test) |
| x86 worker + extracted x86 payload | x86 architecture, initialized/finalized, 2 certificates, baseline matches |

Fault-injection modes are compiled out of release builds
(`#[cfg(debug_assertions)]`).

## Remaining legacy in-process path

`ctsign::signing::load_token` and `VendorSession` still load installed or
bundled modules in the desktop process. This is **explicitly gated and
reported**:

* embedded/extracted/cache paths are refused by `context::context` and
  `VendorPkcs11Provider::context`;
* `open_token` refuses an in-process fallback when the module path is an
  embedded path;
* `DeviceDescriptor`/`MiddlewareStatus` carries `legacyInProcessPath`, and the
  resolver's embedded result is `false`;
* no migration of the legacy signing workflow was attempted, because it could
  not be validated on this run. It is not marked as moved.

## Residual risks

* The worker is a process boundary, not a sandbox. It inherits the user's
  privileges. The DLL is pinned by hash and loaded with the safe DLL search
  flags (`LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS`),
  but a malicious validly-signed payload would still run in the child.
* Authenticode on the installer is checked in the desktop process; the
  extracted DLLs do not carry an embedded signature in this package (catalog
  only). Trust in the DLLs comes from the pinned installer plus exact hashes.
* The x86 evidence path is validated on the reference device. The desktop
  resolver still selects a worker that matches its own process architecture;
  the x86 probe is an evidence/acceptance path, not a second desktop build.
