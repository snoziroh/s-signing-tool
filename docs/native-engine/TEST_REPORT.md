# Test report — 2026-10-30

Baseline and post-change root `cargo fmt --check`, `cargo clippy --all-targets --all-features`, `cargo test` passed; optional tests were ignored or may return early without configured hardware. Post-change `cargo build --release` and `cargo check --manifest-path app/src-tauri/Cargo.toml` passed. Frontend `pnpm test`: 2 files, 6 tests passed; `pnpm build` passed. Packaging script unit tests: 6 passed. These do not establish real token signing.

| Gate | Status | Evidence |
|---|---|---|
| A transport | BLOCKED | Windows PC/SC reader/ATR detected; APDU transport, hotplug and removal acceptance not validated |
| B certificate | BLOCKED | no native certificate read |
| C authentication | BLOCKED | no native auth |
| D raw signing | BLOCKED | no native signature and independent verification |
| E document signing | BLOCKED | no native PDF signing validation |
| F native-only distribution | BLOCKED | vendor DLL still bundled; clean VM not tested |

H1 partial: native diagnostic detected reader, ATR and T1; hotplug/removal not exercised. H2–H7 not passed. No native-only release or installer signing claim.

## M2 verification — 2026-10-30

Working branch `feature/native-token-engine`, HEAD `0be60f4c203311b3e1ffbf79451caf9bfe0d8910`; uncommitted working tree. M2 source: `src/token/native_transport.rs`, `src/token/native_certificate.rs`, module declarations in `src/token/mod.rs`. Existing native discovery and CLI were already uncommitted. No vendor code was changed by M2.

| Command | Result |
|---|---|
| `cargo fmt --check` | passed |
| `cargo clippy --all-targets --all-features` | passed |
| `cargo test` | passed, 91 tests; 3 ignored; some environment-dependent tests may return early |
| `cargo build --release` | passed |
| `cargo check --manifest-path app/src-tauri/Cargo.toml` | passed |
| `pnpm test` in `app` | passed, 2 files / 6 tests |
| `pnpm build` in `app` | passed (includes TypeScript build) |
| `cargo run --quiet -- esign native-devices` | reader present, T1, matching ATR candidate; no APDU |

Mock tests exercise bounds, status word parsing, pre-dispatch timeout/cancellation and simulated removal/busy/reset; DER fixture tests exercise complete parse, truncation, trailing data and size. These are not hardware transport or protocol evidence. Hardware H1 remains partial: connection and T1 reconfirmed, unplug/replug and busy/removal not exercised. H2/H3 blocked, no card APDU or native DER. H4 local software checks passed; vendor hardware regression and interactive UI/API runtime not rerun in M2. No PIN or signature test. Gate A and B remain BLOCKED.

## M3 verification — 2026-10-30

Branch `feature/native-token-engine`, HEAD `0be60f4c203311b3e1ffbf79451caf9bfe0d8910`; no commit. Commands: `cargo fmt --check`, `cargo clippy --all-targets --all-features`, `cargo test`, `cargo build --release`, `cargo check --manifest-path app/src-tauri/Cargo.toml`, `pnpm test`, `pnpm build`: PASS. Rust test run: 91 passed, 3 ignored; hardware-dependent tests can return early. Frontend: 2 files, 6 tests. Rust checks were repeated after adding the example. Tauri/frontend checks were run before adding the standalone example; it does not change application code.

Hardware observations: `opensc-tool --list-readers` reports present FT reader; previous native diagnostic recorded T1/ATR. The isolated `cargo run --quiet --example m3_vendor_reference -- <FPT DLL>` returned one token, two certificate objects, two complete X.509 DER objects: PASS for vendor reference, no application login/sign. Native certificate read: BLOCKED. OpenSC `--list-drivers`: ePass not registered; no card driver initialization was run. Static `dumpbin /imports` proves WinSCard imports only; runtime usage remains unverified. Attempts to download an official full OpenSC package and a payload-free instrumentation dependency did not complete and were stopped; no instrumentation was performed. No APDU, PIN, signing, hotplug or native fingerprint comparison was tested. Legacy vendor signing and interactive UI/API hardware regression were not run.

## M4 verification — 2026-10-30

Branch `feature/native-token-engine`, HEAD `0be60f4c203311b3e1ffbf79451caf9bfe0d8910`, uncommitted. M4 changes: `.gitignore`, `src/ctsign/api.rs`, `src/services.rs`, `src/esign/bridge.rs`, `tests/ctsign_contracts.rs`; new reports under `docs/native-engine/`. No vendor code, no installer change, no token operation.

### Commands and results

| Command | Result |
|---|---|
| `cargo fmt --check` | **passed** |
| `cargo clippy --all-targets --all-features` | **passed**, no warnings from M4 changes |
| `cargo test --no-fail-fast` | **90 passed, 3 ignored, 3 failed** — all three failures are the Windows certificate-store path, see below |
| `cargo check --manifest-path app/src-tauri/Cargo.toml` | **passed** |
| `pnpm test` in `app` | **passed**, 2 files / 6 tests |
| `node --test scripts/prepare-token-bundle.test.mjs` | **passed**, 6/6 |
| `opensc-tool --list-drivers` (new build) | **passed**, `epass2003` present |

Rust test breakdown: library 40 (39 passed, 1 ignored, includes the two new M4 tests), `ctsign_contracts` 13/13 passed, plus suites of 9, 4, 12, 2 and 5 passing and 2 ignored. The two new unit tests are
`ctsign::api::host_tests::only_loopback_hosts_of_the_listening_port_are_accepted` and
`esign::bridge::pin_tests::web_pin_is_bounded_and_control_free`; both pass.

### The three failures are environmental, not regressions

| Test | Failure | Cause |
|---|---|---|
| `tests/certstore.rs::personal_store_enumerates_without_prompting` | `không mở được kho chứng thư: Access is denied. (os error 5)` | `CertOpenSystemStoreW` opens `CurrentUser\My` read-**write**; the session sandbox denies HKCU registry writes |
| `tests/services.rs::esign_service_starts_answers_and_stops` | same message, from the embedded self-test check `CHUNG Kho chứng thư Windows` | same store open |
| `tests/services.rs::selftest_without_running_services_uses_temporary_instances` | same message | same store open |

Evidence that this is the sandbox and not the code:

* `New-Item HKCU:\Software\…` is denied in this session while `Get-ChildItem Cert:\CurrentUser\My` (read-only) works;
* a direct P/Invoke shows `CertOpenSystemStoreW` → handle `0`, `GetLastError() = 5` (`ACCESS_DENIED`), while a read-only store open works;
* none of the failing tests touches a file changed by M4 — they only exercise `src/token/windows_store.rs` and the legacy self-test;
* the integration suite that **was** changed for the Host guard, `ctsign_contracts`, passes 13/13, and every other suite passes.

They are recorded as **FAIL (environment)**, not as passes. The frontend and packaging suites cannot run confined at all: Vite's worker spawn fails with `spawn EPERM`, the documented sandbox pipe restriction; both were executed unconfined and passed (6 tests and 6 tests respectively).

### Gates after M4

| Gate | Status | Evidence |
|---|---|---|
| A transport | BLOCKED | trace proves the vendor path works, but no DigiCore native APDU path exists |
| B certificate | BLOCKED | no native read; see `M4_NATIVE_CERTIFICATE_READ_REPORT.md` |
| C authentication | BLOCKED | no native authentication |
| D raw signing | BLOCKED | unchanged |
| E document signing | BLOCKED | unchanged |
| F native-only distribution | BLOCKED | vendor DLL still bundled by design |
| M4-G1 OpenSC driver | **PASS** | driver listed offline by the new build |
| M4-G2 FPT transport | **PASS** | 9 PC/SC functions, 43 transmits, in-process, 3 identical runs |
| M4-G3 protocol id | BLOCKED | protocol family confirmed; application layer hidden by SM |
| M4-G4 native read | BLOCKED | no credentials, no authorization |

No PIN verification, no signing, no token modification and no OpenSC driver was run against
the card. No hardware test of hotplug/removal was performed in M4.

## M5 verification — 2026-10-30

Branch `feature/native-token-engine`, uncommitted. New tests cover SCP01 (vectors,
tamper, replay, truncation, state, teardown), transport (cases, bounds, chaining,
errors) and the adapter against a `cfg(test)` software card.

| Command | Result |
|---|---|
| `cargo fmt --check` | passed |
| `cargo clippy --offline --all-targets --all-features` | passed, no warnings |
| `cargo test --offline --no-fail-fast` | 111 passed, 3 ignored, 3 failed (whole workspace) |
| M5 modules (filtered) | 12 SCP01 + 4 adapter + 7 transport = **23 passed, deterministic** |
| `ctsign_contracts` | 13 passed |
| `cargo check --manifest-path app/src-tauri/Cargo.toml` | passed (M5 rerun) |
| `pnpm test` in `app` | passed, 2 files / 6 tests (M5 rerun) |
| packaging `node --test scripts/prepare-token-bundle.test.mjs` | 6 passed (M5 rerun) |

The three failures are `certstore::personal_store_enumerates_without_prompting` and the
two `services` self-tests, all failing on `CertOpenSystemStoreW … Access is denied`
because this session's sandbox denies HKCU registry writes. They are FAIL (environment),
occur in code M5 did not modify, and are not counted as passes.

Separately, three legacy tests (`activity::records_newest_first_and_persists`, two
`discovery::paths` tests) create files under the default temp/data directory and are
environment-sensitive: they passed in one full run and failed in a later library-only
run. All M5 tests pass deterministically.

Gate results: G1 PASS, G2 PASS, G3 PASS (emulator), G4/G5/G6 BLOCKED. Gate B remains
BLOCKED; no native certificate DER exists. The hardware diagnostic was not executed.

## M6 verification — 2026-10-30

Branch `feature/native-token-engine`, baseline `0d48137`. M6 adds the provider
abstraction, capability registry/selection, localhost hardening, the hardware diagnostic
result and the packaging variants. No native certificate was read and no signing occurred
on hardware.

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | passed |
| `cargo clippy --offline --all-targets --all-features -- -D warnings` | passed, no warnings |
| `cargo test --offline --all-targets --no-fail-fast` | **151 passed, 3 ignored, 0 failed** |
| same command, second run | **151 passed, 3 ignored, 0 failed** |
| `cargo test --offline --lib` | 90 passed, 1 ignored |
| `cargo build --release --offline` | passed |
| `cargo check --offline --manifest-path app/src-tauri/Cargo.toml` | passed |
| `cargo clippy --offline --all-targets -- -D warnings` (app/src-tauri) | passed |
| `pnpm typecheck` (app) | passed |
| `pnpm test` (app) | 2 files, 6 tests passed |
| `pnpm build` (app) | passed (production bundle) |
| `node --test scripts/prepare-token-bundle.test.mjs` | 6 passed |
| `provider-status` (live, product policy) | FPT ePass2003Auto: `DEVICE_DETECTED`, `PROTOCOL_CANDIDATE`, `VENDOR_MIDDLEWARE_AVAILABLE`, `MIDDLEWARE_REQUIRED`, selected vendor, `fallbackUsed: true` |
| `provider-status --native-only` (live) | same states, `usable: []`, `selected: null`, explicit `policyRefusal` |
| `m5_get_data_86 --i-approve-read-only-86` (approved once) | `9000`, 32 bytes, `data[14]=0x84`, `data[16]=0x01`, clean `LeaveCard` |

### Regression failures

The M5 three failures (`certstore::personal_store_enumerates_without_prompting`,
`services::esign_service_starts_answers_and_stops`,
`services::selftest_without_running_services_uses_temporary_instances`) were reproduced
under the restricted token, traced to `CertOpenSystemStoreW` opening the store read-write
for a read-only operation, and fixed with an explicit read-only `CertOpenStore`. The
pre-fix binary fails under the same restricted token
(`không mở được kho chứng thư: Access is denied. (os error 5)`); the rebuilt
`certstore` (3/3) and `services` (6/6) binaries pass there. Full detail in
`M6_REGRESSION_REPORT.md`. They are not skipped.

### New suites

* `token::provider::*` — 25 unit tests (contract, capabilities, refusals, policy matrix,
  live classification, Windows store read-only discovery).
* 5 further library tests: read-only store open, two page-PIN policy tests, and three
  CTSIGN Host/Origin/media-type helper tests.
* `tests/security_regression.rs` — 7 tests (Host/Origin/media type, approval binding,
  no-APDU surface, native capability honesty, page PIN never a credential).

### Gate results after M6

G1 PASS, G2 PASS, G3 PASS (emulator), **G4 PASS** (approved single read-only command;
the card does not report the SM_PLAIN condition, so the secure channel is required),
G5 BLOCKED (no legitimate SCP01 credentials), G6 BLOCKED (no native DER). Gate B remains
BLOCKED. M6-A/M6-B/M6-C/M6-D/M6-F PASS; M6-E PASS with the physical unplug/replug test
recorded as not performed; M6-G and M6-H are decided in `M6_GATE_DECISION.md`.

No native certificate read, authentication, PIN use or signing happened on hardware.

## M7-R1 verification — 2026-10-30

Reference device present: FT ePass2003Auto (`FT ePass2003Auto 0`, ATR
`3B9F9581…006D`), virtual CD-ROM at `E:`. Commands were run from the repository
with `CARGO_TARGET_DIR=%TEMP%\digicore-build` (the workspace `target` directory
was not writable by the sandbox during this run). No PIN, login, signature,
installer execution or registry/driver change occurred.

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | passed |
| `cargo clippy --all-targets --offline -- -D warnings` | passed, no warnings |
| `cargo check --all-targets --offline` | passed, no warnings |
| `cargo test --all-targets --offline` | **179 passed, 3 ignored, 0 failed** |
| `cargo test --test embedded --offline` | **7 passed** (hardware + worker boundary + extraction) |
| `cargo check --offline --manifest-path app/src-tauri/Cargo.toml` | passed |
| `cargo build --release --offline --manifest-path app/src-tauri/Cargo.toml` | passed; release app launches with a responding window |
| `cargo build --release --offline --bins` (root) | passed; release `middleware-status` still returns USB Embedded / 2 certificates |
| `pnpm typecheck` (app) | passed |
| `pnpm test` (app) | 2 files, 6 tests passed |
| `pnpm build` (app) | passed |
| `digicore-signing-tool middleware-status` (live) | `USB Embedded`, `resolved`, `connected: true`, 2 certificates |
| `examples/embedded_probe` (live) | verified topology; installer trusted; extracted x64 module; worker `initialized/finalized`; 2 baseline fingerprints |
| bundled fallback (`DIGICORE_DISABLE_USB_EMBEDDED=1` + temp bundled module) | `DigiCore Bundled`, resolved, 2 certificates |
| installed fallback (same temp module outside bundled root) | `Windows Installed`, resolved, 2 certificates |
| `provider-status` (live) | vendor `available: false` because no device-compatible certificate was verified from the discovered modules; native PC/SC available |

### Hardware evidence

Real worker evidence: token label `FPT-CA Token`, serial `54042407232022`,
slot 1, `C_GetFunctionList=true`, `C_Initialize=true`, `C_Finalize=true`,
module SHA-256 `d5fbf36d…9188e`, 2 DER certificates with fingerprints
`5d7418b7…84dd` and `af8250d6…5f08`. Both match the previously observed vendor
fingerprints; the baseline copy is byte-identical to the extracted x64 payload,
so this is not an independent middleware baseline.

### Not run / blocked

* Clippy was rerun for M7-R1 (`--all-targets --offline -- -D warnings`) and
  passed; the M6 clippy result is not reused.
* No production packaged extractor: the pilot used system 7-Zip; a clean
  machine without 7-Zip fails closed.
* No visual Tauri screenshot, no multi-reader hardware, no x86 embedded worker,
  no PIN and no signing.
* Persistent cache remains disabled; the extraction stage is temporary.
