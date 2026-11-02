# M6 — Regression report

Date: 2026-10-30. Branch `feature/native-token-engine`. Baseline `0d48137`.

## 1. Summary

| Item | M5 state | M6 state |
|---|---|---|
| Full Rust suite | 111 passed, 3 ignored, **3 failed** | **151 passed, 3 ignored, 0 failed** |
| The three failures | Windows certificate store, `Access is denied` | fixed and re-verified **inside the restricted sandbox** |
| Flaky legacy tests | occasionally failed in library-only runs | two full runs + library-only run, all green |
| `cargo fmt --check` | clean | clean |
| `cargo clippy --all-targets --all-features -D warnings` | clean | clean |
| `cargo build --release` | passed | passed |
| Tauri `cargo clippy --all-targets -D warnings` | not run in M5 | clean |
| Frontend typecheck / tests / build | 6 tests, build passed | typecheck clean, 6 tests, build passed |
| Packaging script tests | 6 passed | 6 passed (unchanged) |

The three failures are **not skipped, not ignored and not relabelled**. They were
reproduced, explained, fixed at the cause, and the fixed binaries pass in the same
restricted sandbox where the baseline binaries fail.

## 2. The three failures

| Test | Baseline behaviour |
|---|---|
| `tests/certstore.rs::personal_store_enumerates_without_prompting` | `không mở được kho chứng thư: Access is denied. (os error 5)` |
| `tests/services.rs::esign_service_starts_answers_and_stops` | same error from the `CHUNG Kho chứng thư Windows` self-test check |
| `tests/services.rs::selftest_without_running_services_uses_temporary_instances` | same error, same check |

All three reach `token::windows_store::personal()`.

## 3. Diagnosis

Three candidate causes were checked:

1. **Test design** — no. The tests only enumerate certificates and never sign with a
   store key in this path; the two `services` tests fail inside the embedded self-test,
   which is product code.
2. **Missing permissions** — partly, but not of the product. The common desktop user can
   enumerate `CurrentUser\My`; only this session's restricted token cannot perform the
   registry **write** that the API requests.
3. **Incorrect store access flags** — **yes, this is the fixable cause.**
   `CertOpenSystemStoreW` opens the user store read-**write** even for enumeration. The
   sandbox token is allowed to read the store but not to write HKCU, so the open fails
   with `ERROR_ACCESS_DENIED` before a single certificate is read.

Evidence under the same restricted token:

| Probe | Result |
|---|---|
| `Get-ChildItem Cert:\CurrentUser\My` | 11 certificates (read-only view works) |
| `reg query HKCU\...\SystemCertificates\My` | exit 0 |
| `CertOpenStore(..., CERT_SYSTEM_STORE_CURRENT_USER)` (read-write) | `ERROR_ACCESS_DENIED (5)` |
| `CertOpenStore(..., CERT_SYSTEM_STORE_CURRENT_USER \| CERT_STORE_READONLY_FLAG)` | handle obtained |

## 4. Fix

`src/token/windows_store.rs::personal()` now opens the store with an explicit
`CertOpenStore` read-only open:

```
CERT_STORE_PROV_SYSTEM_W,
CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_READONLY_FLAG,
"MY"
```

This is correct independently of the sandbox: enumeration is a read operation and the
application never writes the user's store (`import_pfx_ephemeral` deliberately uses a
memory-only store). The unit test `token::windows_store::tests::personal_store_enumerates_through_a_read_only_open`
asserts the read-only path and runs in the library suite.

## 5. Differential proof in the restricted sandbox

The product binaries were run directly under the same restricted token, so the test
runner's own file writes are not part of the experiment.

| Binary | Code under test | Result under the restricted token |
|---|---|---|
| `certstore-27a86a52b4110de9.exe` | pre-M6 (`CertOpenSystemStoreW`) | **FAILED** — `Access is denied. (os error 5)` |
| `certstore-4672f30286c86222.exe` | M6 (read-only `CertOpenStore`) | **3 passed, 0 failed** |
| `services-5ea2b7ad433506fb.exe` | M6 | **6 passed, 0 failed** |

This is the point of the fix: the same environment that reproduced the M5 failure now
passes. Nothing was skipped; the store is still enumerated and the certificates still
parse (`x509_parser` in both tests).

## 6. Determinism of the legacy flaky tests

M5 recorded that `activity::records_newest_first_and_persists` and two
`discovery::paths` tests are sensitive to the default temp/data directory. M6 ran:

* full `cargo test --offline --all-targets --no-fail-fast` — **twice**: 151/3/0 both times;
* `cargo test --offline --lib` — 90 passed, 1 ignored.

No isolation change was needed for this milestone; the tests use per-process unique
directories. They are recorded as observed-green rather than structurally isolated, and
remain a follow-up in `NEXT_TASKS.md` if they ever fail in a different temp policy.

## 7. Command matrix (final tree)

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | passed |
| `cargo clippy --offline --all-targets --all-features -- -D warnings` | passed, no warnings |
| `cargo test --offline --all-targets --no-fail-fast` | 151 passed, 3 ignored, 0 failed |
| `cargo test --offline --all-targets --no-fail-fast` (repeat) | 151 passed, 3 ignored, 0 failed |
| `cargo test --offline --lib` | 90 passed, 1 ignored |
| `cargo build --release --offline` | passed |
| `cargo clippy` in `app/src-tauri` (`-D warnings`) | passed |
| `cargo check --offline --manifest-path app/src-tauri/Cargo.toml` | passed |
| `pnpm typecheck` (app) | passed |
| `pnpm test` (app) | 2 files, 6 tests passed |
| `pnpm build` (app) | passed (production bundle) |
| `node --test scripts/prepare-token-bundle.test.mjs` | 6 passed |

Ignored tests (unchanged): the SoftHSM test (needs an explicitly provisioned token), the
PDF external-output writer, and one vendor-worker test.

## 8. What the green suite does and does not prove

It proves the software paths compile, behave and are deterministic on this host. It does
**not** prove:

* native certificate access (G6 is BLOCKED — no native DER exists);
* SCP01 authentication against the token (G5 is BLOCKED — no legitimate credentials);
* real FPT signing through a freshly installed package on a clean VM.

Those are hardware/vendor gates, recorded in `M6_GATE_DECISION.md`.
