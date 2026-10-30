# Project state — milestone 1

Branch `feature/native-token-engine` from `0be60f4`. Existing vendor route preserved. PC/SC diagnostic ran on the real device and obtained reader, ATR and T1; masked ATR candidate test implemented. With permission the FPT DLL independently enumerated two certificates and mechanisms; no signing was performed. No APDU adapter, provider abstraction, native certificate read, PIN or signing yet. OpenSC research indicates SCP01 support and compile-time dependencies, but device-specific application and credentials remain unknown. See TEST_REPORT for gates and NEXT_TASKS for continuation. Do not reset, provision or modify the real token.

## Milestone 2 — 2026-10-30

Branch `feature/native-token-engine`, base HEAD `0be60f4c203311b3e1ffbf79451caf9bfe0d8910`; working tree contains uncommitted pre-existing and M2 changes. Added internal bounded APDU/response and PC/SC error primitives and a standalone complete-DER parser using the existing certificate model. No command is enabled and these primitives are not a usable native provider or complete session manager. OpenSC revision and hardware prerequisite: M2_PROTOCOL_VERIFICATION.md. Gate B remains BLOCKED; see M2_NATIVE_CERTIFICATE_REPORT.md. No PIN or signing. Remaining work: verified card identification, allowlisted reader and sessions, native provider/feature flag and security boundaries, plus hardware acceptance. Do not treat this as production-ready transport or milestone completion.

## M3 — 2026-10-30

Working branch `feature/native-token-engine`, HEAD `0be60f4c203311b3e1ffbf79451caf9bfe0d8910`. Aggregate-only vendor reference example confirms one token, two X.509 certificate objects without an application C_Login/C_Sign. Installed OpenSC runtime lists no ePass driver; FPT DLL statically imports WinSCard, but runtime transport and protocol are not established. No APDU, native certificate, auth or signing. Gate B remains BLOCKED; see M3_BASELINE.md, M3_OPENSC_DIAGNOSIS.md, M3_VENDOR_REFERENCE_ANALYSIS.md and M3_BLOCKERS_AND_DECISIONS.md. M3 is not complete. Existing uncommitted files were preserved; no commit.

## M4 — 2026-10-30

Working branch `feature/native-token-engine`, HEAD `0be60f4c203311b3e1ffbf79451caf9bfe0d8910`, uncommitted tree preserved (snapshot patch SHA-256 `92FF6AC2…` stored outside Git). Research material, the OpenSC build tree and traces live in `.m4-research/` (git-ignored) and the session temp directory.

M4 adds new experimental evidence rather than another architecture study:

* The missing-driver hypothesis is **proven**: `ctx.c:122-128` needs both `ENABLE_OPENSSL` and `ENABLE_SM`; the installed build reports `Enabled features:pcsc`, which `Make.rules.mak:101` can only produce when `OPENSSL_DEF` is unset. A pinned `7531abd` x64 build with OpenSSL 3.5.9 and SM **does** register `epass2003` (G1 PASS), verified offline with `--list-drivers`.
* The vendor middleware was traced with a process-scoped WinSCard shim: it performs real PC/SC I/O in-process and establishes SCP01 (`00CA0186` → `80500000` → `84820300`) before reading; all file commands use `CLA 0x0C` (G2 PASS).
* The plain prologue is byte-for-byte OpenSC's `epass2003` sequence, so the protocol family is identified (G3 protocol half). The application layer is encrypted inside SM and remains unverified, so G3 stays BLOCKED.
* The token's ATR matches OpenSC's table **exactly**, so the driver would be selected automatically and its `init` authenticates with built-in keys; the diagnostic build must never be pointed at the card.
* No native APDU, certificate, PIN or signing. G4 and Gate B remain BLOCKED; the blocker is now credentials/authorization, not protocol knowledge.

Hardening: CTSIGN now rejects non-loopback `Host` headers (DNS-rebinding guard) while keeping the legacy permissive CORS contract, and the web-supplied PIN is bounded and control-character-free. No vendor DLL was removed. Existing functionality preserved; no commit.

## M5 — 2026-10-30

SCP01 foundation implemented and verified offline. New modules: `src/token/scp01.rs`
(variant-explicit SCP01 engine, zeroising session state, replay/tamper rejection),
rewritten `src/token/native_transport.rs` (ISO 7816 cases incl. extended, dynamic
4–16 KiB bounds, `61xx` chaining, typed errors, deadline honestly documented as not a
hard cancel), `src/token/feitian.rs` (closed-allowlist adapter with explicit refusal
reasons) and `examples/m5_get_data_86.rs` (disabled-by-default single-command probe).

Gates: G1 PASS (independent .NET/CNG 3DES vectors), G2 PASS (transport tests), G3 PASS
(adapter read works against a `cfg(test)` software card), G4 BLOCKED (no hardware
approval), G5 BLOCKED (no legitimate SCP01 credentials), G6 BLOCKED (no native DER).
Gate B remains BLOCKED. No token operation, authentication, PIN or signing occurred.

The SCP01 engine never loads, derives or tries keys; credentials must be supplied by a
future legitimate integration. The adapter refuses an unconfirmed AID, an unknown SM
policy, an unverified layout and degenerate keys. See `M5_GATE_DECISION.md`.

## M6 — 2026-10-30

Baseline `0d48137` (M5 committed). Branch `feature/native-token-engine`.

Integration and stabilisation milestone. New `src/token/provider/` gives three
implementations of one `TokenProvider` contract over the already-verified backends
(vendor PKCS#11, Windows store, native PC/SC), with certificate→key association, typed
errors, session lifecycle and removal checks. The native implementation is
discovery-only and refuses certificate access with a reason — no stub pretends otherwise.
A capability registry (`registry.rs`) selects providers from verified states, not CA
names, and the desktop exposes it through `provider_status`; the live classification of
the FPT ePass2003Auto is `DEVICE_DETECTED` + `PROTOCOL_CANDIDATE` +
`VENDOR_MIDDLEWARE_AVAILABLE` + `MIDDLEWARE_REQUIRED`, vendor fallback visible, never
`NATIVE_CERTIFICATE_AVAILABLE`. A compiled `native-only` feature and
`provider-status --native-only` refuse vendor fallback explicitly.

**G4 is now PASS**: with explicit user approval, the reviewed diagnostic sent exactly one
`00 CA 01 86 00` to the reference token, received `9000` with 32 bytes, `data[14]=0x84`,
`data[16]=0x01`, printed no certificate data, and released the card with `LeaveCard`.
Interpretation: the card does not report the SM_PLAIN condition, so a plain read path is
not available; SCP01 credentials are required. **G5 and G6 remain BLOCKED**, Gate B remains
BLOCKED, and no native certificate DER exists.

Security: CTSIGN now refuses duplicate/missing/foreign Host, `Origin: null`, and requires
`application/json` for signing; the web-supplied PIN is no longer used anywhere (the
prompt warns and requires typing); the Windows store is enumerated read-only. Seven new
security regression tests pass.

Regression: **151 passed, 3 ignored, 0 failed** (two consecutive runs). The three M5
failures were reproduced under the restricted token, traced to a read-write store open for
a read-only operation, fixed with `CERT_STORE_READONLY_FLAG`, and the fixed binaries pass
in the same restricted token. `cargo fmt`, `clippy --all-targets --all-features -D warnings`,
release build, Tauri clippy, frontend typecheck/tests/build all pass.

Packaging: two documented variants. The proprietary FPT DLL is no longer tracked in Git
(local copy required only for an authorised compatibility bundle, and its redistribution
is still unconfirmed). See `M6_GATE_DECISION.md` for gate-by-gate status and
`M6_VENDOR_INTEGRATION_REQUEST.md` for the request that is prepared but not sent.
