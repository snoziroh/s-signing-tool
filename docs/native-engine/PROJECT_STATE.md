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

## Final feasibility investigation — 2026-10-30

Decision **C — `VENDOR_MIDDLEWARE_REQUIRED`** for the FPT ePass2003Auto.

Windows provider: the reader is generic CCID, the smart-card child is `scunknown.inf`,
and no functional CSP/KSP card module exists. The OpenSC `ePass2003` Calais entry is
registered but the installed OpenSC build lacks the `epass2003` card driver. The FPT-CA
KSP is registered but `fptca_v4.dll` is missing (`NTE_PROV_DLL_NOT_FOUND`) and was not
repaired. A signed 2015 EnterSafe ePass2003 minidriver exists on Windows Update and its
ATR mask matches, but its PnP CID is `SCFILTER\CID_8FFB456D-...` while this device is
`SCFILTER\CID_E7459690-...`; it is not installed, and a manual `DefaultInstall` would
force a Calais mapping, which is prohibited. No token certificate is present in
`CurrentUser\My` (the FPT test certificate there uses a software provider).

Native read: the only approved hardware read remains M6/G4 (`9000`, 32 bytes,
`data[14]=0x84`, `data[16]=0x01`). The OpenSC `SM_PLAIN` condition is not met, no
certificate DER exists, and no legitimate SCP01 credentials or AID/layout are available.
No hardware operation was performed in this investigation.

Consequence: freeze FPT ePass2003Auto-specific native research (no further APDU, PIN,
default-key, firmware or provisioning attempts); keep the FPT DLL and the working vendor
signing flow unchanged; keep the device on Vendor PKCS#11 Compatibility; continue the
native engine for other families. Reopen only under the criteria in
`EPASS2003AUTO_FINAL_DECISION.md`. This is not an absolute-impossibility claim. Evidence:
`WINDOWS_PROVIDER_INVESTIGATION.md`, `HARDWARE_POLICY_RESULT.md`,
`EPASS2003AUTO_FINAL_DECISION.md`, updated `COMPATIBILITY_MATRIX.md`.

## M7-R1 — USB-embedded PKCS#11 vertical slice (2026-10-30)

Status: **implemented, hardware-tested for the reference device, with recorded
limitations**. The previous M7 table (all gates BLOCKED) is superseded for the
R1 scope by `M7R1_GATE_DECISION.md`.

What now works end to end:

* `src/token/embedded/topology.rs` associates the PC/SC reader with the
  USBSTOR virtual CD-ROM through PnP container IDs and the volume interface's
  storage number; the drive letter is an output, not an input.
* `src/token/embedded/archive.rs` discovers the FPT NSIS installer on the
  assigned volume, validates every archive path, extracts with duplicate-name
  preservation, restores the vendor module layout, and hashes/inspects every
  `fptca*` DLL.
* `src/token/embedded/trust.rs` pins the installer SHA-256/size, verifies
  Authenticode and the actual signer, and allow-lists only the two reference
  PKCS#11 payload hashes.
* `src/token/embedded/worker.rs` plus `src/bin/token_worker.rs` load the
  selected DLL in a separate process and return path/hash/architecture/slot/
  token/certificate evidence. `C_GetFunctionList`, `C_Initialize` and
  `C_Finalize` all succeeded.
* Real hardware: token serial `54042407232022`, two certificates with
  fingerprints `5d7418b7…84dd` and `af8250d6…5f08`, matching the vendor
  baseline.
* `src/token/embedded/desktop.rs` exposes `middleware_status` with the strict
  order USB Embedded → DigiCore Bundled → Windows Installed, and the Tauri UI
  displays the source and progression.

Not complete: production packaging of the extractor, persistent cache (disabled
by policy), x86 embedded evidence, multi-reader hardware acceptance, visual UI
acceptance, and a clean-VM installed-FPT baseline. No PIN or signing was
attempted. The legacy installed/bundled in-process signing path remains and is
reported; embedded paths are worker-only.
