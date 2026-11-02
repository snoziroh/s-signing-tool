# M6 — Gate decision

Date: 2026-10-30. Branch `feature/native-token-engine`, baseline `0d48137`.
One approved read-only hardware command was executed (G4); no authentication, no PIN, no
signing and no certificate read occurred.

## 1. Result

| Gate | Status | Evidence |
|---|---|---|
| **M6-A** regression failures resolved or correctly classified | **PASS** | `M6_REGRESSION_REPORT.md`: 151 passed / 3 ignored / 0 failed twice; the three M5 failures reproduced in the restricted token, fixed with `CERT_STORE_READONLY_FLAG`, and the rebuilt binaries pass in that same token |
| **M6-B** native and vendor providers share a verified contract | **PASS** | `src/token/provider/`: one `TokenProvider`/`ProviderSession` contract, three implementations over existing verified backends, 25 provider tests; no duplicated signing code |
| **M6-C** provider selection and fallback behave correctly | **PASS** | `provider-status` live: FPT = detected + candidate + vendor available + middleware required, vendor selected with `fallbackUsed: true`; `--native-only`: `usable: []`, `selected: null`, `policyRefusal` set; policy matrix tests |
| **M6-D** localhost security regression tests pass | **PASS** | `tests/security_regression.rs` 7/7; CTSIGN duplicate/missing/foreign Host, `Origin: null`, non-JSON signing media type; approval bound to the exact body; no APDU route; page PIN never a credential |
| **M6-E** device state and certificate availability represented accurately | **PASS with limitation** | live capability states per reader; certificate lists refreshed on connect/disconnect events; native never claims certificates. Physical unplug/replug was **not** exercised in M6 (software path only) |
| **M6-F** vendor integration request prepared | **PASS** | `M6_VENDOR_INTEGRATION_REQUEST.md`, English + Vietnamese, all 8 items, secure-channel clause; **not sent** |
| **M6-G** native-only diagnostic package builds without proprietary middleware | **PASS (see §6)** | `packaging/variants/native-only.conf.json` + `scripts/build-variant.ps1`: no vendor resources, distinct identity, updater disabled, NSIS check for `pkcs11`/`fptca`; build result in `M6_PACKAGING_REPORT.md` §6 |
| **M6-H** real native certificate read | **BLOCKED** | no vendor-confirmed AID/SM/layout and no legitimate SCP01 credentials (G5); no native DER exists. Not claimed from mocks, the vendor DLL or the OS store |

M5 gates after M6:

| Gate | Status | Change |
|---|---|---|
| G1 SCP01 offline vectors | **PASS** | unchanged |
| G2 bounded transport | **PASS** | unchanged |
| G3 Feitian adapter (emulator) | **PASS** | unchanged |
| G4 approved read-only hardware diagnostic | **PASS** | executed and interpreted (§2) |
| G5 legitimate SCP01 credentials | **BLOCKED** | no credentials; request prepared |
| G6 native certificate DER | **BLOCKED** | depends on G5 |
| Gate B (native certificate read) | **BLOCKED** | only G6 can lift it |

## 2. G4 — what was actually run

**Operator instruction (the approved procedure, exactly as executed):**

```powershell
cargo run --example m5_get_data_86 -- --i-approve-read-only-86
# operator types exactly: SEND 00CA0186
```

Preconditions: the token is in a reader whose name contains `ePass2003Auto`; **exactly
one** such reader is present (the binary refuses ambiguity); the operator has read the
`Command / Purpose / Sends / Never` banner.

What it does: connects to the card, transmits **one** command `00 CA 01 86 00` (GET DATA,
tag `0x86`, plain CLA), prints the status word, the response length and bytes 14/16,
then disconnects with `LeaveCard` (the default `Drop` reset is avoided). It never sends
INITIALIZE UPDATE, EXTERNAL AUTHENTICATE, VERIFY, PSO or any write, never uses a key or a
PIN, and prints no certificate data. Exit codes: 0 sent, 2 not approved, 1 transport error.

Result on the reference token:

```
Reader  : FT ePass2003Auto 0
Status  : 9000
Data    : 32 bytes (contents are not printed)
Byte 14 : 84
Byte 16 : 01
Policy  : SM_PLAIN condition not reported; the driver would establish SCP01
Disconnected cleanly (card left as found); no other command was sent.
```

Interpretation: GET DATA succeeded (`9000`) and the firmware reports `0x84`/`0x01`. OpenSC
treats `data[14]==0x84 && data[16]==0x00` as the plain-text condition; this card does not
meet it, so the secure channel (SCP01) is required for the protected read path. This is
consistent with the M4 middleware trace (SCP01 before any read). It does **not** prove
that plain certificate reads would fail, does not authorise them, and does not change
G5/G6.

Residual risks communicated to the operator: the command is read-only and does not
consume PIN retries; a card may still log the access; the only sensitive output is the
card's own policy bytes (printed) — no certificate, key or PIN material is read or
printed.

## 3. What M6 genuinely added

1. One provider contract with three truthful implementations, including certificate→key
   association, typed errors, session lifecycle and removal detection, over the existing
   verified code — no duplicated signing.
2. Capability-based selection with a visible fallback and a compile-time/runtime
   native-only flag that refuses vendor fallback.
3. A live, accurate representation of the FPT device in the desktop UI, including the
   explicit statement that native certificate access is not available.
4. A real hardening of the localhost surfaces: Host/Origin/media-type validation, no
   page-supplied PINs, read-only certificate-store enumeration, and seven regression
   tests.
5. A bilingual vendor request precise enough to unblock G5/G6 without exchanging secrets.
6. Two packaging variants with distinct identities, an untracked proprietary DLL, and a
   verified native-only bundle that ships no vendor middleware.
7. A first approved piece of hardware evidence that was still missing at M5 (G4).

## 4. Security position

* No key material exists in the repository; the vendor DLL is no longer tracked.
* The native provider cannot accept a PIN, cannot sign and cannot send an APDU from the
  product.
* A web page cannot supply a PIN; it can only cause a prompt, which the user must approve
  and complete with a typed PIN.
* The compatibility path (vendor PKCS#11) is unchanged for users who have the middleware
  installed.

## 5. One concrete next action per open gate

| Gate | Next action |
|---|---|
| **G5** | Send `M6_VENDOR_INTEGRATION_REQUEST.md` through the official FPT-CA/Feitian integration channel and obtain the confirmed AID/layout/SM policy plus an approved SCP01 provisioning mechanism and a non-production token via a vendor-controlled secure channel. |
| **G6** | After G5: fill `DeviceProfile` from the confirmed data, authenticate, read one certificate, compare the DER fingerprint privately against the vendor baseline; record only the fingerprint and the fact of the read. |
| **M6-H** | Same as G6, then a separately authorised native signing test with independent verification. |
| **M6-G follow-up** | Re-run `scripts/build-variant.ps1 -Variant native-only` on a machine with NSIS available and Authenticode-sign the installer before any distribution. |
| **M6-E follow-up** | Physical unplug/replug and busy/removal test with the desktop running. |

## 6. M6-G detail

`scripts/build-variant.ps1 -Variant native-only -SkipFrontend` produced:

* `app/src-tauri/target/release/Digicore Signing Tool Native Diagnostic.exe`;
* `bundle/nsis/Digicore Signing Tool Native Diagnostic_0.1.0_x64-setup.exe`
  (6,434,657 bytes, SHA-256 `876d44d827be74713ba0ce9fabb1a62fd514fa6210abc9ba50e4803b9f8ff6db`);
* product identity `Digicore Signing Tool Native Diagnostic` / `vn.digicore.signingtool.native`,
  updater disabled, **no `pkcs11/` directory** beside the executable, and **zero**
  `pkcs11`/`fptca` references in the generated `installer.nsi`.

The installer is unsigned (`NotSigned`), which is recorded as a release requirement, not a
pass. A stale `target/release/pkcs11/fptca_v4.dll` from an earlier compatibility build was
found before this run and moved aside; the script now fails a native-only run that creates
or refreshes that directory. Full detail in `M6_PACKAGING_REPORT.md` §6.

The compatibility installer was not rebuilt because the vendor DLL's redistribution is
unauthorised; its configuration is present and hash-checked, and the base package (without
the vendor module) is what CI builds.

## 7. Claims explicitly not made

* No native certificate read, no native authentication, no native signature.
* No CA-wide compatibility; the native-only package is a diagnostic build.
* No production readiness based on compilation or on the vendor DLL.
* No installer signing claim; local artifacts are unsigned.
* PC/SC detection, an ATR match or a middleware-only certificate list are **not** native
  certificate access.
