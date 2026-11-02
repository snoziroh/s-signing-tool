# M6 — Architecture & integration

Date: 2026-10-30. Branch `feature/native-token-engine`.
Baseline: `0d48137` (M5 reports, 111 passed / 3 ignored / 3 environment failures).
Scope: integrate the M5 offline pieces into one provider architecture, make selection
capability-based, harden the localhost surfaces, and prepare a native-only package —
without inventing native certificate access and without breaking the FPT/DLL path.

## 1. Why a provider abstraction now

Before M6 the desktop had three unrelated access paths:

| Path | Code | Used for |
|---|---|---|
| vendor PKCS#11 discovery | `esign::discovery` → `token::discovery` → isolated worker | token certificates |
| Windows certificate store | `token::windows_store` + `ctsign::signing::Identity` | store certificates, OS PIN dialog |
| PC/SC inventory + M5 native engine | `token::native`, `token::reader`, `token::feitian` | device/ATR state, offline SCP01 tests |

Each had its own notion of "available", so the UI could not say *why* a plugged token had
no certificates, and a future native path would have had a fourth, separate notion.
M6 introduces one contract and implements it three times over the **already verified**
backends. No cryptographic operation was copied.

## 2. Contract

Module: `src/token/provider/`.

```
TokenProvider
  kind()                  -> ProviderKind::{VendorPkcs11, NativePcsc, WindowsCrypto}
  capabilities()          -> Capabilities (static, truthful)
  discover()              -> Vec<DeviceDescriptor>
  certificates(device)    -> Vec<ProviderCertificate>      (DER + CKA_ID/key ref)
  associate_key(device, cert) -> KeyReference              (certificate ↔ key)
  open_session(device, Credential) -> Box<dyn ProviderSession>
  is_present(device)      -> bool                          (removal detection)
  available()             -> bool                          (host-level)
```

`ProviderSession` owns exactly one approval: `certificates()`, `sign_digest(key, digest,
algorithm, expected_sha256)`, `close()`. `sign_digest` verifies the produced signature
against the selected certificate before returning it.

Error model (`ProviderError`): `DeviceNotFound`, `DeviceRemoved`, `MiddlewareMissing`,
`NativeUnavailable{reason}`, `CertificateUnavailable`, `KeyUnavailable`,
`AuthenticationRequired`, `AuthenticationUnsupported`, `PinLocked`,
`UnsupportedAlgorithm`, `CertificateChanged`, `Backend{message}`. A provider **must**
return a typed refusal instead of an empty list or a fake success.

### Capabilities

| Provider | discovery | certificates | key association | authentication | signing | session | removal |
|---|---|---|---|---|---|---|---|
| `VendorPkcs11Provider` | yes | yes | yes (CKA_ID, re-checked at login) | app PIN (or protected path) | RSA PKCS#1 v1.5 digest | yes | yes |
| `WindowsCryptoProvider` | yes (store) | yes (`CurrentUser\My`, read-only) | yes (key property) | OS/vendor prompt only | RSA PKCS#1 v1.5 digest | yes | best effort |
| `NativePcscProvider` | yes | **no** | **no** | **none** | **none** | **no** | yes (status poll) |

`NativePcscProvider` is deliberately not a stub that pretends: `certificates()` and
`open_session()` return `NativeUnavailable` with the adapter's own reason
(`ApplicationUnconfirmed`, `CredentialsUnavailable`, ...). It has no PIN path at all —
every `Credential` variant except `None` is rejected before any card command, and it
never sends an APDU.

## 3. Implementations

**VendorPkcs11Provider** (`vendor.rs`) wraps `token::discovery` (`tokens_for` /
`certificates_for`, which run the untrusted DLL in the isolated worker) and
`token::pkcs11`. `open_session` validates the token (removed, PIN locked), stores the PIN
zeroised, and delegates signing to the existing `pkcs11::sign_digest` (which logs in,
signs with `CKM_RSA_PKCS`, logs out and verifies). Certificate/key association is by
`CKA_ID`; because many tokens hide `CKA_PRIVATE` objects before login,
`association_verified` records only what was observed, and the real check happens after
login at signing time.

**WindowsCryptoProvider** (`windows.rs`) wraps `certstore::personal()` and
`StoreCert::sign_digest`. It exists only because that backend is already production
verified. It rejects an application PIN (`AuthenticationUnsupported`) before touching the
store; the only accepted credential is the OS prompt (`Credential::OsDialog`).

**NativePcscProvider** (`native.rs`) wraps `token::native::discover_devices()` only. It
reports `DEVICE_DETECTED` plus `PROTOCOL_CANDIDATE` for the verified ATR family and the
blocker from the registry. It cannot sign.

## 4. Capability registry and selection

Module: `src/token/provider/registry.rs`.

* `family_for_atr` knows exactly one family from recorded evidence: Feitian
  ePass2003/FTCOS (FPT-CA), ATR mask from OpenSC's public table.
* `assess(devices, vendor_available, policy)` emits the gate vocabulary:
  `DEVICE_DETECTED`, `PROTOCOL_CANDIDATE`, `NATIVE_PROTOCOL_CONFIRMED`,
  `NATIVE_CERTIFICATE_AVAILABLE`, `NATIVE_SIGNING_AVAILABLE`,
  `VENDOR_MIDDLEWARE_AVAILABLE`, `MIDDLEWARE_REQUIRED`, `UNSUPPORTED_DEVICE`.
* `NATIVE_CERTIFICATE_AVAILABLE` requires `NativeStatus::is_available()` **and** a
  provider that actually evaluated the device. An unevaluated device (a vendor token) is
  never promoted.
* `SelectionPolicy::{product, native_only}` is the only switch. Native-only refuses
  vendor fallback and sets `policyRefusal`; product operation selects vendor, marks
  `fallbackUsed: true`, and the UI shows it.
* `unified_status()` scans the providers and returns `UnifiedStatus` for the desktop.

Compiled `native-only` feature (`Cargo.toml`) makes native-only the default for the
diagnostic package; `DIGICORE_ALLOW_VENDOR_FALLBACK=1` is the only escape. In a normal
build `DIGICORE_NATIVE_ONLY=1` enables the same policy for a test session.

## 5. Desktop integration

`app/src-tauri/src/commands.rs`:

* `scan_tokens()` now discovers devices and enumerates certificates through
  `VendorPkcs11Provider`, so the live certificate path uses the same contract the
  registry reports on. Signing still goes through `Identity::open_token` /
  `pkcs11::sign_digest`; no signing code moved.
* New command `provider_status` returns `registry::unified_status(SelectionPolicy::from_env())`.
  It performs discovery only: no authentication, no APDU, no signing.

Frontend:

* `app/src/ipc/api.ts` carries `CapabilityState`, `ProviderKind`, `DeviceAssessment`,
  `UnifiedStatus`.
* `useProviderStatus()` refreshes every 30 s and is invalidated on every
  connect/disconnect event and certificate scan (`app/src/lib/usb.ts`).
* `CertificatesView` renders the always-running desktop agent, provider availability,
  per-reader capability chips, the selected provider and the visible fallback. The
  native blocker is shown in user language; the technical detail stays in the tooltip.

## 6. Security boundaries preserved by the integration

* A page-supplied PIN is never used (see `M6_SECURITY_VALIDATION.md`); the provider
  credential is the PIN typed in the desktop prompt.
* The native provider has no authentication and no APDU path.
* The Windows store enumeration opens the store read-only (M6 fix), so it cannot write.
* No HTTP/WebSocket route forwards APDU bytes; the M5 adapter remains the only place
  that can construct card commands, and nothing in the product calls it.

## 7. File map

| File | Change |
|---|---|
| `src/token/provider/mod.rs` | contract, capabilities, errors, credential redaction |
| `src/token/provider/vendor.rs` | vendor PKCS#11 adapter + session |
| `src/token/provider/windows.rs` | Windows store adapter + session |
| `src/token/provider/native.rs` | PC/SC adapter (refusals, no PIN) |
| `src/token/provider/registry.rs` | family registry, policy, `unified_status` |
| `src/token/discovery/mod.rs` | `tokens_for` / `certificates_for` per-module probes |
| `src/token/pkcs11.rs` | `private_key_visible` (observation only) |
| `src/token/windows_store.rs` | read-only store open + regression test |
| `src/ctsign/api.rs` | duplicate-Host, `null` Origin, JSON media type |
| `src/esign/bridge.rs` | web PIN removed from the credential path |
| `app/src-tauri/src/commands.rs` | provider-backed scan + `provider_status` |
| `app/src/...` | capability UI, PIN warning, provider status query |
| `tests/security_regression.rs` | M6-D regression suite |

## 8. Explicit non-goals

* No native certificate read, no SCP01 authentication, no native signing — these remain
  gated by G4/G5/G6 (G4 now has hardware evidence; G5/G6 do not).
* No new APDU command, no key handling, no vendor key extraction.
* No claim that PC/SC discovery implies certificate access.
