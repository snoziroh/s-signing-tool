# M6 — Provider compatibility & capability selection

Date: 2026-10-30. Live evidence captured with
`digicore-signing-tool provider-status` (read-only discovery; no PIN, no APDU).

## 1. Rule

A provider is selected from **verified capabilities**, never from a CA brand name or an
ATR alone. The gate vocabulary is fixed and each state is only reported when the
evidence exists:

| State | Earned when | Current FPT ePass2003Auto |
|---|---|---|
| `DEVICE_DETECTED` | PC/SC reports the reader with a card present | **yes** |
| `PROTOCOL_CANDIDATE` | ATR matches a family this build has evidence for | **yes** |
| `NATIVE_PROTOCOL_CONFIRMED` | A confirmed device profile (AID + SM policy) was used for a real exchange | no |
| `NATIVE_CERTIFICATE_AVAILABLE` | certificate DER actually read through the native provider | no |
| `NATIVE_SIGNING_AVAILABLE` | a native signature was produced and verified | no |
| `VENDOR_MIDDLEWARE_AVAILABLE` | at least one PKCS#11 module is discovered on this host | **yes** (10 modules) |
| `MIDDLEWARE_REQUIRED` | native certificate access is not proven | **yes** |
| `UNSUPPORTED_DEVICE` | no native access and no vendor middleware | no |

`NATIVE_CERTIFICATE_AVAILABLE` additionally requires that the native provider actually
evaluated the device (`NativeStatus::is_available()`); a vendor device that the PC/SC
provider did not see can never be promoted.

## 2. Known family registry

Only families with recorded evidence appear. An unknown ATR is not assumed compatible.

| Family | ATR mask source | Vendor compatibility | Native status | Evidence |
|---|---|---|---|---|
| Feitian ePass2003 / FTCOS (FPT-CA) | OpenSC public ePass2003 table | yes — `fptca_v4.dll` drove discovery and certificate enumeration (M1–M4) | blocked: `application_unconfirmed` | M4 vendor trace, M5 adapter, M6 G4 probe |

Adding a family requires: device record, ATR mask from a public/vendor source, a
vendor-reference read, and (for a native promise) a confirmed AID/SM/layout plus
legitimate credentials. Nothing in the registry is inferred from a model name.

## 3. Selection matrix

`providers.usable` is the list the current **policy** permits; `selected` is the first
usable entry (native is preferred once it is real). `fallbackUsed` is always visible.

| Native access | Vendor middleware | Policy | usable | selected | fallback |
|---|---|---|---|---|---|
| unavailable | installed | product | `[VendorPkcs11]` | vendor | **true** |
| unavailable | installed | native-only | `[]` | none + `policyRefusal` | false |
| unavailable | missing | product | `[]` | none | false |
| unavailable | missing | native-only | `[]` | none + refusal | false |
| available | installed | product | `[NativePcsc, VendorPkcs11]` | native | false |
| available | installed | native-only | `[NativePcsc]` | native | false |

The vendor path is never *silently* chosen: the assessment always carries
`fallbackUsed: true`, and the desktop UI renders "native chưa hỗ trợ nên dùng phần mềm
hãng".

### Feature flag

* Compiled `native-only` feature: the diagnostic package starts in native-only policy.
  `DIGICORE_ALLOW_VENDOR_FALLBACK=1` is the only override and is deliberate.
* `DIGICORE_NATIVE_ONLY=1` (runtime) and the CLI `provider-status --native-only` enable
  the same policy for a test session without rebuilding.

Native-only acceptance tests must use one of these; a plain `cargo run` is product
policy and would fall back.

## 4. Live result on the reference machine

Product policy (`provider-status`):

```json
{
  "nativeOnly": false,
  "providers": [
    {"provider": "vendor_pkcs11", "available": true, "detail": "10 PKCS#11 module(s) discovered"},
    {"provider": "native_pcsc", "available": true, "detail": "PC/SC: 1 card(s) present"},
    {"provider": "windows_crypto", "available": true, "detail": "CurrentUser\\My enumerates read-only"}
  ],
  "readers": [{
    "reader": "FT ePass2003Auto 0",
    "atrHex": "3B9F958131FE9F006646530510523971DF00001500006D",
    "family": "Feitian ePass2003 / FTCOS (FPT-CA)",
    "states": ["DEVICE_DETECTED", "PROTOCOL_CANDIDATE",
               "VENDOR_MIDDLEWARE_AVAILABLE", "MIDDLEWARE_REQUIRED"],
    "nativeBlocker": "application_unconfirmed",
    "usable": ["vendor_pkcs11"],
    "selected": "vendor_pkcs11",
    "fallbackUsed": true,
    "policyRefusal": null
  }]
}
```

Native-only policy (`provider-status --native-only`), same device:

```json
{
  "nativeOnly": true,
  "readers": [{
    "states": ["DEVICE_DETECTED", "PROTOCOL_CANDIDATE",
               "VENDOR_MIDDLEWARE_AVAILABLE", "MIDDLEWARE_REQUIRED"],
    "usable": [],
    "selected": null,
    "fallbackUsed": false,
    "policyRefusal": "native-only diagnostics: vendor fallback is disabled and native certificate access is unavailable (the card application identifier is not confirmed)"
  }]
}
```

The required M6-C statement is therefore satisfied by direct observation: **PC/SC
detected, vendor-provider compatible, not native-certificate capable** — and native-only
mode refuses rather than falling back.

## 5. What each provider is allowed to claim

| Claim | Vendor | Windows store | Native |
|---|---|---|---|
| "certificates can be read" | yes, when a token is enumerated | yes, `CurrentUser\My` read-only | **no — typed refusal** |
| "certificate ↔ key association" | CKA_ID (visibility observed; re-checked at login) | key property present | n/a |
| "authentication" | app PIN / protected path | OS/vendor prompt only | **none** |
| "signing" | RSA PKCS#1 v1.5 digest | RSA PKCS#1 v1.5 digest | **none** |
| "removal detection" | slot disappears | certificate disappears (best effort) | reader/card status poll |

No provider reports a capability it does not implement. In particular the native
provider returns `NativeUnavailable { reason }` instead of an empty certificate list, so
an empty list can only ever mean "the card really has no certificates".

## 6. Gaps (honest)

* No native certificate read exists; G6 remains BLOCKED.
* The Windows store provider cannot prove which physical token a certificate belongs to;
  it is a certificate source, not a device source. The UI pairs it with the vendor
  certificate by serial.
* The vendor provider's `associate_key` can only observe a private-key object that is
  visible before login; the authoritative check remains the post-login lookup in
  `pkcs11::sign_digest`.
* ATR-family knowledge is narrow on purpose. Unknown cards are reported as
  `DEVICE_DETECTED` (plus `UNSUPPORTED_DEVICE` when no middleware exists), not guessed.
