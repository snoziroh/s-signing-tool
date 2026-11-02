# M7-R1 — real PKCS#11 hardware proof

Date: 2026-10-30. Device: Feitian FT ePass2003Auto. Card present in
`FT ePass2003Auto 0`; ATR
`3B9F958131FE9F006646530510523971DF00001500006D`.

This is a **real hardware read**. No PIN was entered, no login was attempted
and no signature was produced. The installer was never executed.

## Command

```powershell
cargo run --example embedded_probe -- "FT ePass2003Auto 0"
# or
digicore-signing-tool middleware-status
```

## Installer trust result

```json
{
  "path": "E:\\fptca_v4_installer.exe",
  "size": 1934664,
  "sha256": "9BA07368BFE8E0AB5990A4E262CEF3028989F68C66C4A316717DFB8B79A2ED55",
  "hashMatches": true,
  "sizeMatches": true,
  "signature": {
    "status": "valid",
    "signerSubject": "MOBILE-ID TECHNOLOGIES AND SERVICES JOINT STOCK COMPANY"
  },
  "signerMatches": true,
  "trusted": true
}
```

## Extracted module

Selected entry: `13:$_2_\fptca_v4.dll` (x64, canonical name), SHA-256
`d5fbf36d2a586fbcd2df69c10183f9e15c82801cc5ced5d8f35e017f7579188e`.
The worker loaded it from the per-candidate module directory:

```text
C:\Users\<user>\AppData\Local\Temp\digicore-mw-<pid>-<nonce>\modules\d5fb…9188e\fptca_v4.dll
```

The staging directory is deleted when the resolution returns. The module is
never loaded in the desktop process.

## Worker evidence

```json
{
  "protocol": 1,
  "workerArchitecture": "x86_64",
  "modulePath": "\\\\?\\C:\\Users\\…\\modules\\d5fb…9188e\\fptca_v4.dll",
  "moduleSha256Before": "d5fbf36d2a586fbcd2df69c10183f9e15c82801cc5ced5d8f35e017f7579188e",
  "moduleSha256After": "d5fbf36d2a586fbcd2df69c10183f9e15c82801cc5ced5d8f35e017f7579188e",
  "architecture": "x64",
  "peMachine": 34404,
  "functionListLoaded": true,
  "initialized": true,
  "finalized": true,
  "slots": [{ "slot": 1, "tokenPresent": true }],
  "token": {
    "slot": 1,
    "label": "FPT-CA Token",
    "manufacturer": "FPT Certification Authority",
    "model": "FPT-CA Token",
    "serial": "54042407232022",
    "loginRequired": true,
    "protectedAuthenticationPath": false,
    "userPinLocked": false
  },
  "certificates": [
    {
      "slot": 1,
      "label": "CKS - TEST's FPT Certification Authority SHA256 ID",
      "fingerprintSha256": "5d7418b7a512bd36b8da784a616518b49bac5eaf6650e28dd97f95a4c31484dd"
    },
    {
      "slot": 1,
      "label": "1111-cert",
      "fingerprintSha256": "af8250d616226461336375daeee2909fa79880a1992e30db6c6a89c16d575f08"
    }
  ],
  "error": null
}
```

Both certificate DERs parsed through `crypto::certificate::summary`; subjects
are `C=VN, ST=Hà Nội, CN=CKS - TEST, uid=CCCD:123456789` with FPT SHA-256
issuers. Serial decimal values:
`111660364561467435948456194577660762135` and
`111660364545542548050373706300608339364`.

## Baseline comparison

The existing vendor copy at
`app/src-tauri/target/release/pkcs11.stale-from-compatibility-build/fptca_v4.dll`
has the same SHA-256 (`d5fb…9188e`). A standalone worker probe of that copy
returned the same two fingerprints and the same token serial. The new
`ResolveOptions::reference_device()` requires this exact set; the live run
passed with both fingerprints.

Caveat: because the baseline copy is byte-identical to the extracted payload,
the comparison proves the USB extraction reproduces the vendor result; it is
not an independent middleware implementation. A clean-VM installed FPT
baseline remains a verification task.

## What counts as success

The run does **not** count any of these:

* an installed FPT module (none is installed on this machine);
* the Windows certificate store;
* a mock;
* a cached unrelated library;
* the stale compatibility-build copy as the source of the embedded run.

The embedded run selected the file from `digicore-mw-…\modules\…\fptca_v4.dll`,
whose hash was checked before and after the worker load, and whose path is
reported in the evidence.

## Not attempted

* PIN entry or user login.
* Private-key visibility after login.
* Signing any document or digest.
* Certificate chain/revocation validation for the read certificates.
* x86 embedded middleware (identified but not loaded).
