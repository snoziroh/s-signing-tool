# M4 — Gate decision

Date: 2026-10-30. Branch `feature/native-token-engine`, HEAD `0be60f4`, uncommitted
working tree preserved. No commit, no token modification, no PIN, no signing.

## 1. Result

| Gate | Status | Evidence | Why |
|---|---|---|---|
| **M4-G1** OpenSC driver | **PASS** | `M4_OPENSC_BUILD_REPORT.md` | Pinned `7531abd` built x64 with `/DENABLE_OPENSSL` + `/DENABLE_SM`; `opensc-tool --list-drivers` lists `epass2003`; `--info` reports `pcsc openssl`; driver object compiled and linked |
| **M4-G2** FPT reference transport | **PASS** | `M4_FPT_TRANSPORT_TRACE.md` | 9 PC/SC entry points, 43 `SCardTransmit`, 3 identical runs, in-process, no helper process; data returned by SM-wrapped READ BINARY |
| **M4-G3** Protocol identification | **BLOCKED** (protocol half satisfied) | `M4_PROTOCOL_CORRELATION.md` | The plain prologue (`00CA0186` → `80500000` → `84820300`) and the `CLA 0x0C` envelope match `card-epass2003.c` exactly, but the device-specific **application** layer is encrypted inside SM and remains unverified |
| **M4-G4** Native certificate read | **BLOCKED** | `M4_NATIVE_CERTIFICATE_READ_REPORT.md` | No native APDU was sent; no credentials to open SCP01; no authorization for a hardware experiment |

Gates are independent: a successful build (G1) does **not** imply a native read (G4).

## 2. The decisive new finding

The reason the installed OpenSC never offered the `epass2003` driver is now proven, not
hypothesised:

* `ctx.c:122-128` registers `epass2003` only under `#ifdef ENABLE_OPENSSL` **and**
  `#ifdef ENABLE_SM`;
* Windows `SM_DEF` is unconditional, but `ENABLE_OPENSSL` is enabled only when vcpkg
  provides `libcrypto.lib` (or the commented manual line is edited);
* the installed binary reports `Enabled features:pcsc`, and `Make.rules.mak:101` appends
  `openssl` to that string **only** when `OPENSSL_DEF` is set. The installed build
  therefore had no `ENABLE_OPENSSL`, so neither `entersafe` nor `epass2003` could exist —
  consistent with both being absent from its driver list.

A conforming build was then produced and does register the driver.

## 3. What the hardware evidence changed

1. The vendor middleware really uses Windows PC/SC — proven by a process-scoped WinSCard
   shim, not by imports.
2. Certificate enumeration is a live card operation over **SCP01**: INITIALIZE UPDATE and
   EXTERNAL AUTHENTICATE succeed before any file command, and every later APDU carries
   `CLA 0x0C`.
3. Two unrelated implementations (FPT middleware, OpenSC source) use the **same**
   handshake encoding for this token.
4. Therefore the remaining obstacle is **not** protocol knowledge. It is (a) the
   credentials needed to open the secure channel and (b) verification of the application
   layout hidden behind it.

## 4. Residual risks recorded (not fixed in M4)

| Risk | Position |
|---|---|
| Diagnostic build is ATR-compatible and would auto-select `epass2003` | documented; build kept outside `PATH`; only `--list-drivers` was run |
| OpenSC `epass2003` authenticates with built-in keys `01..10` | prohibited for use; recorded as the reason the driver must not touch the card |
| CTSIGN CORS still allows any origin | kept for legacy portals; mitigated by the new Host check (DNS rebinding) |
| PIN can be supplied by the page | bounded and control-character-free now; still secondary to the desktop prompt |
| Vendor DLL still bundled and used by default | intentionally unchanged until native compatibility is confirmed |

## 5. One concrete next action per blocked gate

| Gate | Next action |
|---|---|
| **G3** | Ask FPT/Feitian for the device's supported read procedure (AID, PKCS#15 layout, SM policy) or approve the single plain `00 CA 01 86 00` observation so the `SM_PLAIN` branch can be decided from bytes 14/16. |
| **G4** | Obtain legitimate secure-channel credentials (or a vendor-documented unauthenticated read path), then implement the SCP01 adapter with published vectors and run the read under explicit approval. |

## 6. Repository state

Modified: `.gitignore` (research workspace), `src/ctsign/api.rs` (Host guard + test),
`src/services.rs` (pass port), `src/esign/bridge.rs` (bounded PIN + test),
`tests/ctsign_contracts.rs` (Host header in contract tests). New (untracked, preserved):
`docs/native-engine/*`, `src/token/native*.rs`, `examples/m3_vendor_reference.rs`.
Research material, build trees, binaries and traces live in `.m4-research/` and the
session temp directory; both are excluded from Git and from the shipped application.
