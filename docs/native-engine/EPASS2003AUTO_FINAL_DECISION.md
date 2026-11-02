# FT ePass2003Auto — final feasibility decision

Date: 2026-10-30. Branch: `feature/native-token-engine`.
Reference unit: `FT ePass2003Auto 0`, ATR
`3B9F958131FE9F006646530510523971DF00001500006D`, T=1.
Decision owner: DigiCore native-engine investigation.

## Decision: C — VENDOR_MIDDLEWARE_REQUIRED

No Windows CSP/KSP route and no native read route is verified for this token. The
supported product route remains the vendor PKCS#11 middleware (FPT `fptca_v4.dll`) with
the existing signing flow. FPT ePass2003Auto-specific native research is frozen until the
vendor supplies the missing protocol/credential data or a matching signed Windows
minidriver is proven in an isolated test.

This is a decision about **evidence and policy**, not a claim that the device is
absolutely impossible to support by other means. A dormant Windows-minidriver candidate
is documented in §6; it is not a current route.

## 1. Why not A — WINDOWS_PROVIDER_AVAILABLE

The full evidence is in `WINDOWS_PROVIDER_INVESTIGATION.md`. In summary:

| Potential Windows route | Evidence | Why it does not qualify |
|---|---|---|
| FPT-CA Token KSP V4.0 | Registered under `HKLM\SYSTEM\CurrentControlSet\Control\Cryptography\Providers`, `Image=fptca_v4.dll` | DLL is **missing** from `System32` and `SysWOW64`; `certutil -csplist` returns `NTE_PROV_DLL_NOT_FOUND`; no FPT install/service. It is an orphaned registration, not a provider. |
| OpenSC minidriver for `ePass2003` | Calais entry exists, ATR mask matches, DLL is signed and 64-bit | Installed OpenSC runtime lists **no `epass2003` driver**; the minidriver contains `pkcs15-epass2003.c` but not `card-epass2003.c`/the card driver. Registered but not functional. |
| Microsoft Base Smart Card CSP / Microsoft Smart Card KSP | Present | Generic plumbing only; no matching card module for this ATR. `msclmd.dll` is the generic "Identity Device" module, not an ePass2003 module. |
| Windows Update EnterSafe ePass2003 minidriver | A 2015 signed package exists; INF Calais ATR/mask **matches** the observed ATR | Package is not installed; its only PnP hardware ID is `SCFILTER\CID_8FFB456D-...`, while this device is `SCFILTER\CID_E7459690-...` and stays on `scunknown.inf`. Manual `DefaultInstall` would write/overwrite the Calais `ePass2003` mapping, which is prohibited. |
| Certificate store (`CurrentUser\My`) | 11 certificates enumerate read-only | No token certificate; the only FPT-CA certificate present has a **software** key provider (`Microsoft Enhanced Cryptographic Provider v1.0`), not a smart-card KSP. |

The catalog candidate is the strongest piece of evidence for A: its ATR mask is exactly
the OpenSC mask and the observed ATR satisfies it. But a matching ATR is not a matching
PnP identity, and the package is from 2015 with no ePass2003Auto-specific statement. It
cannot be installed by normal PnP on this unit, and forcing it is outside policy. A is
therefore **not established**.

## 2. Why not B — NATIVE_READ_PATH_POSSIBLE

The full policy audit is in `HARDWARE_POLICY_RESULT.md`. In summary:

| Question | Evidence | Result |
|---|---|---|
| Can the card be read without authentication? | M6/G4: one approved `00 CA 01 86 00` returned `9000`, 32 bytes, `data[14]=0x84`, `data[16]=0x01` | One object is readable plain; OpenSC's `SM_PLAIN` condition (`0x84`/`0x00`) is **not** met. |
| Does that prove a plain certificate path? | No `SELECT`/`READ BINARY` was sent; no AID, layout or certificate was read | No. |
| Are legitimate SCP01 credentials available? | G5 blocked; no vendor key material or provisioning procedure | No. |
| Is the application layout known? | G3 blocked; the vendor trace shows `CLA 0x0C` SM-wrapped reads, inner APDUs unknown | No. |
| Is there a safe test route? | No non-production token/test environment; default keys prohibited; retry-counter policy undocumented | No. |

The observed `data[16]=0x01` is consistent with the driver's `SM_SCP01` constant, but the
vendor's field semantics are not documented. What is defensible is narrower: the card did
not report the plain condition OpenSC uses, and the vendor middleware establishes SCP01
before reading. A plain certificate read is **unproven**, not proven impossible.

B is therefore **not established**.

## 3. Why C — VENDOR_MIDDLEWARE_REQUIRED

C is defined as: no verified native read path and no legitimate authentication mechanism.
Both conditions hold:

* no native certificate DER exists (G6 blocked);
* no legitimate SCP01 credentials or provisioning mechanism exist (G5 blocked);
* no Windows CSP/KSP provider is functional for this token (A not established);
* the vendor PKCS#11 path is the only route that has actually enumerated the two
  certificates on this unit (M1–M4), and it is the route the product preserves.

C is the only evidence-based outcome. It does **not** mean:

* the card is broken, locked or permanently unsupported;
* no Windows minidriver exists anywhere (one does exist, but it does not match this
  unit's PnP CID and is not installed);
* the ATR family is incompatible in principle;
* the FPT DLL must be redistributed forever (its licence is still unresolved);
* the native engine should be deleted.

## 4. What is frozen

Freeze applies to **FPT ePass2003Auto-specific native research**, not to the product:

1. No further APDU probes against the reference token, including GET DATA,
   SELECT/READ BINARY, INITIALIZE UPDATE, EXTERNAL AUTHENTICATE, VERIFY or PSO.
2. No native certificate read or native signing attempt.
3. No PIN entry, no default-key attempt, no key search, no SCP01 credential guessing.
4. No firmware change, provisioning, reset or personalisation.
5. No driver installation, INF `DefaultInstall`, `pnputil /add-driver`, Calais/CNG
   registry edit, or copying `fptca_v4.dll` into `System32`.
6. No extension of `examples/m5_get_data_86.rs` into a multi-command tool. It stays the
   single-command M5 diagnostic, disabled by default.
7. No claim in the UI, docs or packaging that this token has native certificate or
   signing capability.

The existing native code remains in place, but it must continue to refuse certificate
access with a typed reason (`application_unconfirmed`) and must not silently fall back to
a vendor path. The FPT DLL is not removed, and the working vendor signing flow is not
changed.

## 5. What continues

1. **Vendor PKCS#11 compatibility remains supported** for this token. The product policy
   keeps `fallbackUsed: true` and selects the vendor provider when it is installed.
2. **The native engine continues for other device families.** New families may be added
   only with a device record, a verified ATR/profile, a real read path and, where needed,
   legitimate credentials. No ePass2003Auto-specific work is required to proceed.
3. **The native-only diagnostic package remains a diagnostic**, not a release claim for
   FPT-CA. It must keep refusing this device.
4. **The vendor request remains open.** `M6_VENDOR_INTEGRATION_REQUEST.md` already asks
   for the AID, SM policy, certificate layout, legitimate provisioning, retry/recovery
   policy, distribution licence and a non-production token. Add one specific question:
   *does Feitian/FPT provide an ePass2003Auto Windows minidriver whose PnP CID is
   `SCFILTER\CID_E7459690-...` (or an installer that maps this ATR) and which supports
   Windows 11?*
5. **The compatibility matrix and provider status stay truthful**: this device is
   `DEVICE_DETECTED` + `PROTOCOL_CANDIDATE` + `VENDOR_MIDDLEWARE_AVAILABLE` +
   `MIDDLEWARE_REQUIRED`, never `NATIVE_CERTIFICATE_AVAILABLE`.

## 6. Dormant Windows-minidriver candidate (not a current route)

The Microsoft Update Catalog contains a signed 2015 EnterSafe ePass2003 minidriver with:

* Calais ATR/mask matching this token;
* `Crypto Provider = Microsoft Base Smart Card Crypto Provider`;
* `KSP = Microsoft Smart Card Key Storage Provider`;
* card module `eps2003csp11.dll`.

It is dormant because:

* its PnP model is `SCFILTER\CID_8FFB456D-...`, not this device's
  `SCFILTER\CID_E7459690-...`;
* it is not installed, and this device is on `scunknown.inf`;
* its INF `DefaultInstall` would add/overwrite the Calais `ePass2003` entry, which is a
  forced registration (prohibited);
* the package is from 2015 and has no ePass2003Auto-specific support statement;
* it has not been tested against this firmware, and it may use a secure-channel policy
  that differs from the FPT deployment.

It becomes a valid route only through the test in §7, not by copying files or editing
the registry on the production machine.

## 7. Reopening criteria

Reopen FPT ePass2003Auto-specific native work only if at least one of these is true:

1. **Vendor protocol package:** FPT/Feitian confirms the ePass2003Auto firmware, AID,
   certificate/PKCS#15 layout, SM policy and a legitimate SCP01 provisioning mechanism,
   with a non-production token and permission to test.
2. **Vendor Windows minidriver:** Feitian/FPT supplies a signed minidriver that matches
   this PnP CID or an installer that maps this ATR, supports Windows 11, and is tested in
   a disposable VM with a non-production token. Acceptance requires a token certificate
   in `CurrentUser\My`, a verified CNG/CAPI signature, and no FPT PKCS#11 module loaded.
3. **Documented unauthenticated read:** the vendor supplies a firmware-specific,
   documented plain read procedure and file layout, and a separate hardware approval is
   granted. A single `GET DATA 9000` is not enough.
4. **Firmware change:** a vendor-approved firmware update changes the SM policy, with a
   test token and a rollback plan.

Every route still forbids default keys, PIN guessing, authentication bypass, firmware
modification and secret extraction.

## 8. Residual unknowns

* Whether the 2015 EnterSafe minidriver actually supports the ePass2003Auto firmware's
  certificate layout and secure channel.
* Whether the ePass2003Auto's PnP CID can ever match a vendor package without a firmware
  change (the Calais mask ignores ATR bytes 12–14 and 18–22; the PnP CID is a separate
  device identity).
* Whether the FPT deployment uses per-unit SCP01 keys or a common vendor key. The project
  will not test this by guessing.
* Whether the vendor will license redistribution of `fptca_v4.dll`; this is a packaging
  question, separate from technical feasibility.
* Whether a future Windows release changes the inbox smart-card stack in a way that
  affects the generic CCID path.

## 9. Verification

Documentation-only milestone; no product code path was changed. Regression run:

| Command | Result |
|---|---|
| `cargo test --all-targets` | **151 passed, 3 ignored, 0 failed** (same totals as M6; see `M6_REGRESSION_REPORT.md` for the baseline) |
| `examples/m5_get_data_86.rs` | Compiled as a test target; **not executed** |
| Hardware operations | **none in this task** |

The three ignored tests are unchanged: SoftHSM (needs a provisioned synthetic token), the
PDF external-output writer, and the cross-architecture vendor worker.

## 10. Claims not made

* No native certificate read, no native authentication, no native signature.
* No Windows CSP/KSP route for this token.
* No CA-wide compatibility.
* No statement that ePass2003Auto support is impossible.
* No statement that the 2015 Windows Update package is safe or compatible with this
  firmware; it is an untested candidate.
* No authorisation to redistribute the FPT DLL.
* No production-readiness claim from compilation or from the vendor DLL.

## Vietnamese summary

**Quyết định: C — VENDOR_MIDDLEWARE_REQUIRED.**

Không có Windows CSP/KSP nào đang hoạt động cho đúng thiết bị này: KSP của FPT đã đăng ký
nhưng thiếu `fptca_v4.dll`; OpenSC có đăng ký ATR nhưng bản cài đặt không có driver thẻ
ePass2003; gói minidriver EnterSafe trên Windows Update có ATR khớp nhưng PnP CID không
khớp (`8FFB456D` so với `E7459690`) nên không được cài tự động, và cài thủ công sẽ là ghi
đè mapping Calais — bị cấm. Phía native: lệnh `00 CA 01 86 00` đã được chạy có phê duyệt
ở M6, trả `9000`, 32 byte, `data[14]=0x84`, `data[16]=0x01`; điều kiện `SM_PLAIN` của
OpenSC không đạt, không có chứng thư native, không có thông tin AID/layout và không có
credential SCP01 hợp lệ.

Vì vậy: đóng băng nghiên cứu native riêng cho ePass2003Auto, giữ nguyên FPT DLL và luồng
ký hiện tại, tiếp tục Native Engine cho các họ thiết bị khác. Đây không phải kết luận
"bất khả thi tuyệt đối"; nếu FPT/Feitian cung cấp minidriver khớp CID hoặc bộ protocol/
credential chính thức, mở lại theo tiêu chí ở §7.
