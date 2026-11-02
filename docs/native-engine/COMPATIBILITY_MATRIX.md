# Compatibility

| Family | Evidence | Native capability | Limit |
|---|---|---|---|
| FTCOS/ePass2003 ATR candidate | Public OpenSC mask; observed ATR matches | PC/SC inventory | Firmware/application unknown; no cert/auth/sign adapter |
| Other devices | None | PC/SC inventory only | No protocol claim |

No CA-wide compatibility or native signing support is claimed.

## M2 evidence update

| Family | Source evidence | Hardware confirmed | Native capability |
|---|---|---|---|
| FTCOS/ePass2003 candidate | OpenSC pinned driver mask and init; see M2_PROTOCOL_VERIFICATION | PC/SC ATR/T1 only (prior baseline) | Internal transport/parser primitives only; protocol and certificate read blocked |

Other firmware, application, secure-channel keys, certificate layout and access permissions are unknown.

## M3 evidence

| Target | Verified | Remaining |
|---|---|---|
| FT ePass2003Auto | PC/SC reader present; ATR/T1 observed; FPT public PKCS#11 yields two DER; FPT DLL imports WinSCard | runtime transport call attribution, firmware/application, secure channel and native access unknown |
| Installed OpenSC 0.27.1.1146 | ePass driver absent from runtime list; only pcsc feature advertised | object-code presence and compile flags not independently established; no ePass initialization attempted |

## M4 evidence

| Target | Verified at M4 | Not verified |
|---|---|---|
| FT ePass2003Auto (`3B9F9581…6D`, T=1) | ATR matches the OpenSC `epass2003` mask **byte for byte** within the mask, so the driver would be selected automatically; the vendor middleware drives the card through SCP01 (`00CA0186` → `80500000` → `84820300`) and then `CLA 0x0C` wrapped SELECT/READ BINARY, all in-process over Windows PC/SC | inner APDU parameters, AID, file layout, PKCS#15 objects, and any read without a secure channel |
| Diagnostic OpenSC build (`G1`) | Built from pinned `7531abd` with `ENABLE_SM` + `ENABLE_OPENSSL`; `epass2003` present in `--list-drivers`; see `M4_OPENSC_BUILD_REPORT.md` | hardware use of the driver — prohibited, because `init` authenticates with built-in key material |
| FPT PKCS#11 reference (`G2`) | 9 PC/SC entry points, 43 `SCardTransmit` calls, 3 identical runs, no helper process, certificate payloads returned as SM-wrapped READ BINARY; see `M4_FPT_TRANSPORT_TRACE.md` | whether its internal credentials are the same as OpenSC's built-in keys (deliberately not tested) |
| Protocol family (`G3`) | The plain prologue and the `CLA 0x0C` envelope are identical to `card-epass2003.c`; two independent clients agree | device-specific **application** compatibility, which is hidden behind SM |
| Native certificate read (`G4`) | nothing new — no native APDU was sent | real X.509 DER through a native-only path |

Compatibility is therefore established at **transport and session-protocol level**, and
explicitly **not** at application/file-layout level. No vendor DLL is removed, and no
native read or signing claim is made.

## M6 evidence (provider and capability states)

| Target | Verified at M6 | Provider selected | Native certificate |
|---|---|---|---|
| FT ePass2003Auto (`3B9F9581…6D`, T=1) | PC/SC card present; ATR family match; 10 PKCS#11 modules discovered; read-only G4 probe `9000`, 32 bytes, `0x84`/`0x01` (SM_PLAIN not reported ⇒ secure channel required) | vendor PKCS#11, `fallbackUsed: true` | **not available** (`application_unconfirmed`) |
| Windows certificate store (`CurrentUser\My`) | 11 certificates with a private-key property, enumerated read-only; no PIN prompt during enumeration | Windows store (vendor CSP/KSP) | n/a |
| Native-only diagnostic policy | same device, `usable: []`, `selected: null`, explicit `policyRefusal` | none (no fallback) | **not available** |
| Any other ATR | PC/SC detection only; `UNSUPPORTED_DEVICE` when no middleware exists | vendor when middleware is installed | no claim |

Provider capability matrix (full detail in `M6_PROVIDER_COMPATIBILITY.md`):

| Capability | Vendor PKCS#11 | Windows store | Native PC/SC |
|---|---|---|---|
| discovery | yes | yes | yes |
| certificate enumeration | yes | yes | **no (typed refusal)** |
| certificate→key association | CKA_ID, re-checked at login | key property present | no |
| authentication | app PIN / protected path | OS prompt only | **none** |
| signing (RSA PKCS#1 v1.5 digest) | yes | yes | **no** |
| removal detection | slot disappears | best effort | status poll |

No CA-wide native compatibility is claimed. The native-only package is a diagnostic
variant and must not be published as FPT-CA compatible until G6 and real signing
validation pass. The vendor DLL is no longer tracked in Git; a compatibility bundle
requires a local, authorised copy (see `M6_PACKAGING_REPORT.md`).

## Final feasibility decision — 2026-10-30

This section is the current planning status for the reference FPT unit. The historical
M2–M6 rows above remain as evidence and are not retracted.

| Route | Evidence on this host | Available? | Limit |
|---|---|---|---|
| Windows PnP reader | `USB\VID_096E&PID_080A&MI_01`, Microsoft `wudfusbcciddriver.inf` | **yes, generic CCID** | No vendor function driver |
| Windows smart-card child | `SCFILTER\CID_E7459690-...`, `scunknown.inf`, `GenericDriverInstalled=True` | **generic only** | No matching card minidriver |
| Windows Calais registration | `ePass2003` → OpenSC `opensc-minidriver.dll`, ATR mask matches | **registered, not functional** | Installed OpenSC has no `epass2003` card driver; `opensc-tool --list-drivers` lacks it |
| Windows CSP/KSP | Microsoft Base Smart Card CSP / Microsoft Smart Card KSP present | **plumbing only** | Need a matching card module; none functional |
| FPT-CA KSP V4.0 | Registered, `Image=fptca_v4.dll` | **no** | DLL missing; `certutil -csplist` → `NTE_PROV_DLL_NOT_FOUND`; do not repair |
| Windows Update EnterSafe ePass2003 minidriver | Signed 2015 package; Calais ATR/mask matches; PnP model `SCFILTER\CID_8FFB456D-...` | **not installed / not matched** | This device is `CID_E7459690-...`; manual `DefaultInstall` would force a Calais mapping — prohibited |
| Windows certificate store | `CurrentUser\My` enumerates read-only | **store yes, token no** | No token certificate; FPT test cert uses a software provider |
| Native PC/SC read | G4: `9000`, 32 bytes, `data[14]=0x84`, `data[16]=0x01` | **no certificate read** | OpenSC `SM_PLAIN` condition (`0x84`/`0x00`) not met; AID/layout and SCP01 credentials unknown |
| Vendor PKCS#11 | FPT `fptca_v4.dll` enumerated two certificates (M1–M4) | **yes, with local vendor DLL** | Licence/redistribution unresolved; native engine still refuses |

Final status: **`VENDOR_MIDDLEWARE_REQUIRED`** (decision C). The device is
`DEVICE_DETECTED` + `PROTOCOL_CANDIDATE` + `VENDOR_MIDDLEWARE_AVAILABLE` +
`MIDDLEWARE_REQUIRED`; it is **not** `NATIVE_CERTIFICATE_AVAILABLE`. The Windows
minidriver candidate is dormant pending a vendor package that matches this PnP CID or an
isolated, approved test; the native read path is unproven, not proven impossible. See
`EPASS2003AUTO_FINAL_DECISION.md`, `WINDOWS_PROVIDER_INVESTIGATION.md` and
`HARDWARE_POLICY_RESULT.md`.

No FPT ePass2003Auto-specific native research is planned. Other device families may be
added to the native engine under the existing evidence rules. The FPT DLL and the working
vendor signing flow are unchanged.

### M7-R1 update — USB-embedded middleware (2026-10-30)

The FPT reference unit now also has a **tested USB-embedded middleware route**:
the token's virtual CD-ROM is associated to the reader through PnP container IDs,
the pinned `fptca_v4_installer.exe` is found on the associated volume, its x64
`fptca_v4.dll` is extracted and hash-checked, loaded in an isolated worker, and
enumerates the same two certificates as the vendor baseline. This does not make
the native path available and does not change the `VENDOR_MIDDLEWARE_REQUIRED`
classification; it adds a middleware *source* above bundled/installed. The
production extractor package, persistent cache rights, x86 evidence and visual
UI acceptance remain open. See `M7R1_GATE_DECISION.md`.
