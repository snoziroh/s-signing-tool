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
