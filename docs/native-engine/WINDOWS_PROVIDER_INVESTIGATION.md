# Windows provider investigation — FT ePass2003Auto

Date: 2026-10-30. Host: Windows 11 Home, build `10.0.26300`, x64.
Scope: read-only operating-system inspection of PnP identity, smart-card registration,
ATR mapping, CSP/KSP inventory, installed minidrivers and Windows Update driver
availability.

**No driver was installed, no registry mapping was created or changed, no
`certutil -scinfo` was run, no card connection or APDU was sent, and no PIN was
requested.** This document is evidence, not an installation procedure.

## 1. Result in one paragraph

There is **no functional Windows CSP/KSP path for this token on this host today**.
The reader is bound to Microsoft's generic CCID driver; the smart-card child is bound to
`scunknown.inf` ("Unknown Smart Card"). The only matching Calais ATR registration is
OpenSC's ePass2003 entry, but the installed OpenSC build has no ePass2003 card driver, so
that registration cannot be assumed to work. Feitian/EnterSafe does publish an ePass2003
smart-card minidriver on Windows Update, and its ATR mask **matches the observed ATR**,
but the package is not installed, its only PnP hardware ID is a different
`SCFILTER\CID_...`, and installing it manually would write a Calais mapping — explicitly
outside this task's policy. The FPT-CA KSP is registered but its DLL is missing, so it is
an orphaned registration, not a usable provider.

This is **not** proof that a Windows provider is impossible. It is proof that no valid
provider is present or automatically selected for this unit, and that the one catalog
candidate cannot be enabled without a controlled, separately approved test.

## 2. PnP identity

| Item | Value |
|---|---|
| PC/SC reader | `FT ePass2003Auto 0` |
| Reader PnP instance | `USB\VID_096E&PID_080A&MI_01\7&E64BD34&0&0001` |
| Reader hardware IDs | `USB\VID_096E&PID_080A&REV_1052&MI_01`, `USB\VID_096E&PID_080A&MI_01` |
| Reader compatible ID | `USB\COMPAT_VID_096e&Class_0b&SubClass_00&Prot_00` (CCID) |
| Bus-reported name | `ePass2003Auto` |
| Reader driver | `wudfusbcciddriver.inf`, Microsoft, `10.0.26100.9818` |
| Reader service | `WUDFRd` |
| Smart-card child | `SCFILTER\CID_E7459690-7792-4CA9-B4E1-232714B1A84D` |
| Smart-card compatible ID | `SCFILTER\CID_87D25E32-AC0D-4EF0-B1E0-502C6B7DFB77` |
| Smart-card driver | `scunknown.inf`, `ScUnknownCard_Install.NT`, Microsoft `10.0.26100.1` |
| `DEVPKEY_Device_GenericDriverInstalled` | `True` |
| Observed ATR | `3B9F958131FE9F006646530510523971DF00001500006D` |
| Protocol | T=1 (previously observed; unchanged) |

The USB composite device also exposes a mass-storage/CD-ROM interface
(`USB\VID_096E&PID_080A&MI_00`). That interface is unrelated to the smart-card
provider and was not mounted or executed.

Interpretation: Windows recognises the device as a standards-compliant CCID reader and a
generic smart card. It does **not** bind a vendor-specific smart-card function driver.
`scunknown.inf` is the generic fallback whose only model is
`SCFILTER\CID_87D25E32-AC0D-4EF0-B1E0-502C6B7DFB77`, not this card's
`SCFILTER\CID_E7459690-...`.

## 3. Calais smart-card registration and ATR mapping

`HKLM\SOFTWARE\Microsoft\Cryptography\Calais\SmartCards` contains 65 registrations on
this host. Only the following are relevant to this token:

| Calais name | Card module (`80000001`) | ATR | Installed by |
|---|---|---|---|
| `ePass2003` | `C:\Program Files\OpenSC Project\OpenSC\minidriver\opensc-minidriver.dll` | `3B9F958131FE9F006646530500000071DF000000000000` | OpenSC |
| `FTCOS/PK-01C` | same OpenSC minidriver | `3B9F958131FE9F0065465305000671DF00000000000000` | OpenSC |
| `Identity Device (Microsoft Generic Profile)` | `C:\Windows\System32\msclmd.dll` | none | Microsoft |

There is **no EnterSafe/FPT/Feitian Calais entry** for this ATR. The 32-bit
`WOW6432Node\Microsoft\Cryptography\Calais\SmartCards` hive has two entries
(`Identity Device` and one other) and **no** ePass2003/OpenSC entry, so a 32-bit
CryptoAPI client has no matching ePass registration at all.

### 3.1 Does the OpenSC registration match the ATR?

Yes. The OpenSC `ePass2003` entry uses a 23-byte masked ATR:

```
ATR     3B 9F 95 81 31 FE 9F 00 66 46 53 05 00 00 00 71 DF 00 00 00 00 00 00
mask    FF FF FF FF FF FF FF FF FF FF FF FF 00 00 00 FF FF 00 00 00 00 00 00
```

Observed ATR, with the don't-care bytes marked:

```
3B 9F 95 81 31 FE 9F 00 66 46 53 05 | 10 52 39 | 71 DF 00 | 15 00 00 6D
             bytes 0-11 match      |  ignored  |  match   |   ignored
```

So the registration is selected by ATR. **Selection is not capability.** The installed
OpenSC runtime does not contain a working ePass2003 card driver:

* `C:\Program Files\OpenSC Project\OpenSC\tools\opensc-tool.exe --list-drivers` lists
  `default`, `cardos`, `PIV-II`, `openpgp` and others, but **no `epass2003` and no
  `entersafe`**.
* The same runtime reports `Enabled features: pcsc` only. Per M4's pinned-source review,
  `epass2003` is compiled only when both `ENABLE_OPENSSL` and `ENABLE_SM` are defined;
  the installed build has neither `openssl` in its feature string nor the driver in its
  list.
* `opensc-minidriver.dll` is OpenSC `0.27.1.1146`, signed `Valid`, 1,436,968 bytes.
  Its embedded source-name strings include `pkcs15-epass2003.c` (PKCS#15 emulation) but
  **not** `card-epass2003.c`; strings for `epass2003_init`, `epass2003_match_card`,
  `epass2003_select_file` and `epass2003_decipher` are absent. `card-default.c` is
  present, as are many other card drivers.

Conclusion: the OpenSC registration exists but the matching card driver is not in the
installed module. It is a **registered provider without evidence of function**, not a
valid Windows provider. It was not invoked against the card, because doing so would risk
default-key SCP01 authentication and is prohibited by project policy.

## 4. CSP / KSP inventory

`certutil -csplist` on this host reports:

| Provider | Type / state |
|---|---|
| `Microsoft Base Smart Card Crypto Provider` | CSP, present |
| `Microsoft Smart Card Key Storage Provider` | KSP, present |
| `OpenSC CSP` | CSP, present (OpenSC install) |
| `FPT-CA Token Key Storage Provider V4.0` | KSP registered, **DLL not found** |
| `FPT-CA Token CSP V4.0` | alias of the FPT KSP registration |
| `Microsoft Software Key Storage Provider` | software KSP, present |
| `Microsoft Platform Crypto Provider`, `Microsoft Passport KSP` | TPM/Windows Hello, unrelated |
| `Microsoft Pluton Cryptographic Provider` | present, reports "Not implemented" |

The command ends with:

```
FPT-CA Token Key Storage Provider V4.0: Provider DLL could not be found.
CertUtil: -csplist command FAILED: 0x8009001e (NTE_PROV_DLL_NOT_FOUND)
```

### 4.1 The FPT KSP is orphaned

Registry:

```
HKLM\SYSTEM\CurrentControlSet\Control\Cryptography\Providers\
  FPT-CA Token Key Storage Provider V4.0\
    UM\00010001   Functions = KEY_STORAGE
    UM             Image = fptca_v4.dll
  Aliases = FPT-CA Token CSP V4.0
```

File checks:

| Path | State |
|---|---|
| `C:\Windows\System32\fptca_v4.dll` | **missing** |
| `C:\Windows\SysWOW64\fptca_v4.dll` | **missing** |
| Installed FPT/Feitian program or uninstall entry | **none found** |
| Running FPT/Feitian service or process | **none found** |

The only `fptca_v4.dll` copies on the machine are inside this repository and its
git-ignored research/build directories (`.m4-research`, `app/src-tauri/target`,
`vendor/fpt-ca`). They are not in the DLL search path used by the KSP registration.
Therefore the registered FPT KSP cannot be used, and repairing it by copying the DLL
into `System32` would be a registry/provider change outside this task and outside policy.

### 4.2 Microsoft's inbox providers are present but need a card module

`msclmd.dll` (Microsoft generic smart-card minidriver, `10.0.26100.9818`, signed
`Valid`) is present. `Usmartcard.dll` is not present at the checked path. The only
Microsoft Calais model is `Identity Device (Microsoft Generic Profile)`, which has no
ATR and is not an ePass2003 card module. `Microsoft Base Smart Card Crypto Provider` and
`Microsoft Smart Card Key Storage Provider` are the generic CSP/KSP plumbing; they still
need a matching minidriver for this ATR.

### 4.3 Certificate store

`CurrentUser\My` enumerates 11 certificates read-only. None is the token certificate:

* one FPT-CA test certificate exists, but its key provider is
  `Microsoft Enhanced Cryptographic Provider v1.0` (software), not a smart-card KSP;
* the other private-key certificates use `Microsoft Software Key Storage Provider` or
  `Microsoft Platform Crypto Provider`;
* no certificate reports `Microsoft Smart Card Key Storage Provider` or an FPT KSP.

The Windows store provider in this product (`provider-status`) reports
`windows_crypto: available` because it can open and enumerate the store. That is a
**store-level** capability, not proof that a token key is enrolled. M6 already recorded
this limitation; this investigation confirms it on the current host.

## 5. Windows Update availability

### 5.1 Catalog results

Searching the [Microsoft Update Catalog](https://www.catalog.update.microsoft.com/Search.aspx?q=ePass2003):

* `ePass2003` → five results, all EnterSafe/Feitian:
  * `EnterSafe - SmartCard - 11/4/2015 - 1.0.15.1104` (Windows 8.1; and Windows 10
    and later / Windows 10 Creators Update and later), 679 KB;
  * `EnterSafe - SmartCard - 4/14/2014 - 1.0.14.414`, 675 KB;
  * `EnterSafe - Other hardware - ePass2003 Mini-driver` (Windows 8/8.1), 654 KB;
  * `EnterSafe - Input - ePass2003 Mini-driver` (Windows 7/8/8.1), 634 KB.
* `ePass2003Auto` → **no results**.
* `EnterSafe SmartCard` → three results (the 2015/2014 packages above).

### 5.2 The 2015 package, inspected without installing

| Field | Value |
|---|---|
| Update ID | [`31bed576-86fa-43d7-8bb3-1d5a42d4f317`](https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid=31bed576-86fa-43d7-8bb3-1d5a42d4f317) |
| Title | EnterSafe - SmartCard - 11/4/2015 - 1.0.15.1104 |
| Driver model | `ePass2003 Mini-driver` |
| Driver provider | EnterSafe / Feitian Technologies Co., Ltd. |
| Catalog class | OtherHardware; the INF itself declares `Class=SmartCard` |
| INF `DriverVer` | `11/04/2015, 1.0.15.1104` |
| CAB | 695,312 bytes, SHA-256 `4844D3C854A5784E5AA0E5A22992EAC386DF9CA9624746915780A9CDAA58D89A` |
| Catalog signature | `eps2003csp11.cat`, `Valid`, Microsoft Windows Hardware Compatibility Publisher, timestamped |
| Binaries | `eps2003csp11.dll` / `eps2003csp1164.dll`, EnterSafe `1.1.15.1104`, Feitian-signed, `Valid` |

The INF contains exactly this Calais mapping:

```
HKLM, SOFTWARE\Microsoft\Cryptography\Calais\SmartCards\ePass2003
  ATR      = 3b,9f,95,81,31,fe,9f,00,66,46,53,05,00,00,00,71,df,00,00,00,00,00,00
  ATRMask  = ff,ff,ff,ff,ff,ff,ff,ff,ff,ff,ff,ff,00,00,00,ff,ff,ff,ff,ff,ff,ff,00
  Crypto Provider = Microsoft Base Smart Card Crypto Provider
  Smart Card Key Storage Provider = Microsoft Smart Card Key Storage Provider
  80000001 = eps2003csp11.dll
```

That mask is **the same mask as OpenSC's**, and the observed ATR satisfies it. On paper,
this is a genuine Windows CSP/KSP minidriver for the ePass2003 ATR family, independent of
the FPT PKCS#11 DLL.

### 5.3 Why it is still not a current route

The package declares only one PnP hardware ID for each architecture. Its only model is:

```
SCFILTER\CID_8FFB456D-F79B-40ca-983D-A952BC1020C5
```

This host's smart-card child is:

```
SCFILTER\CID_E7459690-7792-4CA9-B4E1-232714B1A84D
```

with compatible ID `SCFILTER\CID_87D25E32-AC0D-4EF0-B1E0-502C6B7DFB77`, claimed by
`scunknown.inf`. The Calais ATR mask deliberately ignores bytes 12–14 and 18–22, but the
PnP CID is a separate device identity. The CIDs differ, so:

* Windows Update/PnP does not select this package for the current device;
* the device remains on `scunknown.inf` and no EnterSafe Calais entry is created;
* there is no automatic certificate-store enrollment or CNG key for this token.

A manual `DefaultInstall` of the INF would write the Calais `ePass2003` mapping directly
(and could conflict with or replace the existing OpenSC registration). That is exactly
the "force driver registration / edit registry mapping" action this task forbids. It was
not done. The package also includes `umpass.inf` for the Windows 7+ install sections;
`C:\Windows\INF\umpass.inf` exists but `C:\Windows\System32\drivers\umpass.sys` is not
present at the default path, so a manual install would need that dependency resolved as
well.

The package is also from 2015. It is signed and timestamped, but there is no
ePass2003Auto-specific package, no Windows 11-specific package and no vendor statement
that this exact "Auto" firmware is covered.

## 6. What Feitian publishes

[Feitian's Standard PKI Token specification page](https://www.ftsafe.com/Products/PKI/Standard/Specification)
states that the ePass2003/StorePass family supports:

* Microsoft Windows MiniDriver;
* Windows middleware for Windows CSP;
* CAPI and CNG;
* PKCS#11 and PC/SC.

The same page lists `ePass2003Auto` under flash memory and endurance, but its middleware
row names `ePass2003` and `StorePass`, not `ePass2003Auto` explicitly.
[Feitian Japan's ePass2003 page](https://ftsafe.co.jp/products/epass_n/epass2003/)
additionally claims that on Windows 7 and later the CCID driver and Microsoft Minidriver
install automatically through Windows Update, and lists Windows 11 as supported.

Those are product-family claims. They are consistent with the catalog package found
above, but they do **not** establish that this particular `ePass2003Auto` unit with ATR
`...10 52 39...71 DF 00...15 00 00 6D` is matched by that package's PnP CID or that its
certificate layout and secure-channel policy are supported. The vendor has not supplied
an ePass2003Auto-specific minidriver package or a per-unit compatibility statement in the
evidence reviewed here.

## 7. What was and was not done

Read-only checks performed:

* `Get-PnpDevice` / `Get-PnpDeviceProperty` for reader and smart-card child;
* `HKLM\SOFTWARE\Microsoft\Cryptography\Calais\SmartCards` and `Readers`;
* `HKLM\SYSTEM\CurrentControlSet\Control\Cryptography\Providers`;
* `certutil -csplist`;
* `CurrentUser\My` and `LocalMachine\My` enumeration, plus `certutil -store -user My`;
* file/version/signature checks for `msclmd.dll`, `scardsvr.dll`,
  `opensc-minidriver.dll`, and the missing `fptca_v4.dll`;
* Microsoft Update Catalog metadata and the 2015 EnterSafe CAB/INF extraction;
* `opensc-tool --list-drivers` (offline; no card connection).

Not done, deliberately:

* no driver installation, `pnputil /add-driver`, `DefaultInstall`, or INF right-click;
* no Calais/CNG registry edit, no `fptca_v4.dll` copy into `System32`;
* no `certutil -scinfo`, `certutil -scroots`, `pkcs11-tool`, `opensc-tool -a`, or any
  command that connects to the card;
* no PIN prompt, no certificate-store key use against the token, no signing with the
  token;
* no FPT PKCS#11 DLL load in this investigation (the existing product path was not
  changed).

### 7.1 The existing isolated store/CNG test

`tests/certstore.rs` (3 tests, all passed in the final regression run) is the only
Windows-store/CNG test that exists, and it is deliberately token-free:

* it imports a synthetic PKCS#12 into a **memory-only** store with
  `PKCS12_NO_PERSIST_KEY | PKCS12_ALWAYS_CNG_KSP`, so nothing is written to
  `CurrentUser\My`;
* it signs a digest through `CryptAcquireCertificatePrivateKey` / `NCryptSignHash` and
  compares the result to an independent .NET vector;
* it never opens the token, never loads a PKCS#11 module and never prompts for a PIN.

This proves the product's Windows CNG/CryptoAPI code path is functional with a
software-backed key. It does **not** prove that a token key is enrolled or that the
ePass2003 CSP/KSP works.

## 8. If a controlled test is approved later

A valid Windows-provider test must be isolated from both the production token and the
FPT PKCS#11 DLL:

1. Use a disposable Windows 11 VM and a **non-production** ePass2003Auto test token.
2. Snapshot the VM. Install only a vendor-signed minidriver obtained through the
   official Feitian/FPT channel, through normal PnP if its CID matches, or through a
   vendor-supplied installer. Do not hand-edit Calais mappings.
3. Confirm the resulting Calais entry points to the vendor module, and that no
   `fptca_v4.dll` is loaded in the test process.
4. Enumerate `CurrentUser\My`; confirm the token certificate and its key provider.
5. Sign a test digest through CNG/CryptoAPI; verify with the certificate public key.
   Capture only the provider name, status and certificate fingerprint — no PIN, no
   private key, no certificate contents in logs.
6. Roll back the VM snapshot. Record the exact package hash and CID/ATR match.

Acceptance criteria: a real token certificate is enumerated, a CNG/CAPI signature
verifies, the process has no FPT PKCS#11 module loaded, and the test token can be
discarded. Until that is done, the Windows route remains **unverified**, not available.

## 9. Conclusion

| Question | Answer |
|---|---|
| Is a generic Windows smart-card stack present? | Yes: Microsoft Base Smart Card CSP, Microsoft Smart Card KSP, `msclmd.dll`. |
| Is a matching card module installed and functional? | **No.** OpenSC's registration lacks the ePass2003 card driver; the FPT KSP is orphaned. |
| Does Windows Update have an ePass2003 minidriver? | **Yes, a 2015 EnterSafe package**, and its ATR mask matches. |
| Would Windows install it for this device automatically? | **No.** The package's PnP CID is `8FFB456D...`; this device is `E7459690...` and stays on `scunknown.inf`. |
| Is there a token certificate in the Windows store? | **No.** The FPT certificate present is software-keyed. |
| Is the Windows path proven impossible? | **No.** It is unverified; it needs a matching vendor package and a controlled test. |
| Is a Windows provider available today? | **No.** A is not established. |
