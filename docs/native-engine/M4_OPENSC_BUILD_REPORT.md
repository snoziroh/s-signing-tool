# M4 — OpenSC diagnostic build report

**Gate M4-G1: PASS.** A pinned-source x64 build with Secure Messaging and OpenSSL
contains the registered `epass2003` driver and reports it offline.

## 1. Source

| Item | Value |
|---|---|
| Repository | `https://github.com/OpenSC/OpenSC` (official) |
| Commit | `7531abdb1489754cd349f39aff0f0b9ea7217496` |
| Commit date | tip of `master` at clone time |
| Fetch method | `git init` + `git fetch --depth 1 origin 7531abdb…` + `git checkout --detach FETCH_HEAD` |
| Verified HEAD | `7531abdb1489754cd349f39aff0f0b9ea7217496` (790 tracked files) |
| Working copy | `C:\Users\Admin\AppData\Local\Temp\dsh-cfeKH2\m4-opensc\src` (outside the repository) |

## 2. Dependencies

| Dependency | Version | Provenance / verification |
|---|---|---|
| MSVC | 19.x, toolset 14.51.36231, VS 18 Community, x64 | `vcvars64.bat` |
| Windows SDK | 10.0.26100.0 | `C:\Program Files (x86)\Windows Kits\10` |
| OpenSSL | **3.5.9** (29 Sep 2026) | built from `openssl-3.5.9` tag, commit `45e844fa2a14ec92d146bd8f5778ac130b6625fb`; `no-asm no-shared no-tests no-docs`, `VC-WIN64A` |
| libcrypto (static) | `<dist>\lib\VC\x64\MT\libcrypto_static.lib`, 47,490,814 bytes | SHA-256 `583615847B062F91CFF94EC1F536D99E7770FF48C5C1C51F43A1AC67455BD90C` |
| Perl (build tool only) | Strawberry Perl 5.42.3.1 64-bit portable | archive SHA-256 verified `6a081a81…5a10690` against the publisher's digest before use |
| CMake / Ninja | not used | the official Windows build is `nmake` |
| CPDK | **absent** | minidriver excluded from the build (see §5) |

OpenSSL was built because no OpenSSL headers or import libraries existed on the machine
(only runtime DLLs) and vcpkg's bundled copy ships without a ports tree.

## 3. Build commands (exact)

```bat
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"

:: OpenSSL
cd /d <root>\openssl\src
perl Configure VC-WIN64A no-asm no-shared no-tests no-docs ^
     --prefix=<root>\openssl\dist --openssldir=<root>\openssl\dist\ssl
nmake build_libs
nmake install_sw

:: OpenSC (from the pinned source root)
cd /d <root>\src
nmake /nologo /f Makefile.mak clean PLATFORM=x64
nmake /nologo /f Makefile.mak all PLATFORM=x64 ^
      MINIDRIVER_DEF=/DNO_MINIDRIVER ^
      OPENSSL_DEF=/DENABLE_OPENSSL ^
      OPENSSL_DIR=<root>\openssl\dist
```

No source file of OpenSC was modified. `MINIDRIVER_DEF` is overridden only to exclude
the minidriver, whose build requires the Windows Cryptographic Provider Development Kit.

## 4. Effective compiler flags (from the build log, not from comments)

The single `cl` invocation that compiles the driver proves the feature macros:

```
cl /O1 /MT /DNDEBUG /nologo /utf-8 /Zi /GS /W3 /WX
   /D_CRT_SECURE_NO_DEPRECATE /D_CRT_NONSTDC_NO_WARNINGS /DHAVE_CONFIG_H
   /DWINVER=0x0601 /D_WIN32_WINNT=0x0601 /DWIN32_LEAN_AND_MEAN
   /DOPENSC_FEATURES="pcsc openssl"
   ...
   /DENABLE_OPENSSL /DENABLE_MINIDRIVER /DENABLE_SM
   /DOPENSSL_SECURE_MALLOC_SIZE=65536
   /I..\..\win32 /I..\..\src /I<root>\openssl\dist\include
   /c ... card-epass2003.c
```

`/DENABLE_OPENSSL` and `/DENABLE_SM` are both present in the same translation unit that
defines `sc_get_epass2003_driver`, and `/DOPENSC_FEATURES="pcsc openssl"` records the
feature set in the binary. `/WX` means the build would have failed on any warning.

Linker output: every tool links against `libcrypto_static.lib` plus
`user32 advapi32 crypt32 ws2_32 gdi32 shell32 shlwapi`, e.g.:

```
link /nologo /INCREMENTAL:NO /NXCOMPAT /DYNAMICBASE /DEBUG /MANIFEST:embed
     /out:opensc-tool.exe ... libopensc\opensc.lib ... libcrypto_static.lib user32.lib ...
```

## 5. What was deliberately left out

| Item | Reason |
|---|---|
| minidriver | CPDK headers are not installed; unrelated to `epass2003`. `src\minidriver` contains 0 objects and no DLL. |
| WiX installer | not needed for a diagnostic build; no system registration is touched |
| OpenPACE / EAC | optional, not required by `epass2003` |
| zlib | optional, not required by `epass2003` |
| ARM64 / x86 | x64 diagnostic only |
| Cmocka unit tests | optional; upstream test suite not built |

The existing `C:\Program Files\OpenSC Project\OpenSC` installation was **not** modified,
registered, or replaced, and the build was never added to `PATH` persistently.

## 6. Offline acceptance test — `opensc-tool --list-drivers`

Run from the build tree with the build's own `opensc.dll`; no reader, no card:

```
OpenSC 0.27.1.0 [Microsoft 1951]
Enabled features:pcsc openssl
```

```
Available card drivers:
  skeid            Slovak eID card
  dtrust           D-Trust Signature Card
  cardos           Siemens CardOS
  gemsafeV1        Gemalto GemSafe V1 applet
  starcos          STARCOS
  tcos             TCOS 3.0
  oberthur         Oberthur AuthentIC.v2/CosmopolIC.v4
  authentic        Oberthur AuthentIC v3.1
  iasecc           IAS-ECC
  belpic           Belpic cards
  entersafe        entersafe
  epass2003        epass2003          <-- required entry, present
  rutoken          Rutoken driver
  rutoken_ecp      Rutoken ECP and Lite driver
  myeid            MyEID cards with PKCS#15 applet
  dnie             DNIe: Spanish eID card
  ...
  default          Default driver for unknown cards
```

`epass2003` is listed. For comparison, the installed 0.27.1.1146 build lists neither
`epass2003` nor `entersafe` and reports only `pcsc` — the exact signature of a build
without `ENABLE_OPENSSL`.

## 7. Binary evidence

| Artifact | Bytes | SHA-256 |
|---|---|---|
| `opensc-tool.exe` | 186,368 | `BB4675BD08B3ADBBC65D9ED47526C8919FA258BDC6A0AE5B26CF4D181156393D` |
| `opensc.dll` | 4,665,344 | `A1BAC7E3D61D55FB61331F5F921B65289421FB8FF5C0E3C936CD2EE4E49CAFC3` |
| `opensc-pkcs11.dll` | 4,813,824 | `76835BB0D409709BCFC5BC4527243445DA964A1C1E01D95D12B9E21814BB77C7` |
| `smm-local.dll` | 4,541,440 | `690307F6A64258C6A35AE245FB5CA21F563620D05BAC0E1D37DFACB0FFC903F9` |

* `dumpbin /headers opensc-tool.exe` → `8664 machine (x64)`.
* The ASCII string `epass2003` is present in `opensc.dll` (driver-table name).
* `card-epass2003.obj` was compiled in the same invocation as the driver table, so the
  symbol `sc_get_epass2003_driver` was resolved at link time — an unresolved symbol would
  have failed the link with `/WX` and `/OPT:REF`.

**Diagnostic binary location:**
`C:\Users\Admin\AppData\Local\Temp\dsh-cfeKH2\m4-opensc\src\src\tools\opensc-tool.exe`
(run with `src\src\libopensc` on `PATH` so the sibling `opensc.dll` is used).

## 8. Reproduction notes

* The build tree lives under the session temp directory and is **not** part of the
  repository; `docs/native-engine` contains only text evidence.
* A `clean` rebuild is required when changing `DEBUG_DEF`/`BUILD_TYPE`: nmake tracks
  timestamps, not flags, and mixing `/MT` objects with the debug link line produces
  `unresolved external symbol __report_rangecheckfailure` (observed and fixed here).
* Building with `DEBUG_DEF=/DDEBUG` together with `BUILD_TYPE=MT` is invalid by design:
  the debug branch links with `/NODEFAULTLIB:LIBCMT` while the objects use the release
  CRT. Either build release (used here) or use `BUILD_TYPE=MTd` with a debug-CRT
  OpenSSL.

## 9. What this proves and what it does not

Proves: the conditional-registration hypothesis, the Windows build recipe, and that a
conforming build registers `epass2003` offline.

Does **not** prove: hardware compatibility, safe use of the driver against this token, or
that its default-key authentication is acceptable. The ATR of the real token matches the
driver's table exactly, so the driver would be chosen automatically and `init` would
authenticate with built-in keys. The diagnostic build must not be pointed at the card;
see `M4_OPENSC_DRIVER_EXECUTION_REVIEW.md`.
