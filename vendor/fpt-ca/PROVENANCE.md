# FPT CA PKCS#11 module — provenance (DSA-0007)

| Field | Value |
|---|---|
| File | fptca_v4.dll (x64, PE machine 0x8664, 1432800 bytes) |
| SHA-256 | d5fbf36d2a586fbcd2df69c10183f9e15c82801cc5ced5d8f35e017f7579188e |
| Version | 1.1.20.1221 ("Token Manager v4", FPT Certification Authority) |
| Authenticode | Valid; signer CN=MOBILE-ID TECHNOLOGIES AND SERVICES JOINT STOCK COMPANY (VN) |
| Source | Installer `fptca_v4_installer.exe` (SHA-256 9ba07368bfe8e0ab5990a4e262cef3028989f68c66c4a316717dfb8b79a2ed55, NSIS, signed by the same signer) on the token's own CD-ROM volume (label FPT-CA), file extracted with 7-Zip; the installer was never executed |
| Extraction date | 2026-10-30 |
| Loaded from | `pkcs11/` beside the application executable only |
| Not included | drivers (.inf/.cat/.sys), installers, fptca_v4_s.dll, x86 module |
| Version control | **not committed** (`.gitignore`: `vendor/**/*.dll`); keep a local copy only for an authorised compatibility bundle |

Evidence (read-only, no PIN): `digicore-signing-tool probe-token` returned 1 token (login_required=true, PIN not locked); `probe-cert` returned 2 certificates. Authenticated signing and independent validation are NOT yet tested.
