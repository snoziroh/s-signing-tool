# M6 — Packaging report

Date: 2026-10-30. Two documented variants; no new application, no replacement installer.

## 1. Variants

| | Compatibility | Native-only diagnostic |
|---|---|---|
| Base config | `app/src-tauri/tauri.conf.json` (no vendor resources) | same base |
| Overlay | `packaging/variants/compatibility-vendor.conf.json` | `packaging/variants/native-only.conf.json` |
| Product name | `Digicore Signing Tool` | `Digicore Signing Tool Native Diagnostic` |
| Binary name | `Digicore Signing Tool` | `Digicore Signing Tool Native Diagnostic` |
| Identifier | `vn.digicore.signingtool` | `vn.digicore.signingtool.native` |
| `bundle.resources` | FPT DLL, only if the local file matches PROVENANCE and redistribution is authorised | **empty** |
| Updater | enabled; endpoints empty until a release channel exists | disabled, no endpoints |
| Bundles | `all` (msi/nsis/deb/rpm/appimage/dmg) | NSIS only |
| Rust feature | default | `native-only` |
| Release audience | product | internal diagnostic; **not** published as FPT-CA compatible |

Rationale for distinct identity: the diagnostic build must install beside the product
without replacing it, must not self-update into a vendor build, and must be recognisable
in the UI and in logs.

Build entry point: `scripts/build-variant.ps1` (documented in `packaging/VARIANTS.md`).
The script refuses to build the compatibility variant when the vendor DLL is absent or
its SHA-256 differs from `vendor/fpt-ca/PROVENANCE.md`.

## 2. Proprietary binary handling

The FPT PKCS#11 module was tracked in the initial commit. M6 removes it from the current
tree (`git rm --cached`) and adds `vendor/**/*.dll|exe|sys|inf|cat` to `.gitignore`.
Reasons:

* its redistribution licence is not confirmed (item 7 of
  `M6_VENDOR_INTEGRATION_REQUEST.md`);
* a public clone must not contain a proprietary CA binary;
* the compatibility bundle can still include it locally, but only through the explicit
  overlay and only after the hash/provenance check.

The blob remains in Git **history** (initial commit). Removing it from history is a
separate, explicit decision with a force-push; M6 did not rewrite history.

`token-connectors.local.json` and `prepare-token-bundle.mjs` are unchanged: they continue
to stage only locally supplied, hash-verified, architecture-checked connectors.

## 3. Application identity and dependencies

* Identifier is used by Windows for install/upgrade identity; the two variants use
  different identifiers on purpose.
* The native-only variant keeps the same Tauri runtime dependencies (WebView2 bootstrapper
  on Windows, WebKitGTK on Linux) because it is the same application code; it differs in
  bundled resources, product identity, updater policy and the compiled provider policy.
* `mainBinaryName` differs so the diagnostic build never overwrites the product binary.
* The compatibility variant declares `createUpdaterArtifacts: true`; update bundles are
  produced only when the updater signing key is present. The native diagnostic declares
  `false`.
* Icons and iconset are shared; no new signing identity.

## 4. What the build script verifies

1. Compatibility only: vendor DLL exists, SHA-256 equals the recorded hash, PROVENANCE
   records the same hash.
2. Native-only: the overlay's identifier is `vn.digicore.signingtool.native`, its
   `bundle.resources` is empty, and the base config declares no resources either.
3. After bundling: the generated NSIS script must not reference `pkcs11`/`fptca` in the
   native-only variant; no `pkcs11/` directory may exist beside the built executable.
4. Installer presence, SHA-256 and Authenticode status are printed. An unsigned installer
   produces a warning and must not be published.

## 5. Validation results

| Check | Result |
|---|---|
| `cargo build --release` (core) | passed |
| Tauri app `cargo clippy --all-targets -D warnings` | passed |
| `pnpm typecheck` / `pnpm test` / `pnpm build` | passed / 6 passed / passed |
| Native-only installer build (`scripts/build-variant.ps1 -Variant native-only`) | **passed** (see §6) |
| Compatibility installer build | not run locally: the vendor DLL is present but redistribution is unauthorised; the compatibility configuration is exercised by hash/provenance checks only |
| Authenticode signing | not configured in this environment; release requirement, not claimed |

## 6. Native-only package result

Command (frontend already built):

```powershell
pwsh -File scripts/build-variant.ps1 -Variant native-only -SkipFrontend
```

Output:

| Item | Value |
|---|---|
| Application | `app/src-tauri/target/release/Digicore Signing Tool Native Diagnostic.exe` |
| Bundle | `Digicore Signing Tool Native Diagnostic_0.1.0_x64-setup.exe` (6,434,657 bytes) |
| SHA-256 | `876d44d827be74713ba0ce9fabb1a62fd514fa6210abc9ba50e4803b9f8ff6db` |
| Authenticode | `NotSigned` (warning printed; must be signed before distribution) |
| `pkcs11/` beside the executable | **absent** (checked after the build) |
| NSIS script references to `pkcs11`/`fptca` | **0** |
| Product identity | `Digicore Signing Tool Native Diagnostic`, identifier `vn.digicore.signingtool.native` |
| Updater | disabled (`createUpdaterArtifacts: false`, no endpoints) |

A stale `target/release/pkcs11/fptca_v4.dll` from an earlier compatibility build was found
beside the executable before this run and was moved aside; the native-only build created
no such directory. This is exactly the class of mistake the script now detects (it fails
when a native-only run creates or refreshes `pkcs11/`). The installer itself is the
authoritative artifact, and its generated NSIS script contains no vendor resource.

No proprietary CA middleware is present in the native-only package.

## 7. Release gate

The native-only diagnostic variant must **not** be published as generally compatible with
FPT-CA until:

* G6 (native certificate DER read) passes with vendor-confirmed profile and legitimate
  credentials; and
* native signing is validated against the certificate public key and an independent PDF
  validator; and
* the installer and binaries are Authenticode-signed.

The compatibility variant keeps the existing vendor-backed functionality; when it is built
with the vendor DLL, the operator is responsible for holding redistribution rights.
