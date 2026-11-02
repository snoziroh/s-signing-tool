# M7-R1 — FPT NSIS extraction and candidate identification

Status: **implemented, packaged and tested on `E:\fptca_v4_installer.exe`**.
The app-local extractor is shipped under `packaging/7zip/` and is copied to
`resources/7-Zip/` by the compatibility packaging script; a system-installed
7-Zip is still rejected as a production backend.

## Backend

`src/token/embedded/archive.rs`:

* locates an extractor in this order: `DIGICORE_7Z_PATH`, app-local
  `7za.exe`/`7zr.exe`/`7z.exe` (app directory, `resources/7-Zip`, `7-Zip`),
  then Windows-installed 7-Zip (`Program Files`, `Program Files (x86)`);
* records the origin (`EnvironmentOverride`, `AppLocal`, `SystemInstalled`);
  only `AppLocal` is marked production-suitable;
* runs only `l` and `x` verbs. It never executes the installer, never runs
  `autorun.exe`, never installs drivers and never writes registry keys;
* validates every archive path: no absolute path, drive prefix, `..`, empty
  component, NTFS stream (`:`), control bytes, reserved device name, trailing
  dot/space, path deeper than 8 components or longer than 240 characters;
* limits: archive ≤ 32 MiB, ≤ 512 entries, total staged data ≤ 256 MiB,
  single file ≤ 64 MiB, extractor output ≤ 4 MiB, 60 s timeout;
* extracts with `-aou` so duplicate names are preserved instead of overwritten;
* walks the staging tree rejecting reparse points, then enforces the total and
  per-file limits on the actual bytes;
* creates a per-candidate module directory (`modules/<sha256>/`) that restores
  the archive's own directory layout and original basenames. This is required:
  the FPT middleware loads companion modules by name, and flattening the
  duplicate names caused `C_Initialize` to fail with the wrong architecture's
  companion;
* records the archive path and unique entry identity
  (`<archive-index>:<original path>`) for every candidate;
* computes SHA-256, real PE machine/architecture, import DLL names, PKCS#11
  entrypoint string hint, and identical-payload aliases;
* removes the staging directory when the prepared extraction is dropped.

## Packaged extractor

The compatibility build ships an unmodified, app-local 7-Zip 26.05 x64 console
extractor:

| File | SHA-256 |
|---|---|
| `packaging/7zip/7z.exe` | `94205cfc054dd3bbeb978905bc619a65b3f04e9e73bb2717841110b6f46d962e` |
| `packaging/7zip/7z.dll` | `78bf6b668d75801e3aa180b4ccb16e6d8395fba80dec8a065055bb6f8dfabb82` |
| `packaging/7zip/License.txt` | `519ac0a4bded9c18ea02e0afb71f663d8c47373bd9facd3ac96a79f51d77765d` |

`packaging/7zip/README.md` records the origin and licence; `SOURCE-OFFER.md`
provides the LGPL source offer. `scripts/build-variant.ps1` verifies these
hashes before building, copies the files to `resources/7-Zip/`, and fails the
build if the NSIS installer does not reference the app-local extractor.

Verified with the packaged binary: it reports 7-Zip 26.05 (x64), lists
`E:\fptca_v4_installer.exe` and advertises the `Nsis` format. The resolver
records this origin as `AppLocal` (production-suitable).

## Reference archive evidence

`7z l -slt` listed 43 entries and 5 `fptca*` DLL candidates.
`extract_and_inspect` produced:

| Entry | Archive path | Size | Arch | SHA-256 | Notes |
|---|---|---|---|---|---|
| 10 | `$_2_\fptca_v4.dll` | 877,280 | x86 | `0564ac3c…ced99` | duplicate group 2 |
| 13 | `$_2_\fptca_v4.dll` | 1,432,800 | x64 | `d5fbf36d…9188e` | duplicate group 2, canonical name |
| 14 | `$_2_\fptca_v464.dll` | 1,432,800 | x64 | `d5fbf36d…9188e` | byte-identical duplicate of entry 13 |
| 33 | `$_2_\fptca_v4_s.dll` | 10,752 | x86 | `3df383f4…474f` | no PKCS#11 entrypoint |
| 37 | `$_2_\fptca_v4_s.dll` | 48,128 | x64 | `7c062329…6c94` | no PKCS#11 entrypoint |

The archive also contains duplicate non-DLL entries (for example
`$_2_\fptca_v4.sig`) which are preserved by `-aou`; they do not participate in
the middleware allow-list. The x64 `fptca_v4.dll` entry is selected, renamed
back to its original name in the module directory, and its x64 sibling files
are restored.

PE imports for both loadable payloads are system DLLs only
(`kernel32`, `user32`, `gdi32`, `advapi32`, `shell32`, `ole32`, `wininet`,
`crypt32`, `shlwapi`, `wtsapi32`, `winscard`). No staged companion DLL is
required by the import table; the companion-name restoration is still required
by the vendor loader at `C_Initialize` time.

## Trust interaction

The extracted payload is not promoted before validation. The resolver:

1. verifies the installer hash/size/signature/signer;
2. extracts into a temporary controlled directory;
3. applies the exact payload hash allow-list and architecture check;
4. restores the module layout;
5. re-hashes the exact file;
6. runs the isolated worker;
7. drops the staging directory.

## Tests

* `archive_paths_reject_traversal_and_devices` — traversal, drive prefix, UNC,
  NTFS stream, reserved names, overlong paths.
* `duplicate_logical_names_are_flattened_only_for_matching`.
* `listing_parser_discards_archive_headers_and_keeps_files`.
* `app_local_extractor_is_preferred_and_marked_production_suitable` —
  `resources/7-Zip/7z.exe` is discovered as `AppLocal`; environment override and
  system install are not production-suitable.
* `reference_nsis_extraction_preserves_duplicate_names_and_architectures` —
  live archive: 43 entries, 5 candidates, x86/x64, duplicate group, identical
  x64 payloads, staging cleaned.

## Residual risks

* **Packaging:** resolved for the compatibility variant. The native-only
  diagnostic variant ships no extractor and no vendor resources by design.
* The extractor is outside the Rust process, so the 60 s timeout and output
  caps are the boundary; a malicious archive can still consume disk up to the
  limit before post-extraction checks. The fixed 256 MiB cap bounds that.
* `7z.exe` requires its sibling `7z.dll`; both are packaged together and both
  hashes are verified. A missing DLL makes extraction fail closed.
