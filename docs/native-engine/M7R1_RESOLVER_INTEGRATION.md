# M7-R1 — resolver and desktop integration

Status: **implemented and exercised on the reference hardware**. Persistent
cache is disabled by policy; fallback uses temporary extraction.

## Priority

`src/token/embedded/desktop.rs` implements exactly:

1. **USB Embedded** (`MiddlewareSource::UsbEmbedded`)
2. **DigiCore Bundled** (`DigiCoreBundled`)
3. **Windows Installed** (`SystemInstalled`)
4. **Unsupported**

A source is successful only when it returns at least one certificate DER. The
embedded source additionally requires the full worker evidence validation and
the recorded baseline fingerprints. `vendor.available()` (module discovery) is
no longer sufficient: `VendorPkcs11Provider::verified_usable()` performs a
worker probe and certificate enumeration.

## Desktop surface

* Tauri command `middleware_status` → `Vec<MiddlewareStatus>`.
* React hook `useMiddlewareStatus` and `MiddlewarePanel` in
  `app/src/components/views/CertificatesView.tsx`.
* The panel shows the actual source label (`USB Embedded`, `DigiCore Bundled`,
  `Windows Installed`) and the progression:
  `USB Token detected → Virtual CD-ROM identified → Embedded middleware
  installer found → Middleware verified → PKCS#11 initialized → Certificates
  discovered → Certificate selection available`.
* `Connected` is shown only when `connected == true`, which requires
  `status == resolved`, a source, and non-empty certificates.
* Fallback progress chips are appended for bundled/installed sources.
* No PIN, private key or secret is included in the status payload.

## Live embedded result

```text
reader        FT ePass2003Auto 0
sourceLabel   USB Embedded
status        resolved
connected     true
installer     E:\fptca_v4_installer.exe (9BA0…2ED55)
module        $_2_\fptca_v4.dll (x64, d5fb…9188e)
worker        C_GetFunctionList + C_Initialize + C_Finalize (3591 ms)
certificates  2
```

## Cross-architecture (x86) evidence

`cargo run --offline --example embedded_probe_x86` extracts the same installer,
selects the recorded x86 payload and runs the 32-bit worker:

```text
candidate: entry=10:$_2_\fptca_v4.dll path=$_2_\fptca_v4.dll
           sha256=0564ac3cf6ea318940826d0279e71bccfeed16cc1ebf31ece58614613d3ced99 size=877280
worker: architecture=x86 moduleArchitecture=x86 initialized=true finalized=true
certificates: 2
evidence: x86 baseline matched
```

`tests/embedded.rs::reference_x86_payload_passes_the_same_evidence_contract`
applies `resolver::verify_worker_evidence`, so the x86 result passes the same
hash, architecture, token, certificate and baseline checks as x64. The public
helper exists only for cross-architecture evidence; the production resolver
still requires the worker architecture to match the running process.

## Live fallback evidence

Forced embedded failure:
`DIGICORE_DISABLE_USB_EMBEDDED=1` (operator/testing hook; production default is
embedded first).

Bundled copy (`DIGICORE_BUNDLED_PKCS11` + `DIGICORE_PKCS11_MODULES` pointed to a
temporary `pkcs11\fptca_v4.dll`):

```text
sourceLabel   DigiCore Bundled
status        resolved
connected     true
certificates  2
progression   usb_token_detected, virtual_cd_rom_identified (skipped),
              fallback_bundled
```

Installed copy (same DLL outside the bundled root):

```text
sourceLabel   Windows Installed
status        resolved
connected     true
certificates  2
progression   usb_token_detected, virtual_cd_rom_identified (skipped),
              fallback_installed
```

Pure order test:

```rust
fallback_order(true, true, true)  == Some(UsbEmbedded)
fallback_order(false, true, true) == Some(DigiCoreBundled)
fallback_order(false, false, true)== Some(SystemInstalled)
fallback_order(false, false, false)== None
```

## Deduplication and staleness

* Certificates are deduplicated by actual SHA-256 fingerprint in
  `middleware::deduplicate_by_fingerprint`; the resolver also deduplicates
  worker evidence before returning.
* A Windows Store certificate is never associated with the USB token merely by
  serial. The embedded path returns only worker-enumerated token certificates.
* `desktop::status` caches a reader's resolution for 60 s keyed by reader name
  and container ID. On the next scan, entries for readers that disappeared are
  removed, so a removed token cannot leave a stale certificate list.
* `DIGICORE_DISABLE_USB_EMBEDDED=1` is for fallback testing; it clears the
  embedded progression and result and does not get cached.

## Cache policy

`cache.rs` implements user-scoped `%LOCALAPPDATA%\DigiCore\middleware-cache`:

* metadata contains installer SHA-256, module SHA-256, architecture, product,
  version, source and device serial;
* promotion is atomic: copy to `.tmp-…`, re-hash, write metadata, rename;
* `verify` re-hashes the file, rejects path escape, and deletes the record on
  any mismatch;
* the default `CachePolicy` disables persistent caching and requires explicit
  operator approval for persistence;
* the supported lifecycle in this run is temporary: the extraction stage is
  deleted after the worker returns.

No extracted FPT DLL is committed, redistributed, or installed.

## Tests

* `fallback_order_is_strict_and_device_scoped`.
* `certificate_deduplication_uses_the_parsed_fingerprint`.
* `a_tampered_cached_file_is_removed_before_use`.
* `reference_device_vertical_slice_returns_the_vendor_baseline`.
* `reference_x86_payload_passes_the_same_evidence_contract`.
* Full regression suite (see M7R1_GATE_DECISION.md).

## Untested / blocked

* Multi-reader hardware pairing. The cache is reader-scoped and ambiguity is
  refused, but only one reader was available.
* Independent baseline: the comparison copy is byte-identical to the extracted
  payload; a clean-VM installed-FPT baseline was not available.
* Persistent cache with operator approval. Not enabled; storing the payload is
  a separate rights question.
* Legacy in-process signing for installed/bundled middleware. Embedded paths
  are refused there, but migrating the legacy signing path needs PIN/signing
  authorization.
