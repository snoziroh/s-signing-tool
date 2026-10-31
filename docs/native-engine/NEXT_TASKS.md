# Next tasks

1. Vendor-only token metadata, mechanism list and certificate counts were collected with permission. Compare DER privately once a native read exists; do not commit certificate contents or identifiers.
2. Pin OpenSC source revision, examine driver initialization and PKCS#15 certificate path, obtain authoritative device/application identification and verify which commands are safe on this firmware. Do not infer a secure-channel key or try defaults.
3. Implement a strictly allowlisted read-only adapter with parser tests and bounded response handling; obtain native DER and compare privately to vendor output. Add removal, busy and timeout tests.
4. Introduce typed provider/session abstraction into existing Identity only when an actual adapter can use it; define message/digest, algorithm, padding and signature encoding explicitly.
5. Implement native UI-only PIN and explicit document-bound confirmation after the protocol is established. Obtain specific user authorization before signing sample data. Verify with certificate public key and then independent PDF validator.
6. Run clean VM, unplug/replug, full regression, security audit, installer signing and distribution checks. Do not remove legacy DLL or label build native-only until gates pass.

## M2 continuation

1. Obtain firmware-specific authoritative identification, safe read procedure, application/file layout and access rules from Feitian/FPT; obtain legitimate channel credentials if needed. Do not run OpenSC's automatic mutual authentication or guess keys.
2. Implement verified allowlisted commands, actual bounded connection/session state and reliable supervised timeout/cancellation; add emulator and removal/replug tests before hardware read.
3. Implement certificate enumeration/key association, native feature flag and identity integration; enforce native UI-only PIN, document-bound consent and strict localhost origin/session authorization before exposing authentication or signing.
4. Perform approved H1–H4 and compare private fingerprints, verify module isolation; Gate B requires real DER via native-only route.

## M3 next step

Obtain the authorized firmware-specific integration specification/procedure described in M3_BLOCKERS_AND_DECISIONS.md. Keep all device commands disabled until reviewed, fixture-tested and specifically approved. Full OpenSC diagnostic build must not execute automatic default-key authentication. Verify runtime transport with payload-free attribution if available; DLL imports alone are insufficient. Finish native session isolation, provider integration and security gates only when the device protocol is established.

## M4 result and continuation

M4 answered the build question (G1 PASS) and the transport question (G2 PASS), and
identified the protocol family (SCP01 ePass2003). Two things now block Gate B, and both
are external to code:

1. **Application layer (G3).** Every SELECT/READ is encrypted inside the secure channel,
   so the AID and PKCS#15 layout used by this firmware are unknown. Ask FPT/Feitian for
   the supported read procedure, or approve the single plain read-only observation
   `00 CA 01 86 00` whose response bytes 14/16 decide whether this firmware requires SM
   at all (`card-epass2003.c:1739-1743`). That command sends no credential and changes no
   state, but it still needs explicit hardware approval.
2. **Credentials (G4).** The channel needs authentication key material that the project
   does not have. Either obtain legitimate credentials plus a documented provisioning
   procedure, or obtain a vendor-supported unauthenticated read path. Do not test
   OpenSC's built-in `01..10` keys and do not attack the token.

Only after those are answered: implement the SCP01 adapter (bounded receive buffers of
at least 2 KB, `61xx`/`6Cxx` chaining, published wrap/unwrap vectors), then run the
approved native read and compare fingerprints privately against the vendor baseline.

Do not point the M4 diagnostic OpenSC build at the token in the meantime: the ATR matches
its table exactly, so the driver is selected automatically and authenticates with
built-in keys on connect.

Housekeeping for the next milestone: decide whether to commit the M1–M4 work (the tree is
still uncommitted; a snapshot patch is kept in `.m4-research/baseline/`), and keep
`.m4-research/` out of the installer and any release artifact.

## M5 next step

The single next verified prerequisite is **user approval for one plain read-only
command**, `00 CA 01 86 00`, via `cargo run --example m5_get_data_86 -- --i-approve-read-only-86`.
It sends no credential, changes no state and needs no keys; it only reports whether the
card claims plain APDUs are permitted. It does not lift Gate B.

In parallel, send `M5_VENDOR_INTEGRATION_REQUIREMENTS.md` to Feitian/FPT. The project
needs: firmware/model list, the application AID, a controlled SCP01 key-provisioning
mechanism, the PKCS#15 certificate layout, the SM policy, permitted operations, retry
counters and licensing terms. Do not request PINs, private keys or secrets by message.

Until G5 exists, do not point the adapter at the token: it will refuse, by design, and
attempting an unauthenticated read only risks a retry counter. Do not use OpenSC's
built-in default keys and do not test keys from the vendor DLL.

## M6 result and continuation

G4 is now PASS (one approved `00 CA 01 86 00`, `9000`, 32 bytes, `0x84`/`0x01`, clean
`LeaveCard` disconnect). The card does not report the plain-text policy condition, which
confirms that the secure channel is required. Nothing else was sent.

Immediate:

1. Send `M6_VENDOR_INTEGRATION_REQUEST.md` (English + Vietnamese) through the official
   FPT-CA / Feitian integration channel. Ask for: model/firmware identification, AID and
   certificate layout, approved SCP01 provisioning, SM policy, read/sign API spec, retry
   and recovery policy, distribution licence, and a non-production token via a
   vendor-controlled channel. Do not request PINs, private keys or production keys.
2. Keep the native-only diagnostic package out of general release until G6 and real
   signing validation pass.

When the vendor answers (G5):

3. Fill `DeviceProfile` with the confirmed AID, SM policy and layout (never guessed).
4. Obtain test credentials only through the approved provisioning mechanism; keep them
   out of the repository, logs and documents.
5. Authenticate, read one certificate, compare the DER fingerprint privately against the
   vendor baseline, then archive only the fingerprint and the fact of the read (G6).
6. Native signing is a separate authorisation: bind the approval to the exact digest,
   verify with the certificate public key, then with an independent PDF validator. Never
   reuse the vendor path's PIN handling.

Hardware and release:

7. Physical unplug/replug and busy/removal tests on the reference machine (M6 exercised
   the software representation only).
8. Clean-VM install of both variants; confirm the native-only package contains no vendor
   middleware and that the compatibility package is only produced with an authorised DLL.
9. Authenticode-sign installers and binaries; do not publish unsigned artifacts.
10. Decide, explicitly, whether to rewrite Git history to remove the vendor DLL blob that
    remains in the initial commit. M6 removed it from the current tree only.

Follow-ups:

11. CTSIGN vNext: per-origin registration and a short-lived local session token, keeping
    the legacy read endpoints compatible; the current wildcard CORS is documented as not
    being an authorization boundary.
12. If the legacy temp-directory tests ever fail under a different temp policy, isolate
    them with explicit per-test directories rather than serialising the suite.

## Final decision — FPT ePass2003Auto (2026-10-30)

The FPT ePass2003Auto is classified **C — `VENDOR_MIDDLEWARE_REQUIRED`** and its
native-specific research is **frozen**. Do not send further APDUs to the reference token,
do not attempt PIN/default-key/SCP01 authentication, do not install or force a smart-card
minidriver, and do not change the Calais/CNG mapping. Keep the FPT DLL and the existing
vendor signing flow unchanged. See `EPASS2003AUTO_FINAL_DECISION.md`.

Active work instead:

1. **Vendor request (already prepared):** send
   `M6_VENDOR_INTEGRATION_REQUEST.md` through the official FPT-CA/Feitian channel. Add the
   specific question whether an ePass2003Auto Windows minidriver exists for PnP CID
   `SCFILTER\CID_E7459690-...` (or an installer that maps this ATR) and supports Windows
   11. Do not request PINs, private keys or production secrets.
2. **Dormant Windows test (only on vendor package + separate approval):** disposable
   Windows 11 VM, non-production ePass2003Auto, vendor-signed minidriver, normal PnP,
   token certificate in `CurrentUser\My`, verified CNG/CAPI signature, no FPT PKCS#11
   module loaded. Acceptance and rollback are in `WINDOWS_PROVIDER_INVESTIGATION.md` §8.
3. **Native engine for other families:** continue provider/capability work with new
   devices only when a device record, verified ATR/profile and a real read path exist.
   No new family is inferred from a CA name or an ATR alone.
4. **Vendor compatibility:** keep the vendor PKCS#11 path visible and truthful
   (`fallbackUsed: true`, `MIDDLEWARE_REQUIRED`); do not label the native-only diagnostic
   as FPT-CA compatible.
5. **Packaging/licence:** resolve FPT DLL redistribution separately; the current tree
   does not track it and the compatibility bundle requires a local, authorised copy.
6. **Release:** keep the native-only variant diagnostic-only until a real native read and
   signing validation pass on another family; continue installer signing and clean-VM
   checks.

## M7-R1 continuation — USB-embedded middleware (2026-10-30)

The reference path now works: PnP reader→volume association, FPT installer
discovery, NSIS extraction, exact payload hash policy, isolated worker load,
slot/token enumeration and two certificate DERs matching the vendor baseline.
See `M7R1_GATE_DECISION.md` and the R1 reports.

Completed in this pass:

1. **Extractor packaged.** Official 7-Zip 26.05 x64 (`7z.exe`, `7z.dll`,
   `License.txt`, `SOURCE-OFFER.md`) is vendored under `packaging/7zip/`; the
   compatibility build verifies hashes and stages it as `resources/7-Zip/`.
   See `M7R1_FPT_NSIS_EXTRACTION.md`.
2. **x86 embedded evidence.** The separate `src/token/worker` crate now builds
   for `i686-pc-windows-msvc`, advertises `probe-evidence`, and loaded the
   extracted x86 payload with `C_Initialize`/`C_Finalize` and the same 2
   baseline certificates. `tests/embedded.rs` covers the same contract.
3. **Visual UI acceptance.** The release app was launched on the reference
   device and the Certificates screen was captured; see
   `m7r1-ui-acceptance.png` and `M7R1_RESOLVER_INTEGRATION.md`.

Remaining work, in priority order:

4. **Multi-reader/multi-volume hardware test.** Exercise two FPT-like devices,
   drive-letter changes and wrong-volume association; the code rejects
   ambiguity rather than guessing.
5. **Clean-VM installed-FPT baseline.** Compare the extracted path against a
   separately installed FPT middleware on a disposable VM so the baseline is
   independent of the byte-identical compatibility copy used here.
6. **Persistent cache / rights.** Keep persistence disabled until the operator
   records the right to store and reuse the payload; `cache.rs` is implemented
   and integrity-tested but not enabled. Never commit or redistribute the FPT
   DLL.
7. **Legacy signing migration.** `ctsign::signing::load_token` and
   `VendorSession` still load installed/bundled modules in-process. Either move
   them to the worker with validated signing tests or keep them explicitly
   gated and reported; embedded paths are already refused in-process.
8. **PIN/signing.** Not authorized in R1; do not add PIN or signing paths for
   the embedded module until the trust/lifecycle work above is complete and a
   separate approval exists.
