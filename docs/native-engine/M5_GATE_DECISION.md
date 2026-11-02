# M5 — Gate decision

Date: 2026-10-30. Branch `feature/native-token-engine`. No token operation, no
authentication, no signing, no credential handling.

## 1. Result

| Gate | Status | Evidence | What remains |
|---|---|---|---|
| **G1** SCP01 offline implementation passes independent vectors | **PASS** | `M5_SCP01_TEST_REPORT.md`: derivation, cryptograms, EXTERNAL AUTHENTICATE, two wrapped APDUs and chained ICV match vectors from an independent .NET/CNG 3DES implementation; tamper, replay and teardown tests pass | nothing offline; firmware acceptance is G5/G6 |
| **G2** Bounded APDU transport and error handling pass tests | **PASS** | `M5_APDU_TRANSPORT_REPORT.md`: cases 1–4 and extended, 4–16 KiB dynamic bounds, `61xx` chaining, typed errors, deadline honesty — all tested | hardware removal/busy stress is not exercised |
| **G3** Feitian adapter works with a software-card emulator | **PASS** | `M5_FEITIAN_ADAPTER.md`: end-to-end read through `EmulatedCard`, assembled DER equals the fixture and parses; profile refusals tested | real-device profile data missing (G5) |
| **G4** Approved read-only hardware diagnostic performed and interpreted | **BLOCKED** | `M5_HARDWARE_DIAGNOSTIC.md`: binary implemented, disabled by default, double approval gate | **user approval** for one command `00 CA 01 86 00` |
| **G5** Legitimate secure-channel credential mechanism available | **BLOCKED** | `M5_VENDOR_INTEGRATION_REQUIREMENTS.md` | vendor: keys via a controlled provisioning mechanism + SM policy |
| **G6** Native-only certificate DER retrieved and independently validated | **BLOCKED** | no native read was performed | G4 + G5, then an approved read |

**Gate B (Native Certificate Read) remains BLOCKED.** Only G6 can lift it, and nothing
in this milestone produced native certificate DER. Emulator DER, build success and vendor
DLL output are explicitly not accepted as G6 evidence.

## 2. What this milestone genuinely added

1. A real SCP01 implementation with a documented variant profile, independent vectors and
   negative tests — the protocol layer is no longer a research question.
2. A transport that can actually carry the observed certificate reads (up to 1877 bytes)
   instead of a 258-byte ceiling, with explicit chaining and honest cancellation limits.
3. A device adapter whose failure modes are explicit reasons rather than silent attempts,
   and which cannot express any command outside a three-variant allowlist.
4. A one-command diagnostic that a human can approve, with no authentication path.

## 3. Security position

* No key material exists in the repository; the adapter refuses degenerate keys and has
  no key-loading path.
* The native provider has no PIN input at all — the web PIN bridge cannot reach it.
* The research WinSCard shim is not part of any build (see `SECURITY_REVIEW.md`).
* Control of the card still requires G4/G5; nothing was bypassed to obtain results.

## 4. One concrete next action per blocked gate

| Gate | Next action |
|---|---|
| **G4** | Approve the single plain read `00 CA 01 86 00`; run `cargo run --example m5_get_data_86 -- --i-approve-read-only-86` and record SW, length, bytes 14/16. It changes no state and needs no credentials. |
| **G5** | Send `M5_VENDOR_INTEGRATION_REQUIREMENTS.md` items 1–5 to Feitian/FPT and request a non-production test key provisioning path plus the SM policy. |
| **G6** | After G4 and G5: fill `DeviceProfile` with the confirmed AID/layout, authenticate with legitimate credentials, read the certificate and compare fingerprints privately against the vendor baseline. |

If the vendor will not grant native integration, record that as a product compatibility
constraint and keep the vendor PKCS#11 path. That is a legitimate outcome, not a failure
to work around.

## 5. Test summary

```
cargo fmt --check                                   clean
cargo clippy --all-targets --all-features           clean (no warnings)
cargo test --offline --lib -- token::scp01          12 passed
cargo test --offline --lib -- token::feitian         4 passed
cargo test --offline --lib -- token::native_transport 7 passed
cargo test --offline --no-fail-fast                 111 passed, 3 ignored, 3 failed
  library (whole file)                              60 passed, 1 ignored
  ctsign_contracts                                  13 passed
  certstore / services                              3 failed — Windows certificate store
                                                    access denied by the session sandbox
```

The three failures are environmental, reproduce in code untouched by M5, and are recorded
as FAIL (environment) rather than passes.
