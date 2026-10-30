# M4 — Native certificate read experiment

Status: **Gate G4 BLOCKED. No native APDU was sent. No certificate was read natively.**

This report records (a) what the native path can already do offline, (b) why the
hardware experiment was not run, and (c) exactly what would have to be true to run it.

## 1. What exists in the native path today

| Component | File | Capability | Hardware risk |
|---|---|---|---|
| Reader/ATR discovery | `src/token/native.rs` | `SCardEstablishContext`, `SCardListReaders`, `SCardGetStatusChange`, `SCardConnect(SHARED)`, `SCardStatus` | **none** — no `SCardTransmit`, no selection, no auth |
| Bounded transport | `src/token/native_transport.rs` | command length 4-261 bytes, response ≤258, status-word split, `pcsc::Error` → typed `TransportError` (`Removed`, `Busy`, `Cancelled`, `Timeout`, `Reset`), pre-dispatch deadline/cancellation checks | no command constructor is public; nothing can be sent |
| DER parser | `src/token/native_certificate.rs` | complete-only X.509 DER, 64 KiB bound, rejects trailing data, maps into the existing `CertificateInfo` | offline |

Tests currently covering this path (all mock/fixture based):

```
native_transport::tests::bounds_and_status          length bounds, ≤2-byte response, SW parsing
native_transport::tests::deadlines_cancellation_and_removal
                                                    pre-dispatch deadline, cancel, Removed, Busy, Reset
native_certificate::tests::parses_complete_fixture_and_rejects_malformed_data
                                                    complete DER, truncated, trailing byte, >64 KiB
native::tests::atr_is_only_a_masked_candidate       masked ATR match, length and byte mismatch
```

## 2. Why the experiment was not run

Three independent blockers, any one of which is sufficient:

1. **No authorization.** The milestone requires explicit approval for the hardware
   experiment. It was not requested for this milestone because the protocol evidence is
   insufficient for a *native-only* read (see 2 and 3), and asking for approval to run a
   test that cannot yet succeed would be theatre.
2. **No way to open the channel.** The vendor trace (`M4_FPT_TRANSPORT_TRACE.md`) proves
   this firmware enforces SCP01: the middleware authenticates with `80 50` +
   `84 82` **before** any file read, and every subsequent APDU uses `CLA 0x0C`. The
   session keys cannot be derived without the card's authentication key material, which
   the project does not have and will not guess or brute force.
3. **No verified application layout.** All SELECT/READ parameters are encrypted, so the
   AID, the DF/EF tree and the PKCS#15 object layout used by this firmware are
   **unverified**. A native read that guessed them would be speculation, not an
   experiment.

Reading a certificate through OpenSC's driver instead is not an alternative: its `init`
performs the same authentication with **built-in default key material**
(`card-epass2003.c:94-102`, `937`), which the milestone forbids. In addition the token's
ATR matches OpenSC's table exactly, so the driver is selected automatically on connect —
the build must be kept away from the card (see `M4_OPENSC_DRIVER_EXECUTION_REVIEW.md`
§4.1).

## 3. Preparatory items required by Task 6 — honest status

| Required item | Status | Note |
|---|---|---|
| Command encoding tests | **partial** | length bounds and SW split are tested; no APDU *case* encoder exists because no command set is approved |
| Bounded APDU responses | **done** | 258-byte cap, `ResponseTooLarge`, `TruncatedResponse` |
| Status word handling | **partial** | SW extracted and returned; no per-protocol SW table (deliberately, protocol unapproved) |
| Safe card-removal handling | **done (unit level)** | `Removed`/`Busy`/`Reset` mapping tested; not exercised on hardware |
| Parser tests with synthetic fixtures | **done** | complete/truncated/trailing/oversize |
| Protocol-specific operation allowlist | **not implemented, by design** | an allowlist without an approved protocol would encode guesses; the current transport exposes no command constructor at all, which is the strictly stronger position |
| Session cleanup | **partial** | `Card` disconnect on drop in the discovery path; no long-lived native session exists yet |

## 4. Acceptance criteria (all unmet)

| # | Criterion | Result |
|---|---|---|
| 1 | No FPT PKCS#11 DLL loaded in the native provider process | not applicable — no native provider process ran |
| 2 | Real token through Windows PC/SC | reader present (see M2/M3), but no native session |
| 3 | Valid X.509 DER obtained through the verified native path | **not obtained** |
| 4 | DER independently parsed | only fixture DER was parsed |
| 5 | Fingerprints compared privately with the vendor baseline | **not compared** |
| 6 | Results recorded without confidential identifiers | nothing to record |

Because criterion 3 fails, Gate B and Gate G4 stay **BLOCKED**. No fixture, DLL
reference, OS certificate store entry or fallback result is recorded as a native read.

## 5. The single experiment that could move this forward

`GET DATA 0x86` (`00 CA 01 86 00`) — plain, read-only, five bytes, no authentication,
identical to the first command both OpenSC and the vendor middleware send. Its response
is the only observed input that decides whether this firmware permits plain APDUs at all
(OpenSC's `SM_PLAIN` branch, `card-epass2003.c:1739-1743`).

* Requires: explicit hardware approval.
* Expected: `9000` + 34-byte block (observed length from the vendor trace).
* Records: status word, length, and bytes 14 and 16 only.
* Does not: authenticate, select, read files, write, or consume PIN retries.
* Recovery: disconnect; nothing to undo.

If bytes 14/16 indicate SM is mandatory, the next requirement is not a code change but
**legitimate credentials or a vendor-documented read procedure** (see
`M4_PROTOCOL_CORRELATION.md` §7).

## 6. What would be implemented first, once authorized

1. `native_session.rs`: context → reader allowlist → connect → single owner → `Drop`
   cleanup, with a command allowlist that is a closed enum.
2. APDU case encoder with tests for case 1/2/3/4 short and extended, plus `61xx`/`6Cxx`
   continuation, all offline.
3. SCP01 wrap/unwrap with published test vectors, verified before any hardware call.
4. End-to-end tests against a card emulator, then the approved single-command read.

None of this is implemented now, because each step depends on a protocol decision that
the evidence does not yet support.
