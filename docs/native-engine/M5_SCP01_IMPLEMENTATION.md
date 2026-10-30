# M5 — SCP01 implementation

Module: `src/token/scp01.rs` (with the test-only `card_side` emulator).
Status: implemented and offline-tested. **No real-card authentication was performed.**

## 1. What this module is — and is not

It is a self-contained SCP01 engine: it derives session keys, verifies the card
cryptogram, builds EXTERNAL AUTHENTICATE, wraps commands, verifies and unwraps
responses, and destroys the session. It has **no dependency** on the FPT DLL, on
`pcsc`, or on any reader.

It does **not** contain, derive, guess or try authentication keys. A session can only
be created from `Scp01Keys` supplied by the caller, and `Scp01Keys::is_degenerate()`
makes an all-zero key an immediate error. There is no code path that reads keys from
the environment, files, the repository or the web layer.

## 2. Variant and parameters (explicit)

Profile implemented: **FTCOS/ePass2003 non-FIPS, 2-key 3DES**, as pinned in
`card-epass2003.c` (`7531abd`).

| Element | Value |
|---|---|
| Block size | 8 bytes |
| Long-term keys | 16 bytes each: `K_ENC`, `K_MAC` (3DES 2-key, used as `K1,K2,K1`) |
| Host challenge | 8 random bytes supplied by the caller |
| Card challenge | `R_card = response[12..20]` of INITIALIZE UPDATE |
| Key derivation block | `response[16..20] ‖ R_host[0..4] ‖ response[12..16] ‖ R_host[4..8]` |
| Session keys | `S-ENC = 3DES-ECB(K_ENC, deriv)`, `S-MAC = 3DES-ECB(K_MAC, deriv)`, 16 bytes each |
| Card cryptogram | last 8 bytes of `3DES-CBC(S-ENC, IV=0, R_host ‖ R_card ‖ 0x80 ‖ 0×7)` |
| Host cryptogram | last 8 bytes of `3DES-CBC(S-ENC, IV=0, R_card ‖ R_host ‖ 0x80 ‖ 0×7)` |
| EXTERNAL AUTHENTICATE | `84 82 03 00 10 ‖ host_cryptogram ‖ MAC`, MAC = last block of `3DES-CBC(S-MAC, IV=0, 84 82 03 00 10 ‖ host_cryptogram ‖ 80 00 00)` |
| Command MAC | ISO 9797-1 algorithm 3: DES-CBC with `S-MAC[0..8]` chained from the ICV, last block decrypted with `S-MAC[8..16]` and re-encrypted with `S-MAC[0..8]` |
| ICV | 8 bytes, incremented before every command, never reused within a session |
| Command envelope | `CLA\|0x0C`, TLVs `87` (encrypted data), `97` (Le), `8E` (MAC) |
| Data encryption | `3DES-CBC(S-ENC, IV=0)` over ISO 7816-4 padding (`0x80`, zeros) |
| Padding | ISO 7816-4 method 2 |

The asymmetric construction (3DES-CBC for the initial MAC, retail MAC afterwards) is
what the reference implementation does; it is reproduced deliberately rather than
"fixed", because changing it would break compatibility with the card.

## 3. State machine

```
new()                -> AwaitingCardChallenge
initialize_update()  -> sends 80 50 00 00 08 ‖ R_host   (no key material on the wire)
establish(resp, sw)  -> derives S-ENC/S-MAC, verifies card cryptogram
                     -> AwaitingAuthentication
external_authenticate-> 84 82 03 00 10 ‖ host_cryptogram ‖ MAC
confirm_authentication(sw=9000) -> Authenticated
wrap()/unwrap()      -> only in Authenticated
close()              -> Closed, secrets zeroised, further use refused
```

Every illegal transition returns `InvalidState`; `Closed` is terminal. A failed card
cryptogram, a failed EXTERNAL AUTHENTICATE, a MAC mismatch or an ICV overflow closes
the session instead of retrying. `Drop` calls `close()`.

## 4. Replay and sequencing

* The ICV is incremented **before** each command MAC, and an overflow destroys the
  session; the same ICV value is therefore never used twice by this host.
* `wrap()` clears a `response_taken` flag; `unwrap()` sets it and rejects a second
  response as `Replay`. A duplicated or reordered response cannot be accepted.
* A tampered MAC closes the session (`MacMismatch`) rather than being skipped.

## 5. Sensitive-memory handling

* `Scp01Keys` stores both halves in `Zeroizing<[u8; 16]>`.
* `Scp01Session` keeps `S-ENC`, `S-MAC`, the host random, the ICV and the last command
  MAC in zeroising storage or explicitly wipes them in `close()`.
* No `Debug`/`Display`/`Serialize` is derived for key or session types, so a secret
  cannot leak through logging or `serde_json`.
* Errors never contain key material, cryptograms or APDU bytes.

## 6. Deliberate limits

| Limit | Reason |
|---|---|
| Extended `Lc'` wrapping refused (`Unsupported`) | the MAC framing for extended Lc′ is not verified for this firmware; refusing is safer than emitting an unverified envelope |
| AES/FIPS profile not implemented | this token's observed profile is DES/3DES; the AES branch is a different firmware class |
| Response MAC is required for `9000` responses | fail closed; the reference tolerates a missing response MAC in FIPS mode only |
| No default keys, no retry logic, no key search | project policy: credentials must be legitimate and external |

## 7. What is verified vs firmware-specific

**Verified offline** (see `M5_SCP01_TEST_REPORT.md`): derivation, both cryptograms, the
EXTERNAL AUTHENTICATE frame and MAC, command wrapping with ICV chaining, response
verification and decryption, padding, TLV parsing, replay and tamper rejection,
teardown. Vectors come from an independent .NET/CNG 3DES implementation.

**Firmware-specific and therefore unverified**: whether this FPT token uses exactly
these long-term keys, whether it accepts these derived session keys, the value of the
INITIALIZE UPDATE response, and the application/file layout behind the channel. Those
are Gate G5/G6 work and require the vendor.

## 8. Files

| Path | Purpose |
|---|---|
| `src/token/scp01.rs` | engine, vectors-backed tests, `card_side` emulator (`cfg(test)`) |
| `src/token/native_transport.rs` | APDU encoding, response parsing, chaining |
| `src/token/feitian.rs` | device adapter (closed allowlist) |
| `examples/m5_get_data_86.rs` | disabled-by-default single-command diagnostic |
