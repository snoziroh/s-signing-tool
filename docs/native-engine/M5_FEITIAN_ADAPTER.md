# M5 — Feitian ePass2003 adapter

Module: `src/token/feitian.rs`.
**Gate G3: PASS for the software emulator.** Gate G5/G6 remain blocked; the adapter
refuses the real token without confirmed capabilities and credentials.

## 1. Design rules

| Rule | Implementation |
|---|---|
| ATR match is a candidate, not permission | `DeviceProfile::matches_atr` only compares bytes; every command path also requires a confirmed profile |
| Closed command allowlist | `enum Allowed { PolicyProbe, SelectApplication(aid), ReadBinary { offset, length } }` — there is no constructor for any other command |
| Refuse incomplete capability information | `DeviceProfile::read_ready()` requires an application AID, a known SM policy and a confirmed layout |
| Credentials separate from source | keys arrive as `Scp01Keys` from the caller; no environment, file or web lookup exists |
| Explicit reasons | `NativeUnavailable` variants are user-reportable strings |
| Read-only | no PIN, no login, no signing, no write operation exists in the module |

## 2. Profile

```rust
pub struct DeviceProfile {
    pub atr: Vec<u8>,          // observed ATR
    pub atr_mask: Vec<u8>,     // from the pinned OpenSC table
    pub application_aid: Option<Vec<u8>>,   // None until the vendor confirms it
    pub secure_messaging: SecureMessaging,  // Required | DocumentedNone | Unknown
    pub layout: Layout,                     // Confirmed | Unverified
}
```

`read_ready()` returns:

* `ApplicationUnconfirmed` when no AID is present;
* `SecureMessagingUnknown` when the policy is `Unknown`;
* `LayoutUnverified` when the certificate layout is not confirmed.

The adapter's `authenticate()` additionally refuses a missing AID, and refuses
`SecureMessaging != Required` because this firmware's channel is mandatory (M4 evidence).

## 3. State machine

```
Closed --probe_policy()--> PolicyKnown        (one plain 00 CA 01 86 00)
Closed --authenticate()--> Authenticated      (INITIALIZE UPDATE + EXTERNAL AUTHENTICATE)
Authenticated --read_certificate()--> same    (SELECT + READ BINARY, all wrapped)
any --close()--> Closed                        (keys zeroised, session dropped)
```

A failed read closes the session instead of reusing it. `Drop` closes.

## 4. The read plan

`read_certificate(length, chunk)` performs exactly:

1. `SELECT` the confirmed AID (wrapped);
2. `READ BINARY` at increasing offsets, `chunk ≤ 128` bytes per command, each wrapped,
   until `length` bytes are assembled;
3. reject an empty read, a non-`9000` wrapped status, an offset overflow or a body over
   16 KiB.

It returns DER bytes only; it never parses, stores or logs certificate contents. The
caller validates with `native_certificate::parse_certificate`, which enforces
complete-only DER.

## 5. Emulator evidence (`cargo test`)

`card_side::EmulatedCard` is compiled **only under `cfg(test)`** — it cannot reach a
production binary. It implements the card side of the handshake, verifies the command
MAC over header + Lc′ + TLVs, decrypts the `87` TLV, honours the wrapped `97` Le and
returns `87/99/8E` responses.

| Test | Result |
|---|---|
| `reads_and_parses_a_certificate_from_the_software_card` | certificate read end-to-end, assembled DER equals the fixture, parses via the existing X.509 model |
| `refuses_incomplete_profiles_and_foreign_cards` | `SecureMessagingUnknown`, `ApplicationUnconfirmed`, `AtrNotMatched`, and `LayoutUnverified` on read |
| `policy_probe_sends_exactly_one_plain_command` | probe returns the policy block; a subsequent read still refuses without credentials |
| `a_read_before_authentication_is_refused_without_any_command` | no APDU is emitted before authentication |

## 6. Why the real device is refused

| Requirement | Repository state |
|---|---|
| Legitimate SCP01 credentials | not available; not derivable from the vendor DLL and not guessed |
| Confirmed application AID | unknown — encrypted inside the vendor's secure messaging |
| Confirmed certificate layout | unknown — same reason |
| Firmware SM policy | observed as mandatory through the vendor middleware, not documented for us |

So `authenticate()` on a real profile with no credentials returns
`NativeUnavailable::CredentialsUnavailable`, and `read_certificate()` cannot proceed.
This is the intended behaviour, not a gap to be papered over.

## 7. Remaining work for a real device

1. Obtain the vendor's supported read procedure and credentials (Gate G5).
2. Fill `DeviceProfile` with confirmed values from that document.
3. Run the approved single-command policy probe (Gate G4) — it needs no credentials.
4. Only then attempt the read, compare fingerprints privately and mark Gate G6.

The adapter code does not need to change shape for that: it needs *data*, not new
commands.
