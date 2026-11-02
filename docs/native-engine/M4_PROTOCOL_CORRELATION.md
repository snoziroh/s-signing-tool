# M4 — Protocol correlation: OpenSC vs Windows PC/SC vs FPT middleware

Purpose: decide whether this firmware is the card OpenSC's `epass2003` driver expects,
or whether a distinct adapter is required. Three independent sources are compared and
every row is labelled **CONFIRMED** (observed directly) or **HYPOTHESIS** (inferred).

## 1. Sources

| Id | Source | What it contributes |
|---|---|---|
| **A** | OpenSC `7531abdb1489754cd349f39aff0f0b9ea7217496`, `src/libopensc/card-epass2003.c` | the reference implementation and its assumptions |
| **B** | Windows PC/SC observations on the real token (this milestone + M2/M3): reader, ATR, T=1, `SCardTransmit` trace of the vendor enumeration (`M4_FPT_TRANSPORT_TRACE.md`) | what the device actually does on the wire |
| **C** | FPT PKCS#11 `fptca_v4.dll` read-only enumeration (2 certificates, 3 reproducible runs) | a working, vendor-sanctioned client of the same device |

## 2. Identity and discovery

| Item | A (OpenSC) | B (PC/SC) | C (FPT) | Verdict |
|---|---|---|---|---|
| Reader | any PC/SC reader | `FT ePass2003Auto 0`, present | same reader, `SCardConnectW` share=SHARED, preferred=ANY | **CONFIRMED** |
| Protocol | driver-agnostic | T=1 (`proto=0x2`) | T=1 (`send_pci=0x2`, `SCardStatusW` proto=0x2) | **CONFIRMED** |
| ATR | table entry `3B 9F 95 81 31 FE 9F 00 66 46 53 05 00 00 00 71 DF 00 00 00 00 00 00`, mask `FF×12,00×3,FF×3,00×5` (61-68) | `3B9F958131FE9F006646530510523971DF00001500006D` | — | **CONFIRMED match**: every masked byte equals the table value, so `epass2003_match_card()` would return 1 on this token |

Consequence worth stating plainly: because the ATR matches, a build that contains the
driver will select it **automatically** on connect and then run `init` — the
authentication in §3 — without the operator asking for it. See the warning in
`M4_OPENSC_DRIVER_EXECUTION_REVIEW.md` §4.

## 3. Session establishment

| Operation | A (OpenSC) | C (FPT, observed) | Session state | Auth | SM | Status |
|---|---|---|---|---|---|---|
| Read card descriptor | `00 CA 01 86 00`, plain (1663-1672, called at 1722) | `00 CA 01 86 00`, send 5, recv 34, `9000` | pre-session | none | no | **CONFIRMED identical** |
| INITIALIZE UPDATE | `cla=0x80 ins=0x50 p1=0 p2=0 lc=8` + host random (701-704) | `80 50 00 00 08` + 8 bytes, send 13, recv 30, `9000` | creates card session | key-derived | no | **CONFIRMED identical encoding** |
| EXTERNAL AUTHENTICATE | `cla=0x84 ins=0x82 p1=0x03 p2=0x00 lc=16` + cryptogram+MAC (878-881) | `84 82 03 00 10` + 16 bytes, send 21, recv 2, `9000` | card security status set | key required | no | **CONFIRMED identical encoding; card accepted the vendor's credentials** |
| SM envelope | `plain->cla \|= 0x0C` (1312) | every later APDU has `CLA 0x0C` | — | — | yes | **CONFIRMED identical** |
| Key derivation | DES3/AES SCP01 from `key_enc`/`key_mac` (736-760) | not observable (encrypted) | — | — | yes | **HYPOTHESIS**: same SCP01 derivation, because the same wrapped APDUs are accepted |
| Key values | built-in constants `01..10` (94-102) | vendor-internal, unknown, never captured | — | — | — | **UNKNOWN — do not test** |

The three plain commands are byte-for-byte the OpenSC prologue. That is strong,
independent protocol identification: an unrelated vendor implementation and the
OpenSC driver drive this token with the same handshake.

## 4. File and certificate access

| Operation | A (OpenSC) | C (FPT, observed) | Class | Status |
|---|---|---|---|---|
| SELECT DF/EF | `epass2003_select_file` → `A4` | `0C A4 00 00` ×21, replies 51/67 bytes, `9000` | `READ_ONLY` (inside SM) | **CONFIRMED presence, inner parameters HYPOTHESIS** |
| GET DATA objects | `get_data()` (`0xCA`) | `0C CA 01 84/81/82/83`, replies 35-67 bytes | `READ_ONLY` (inside SM) | **CONFIRMED presence** |
| READ BINARY | ISO ops, SM-wrapped | `0C B0 00 00` ×8, `0C B0 07 38`, replies 325-1877 bytes | `READ_ONLY` (inside SM) | **CONFIRMED**: payloads of certificate size came back `9000` |
| Certificate objects | generic PKCS#15: the pinned tree has **no** `libopensc/pkcs15-epass2003.c` (only `pkcs15init/epass2003.profile` for personalisation and `tests/p11test/epass2003_ref.json`) | not decodable (SM) | `READ_ONLY` | **HYPOTHESIS**: this firmware exposes the same PKCS#15 objects that the generic binder looks for; OpenSC itself has no card-specific read module to compare against |
| Application/AID | depends on PKCS#15 discovery | encrypted, unobservable | — | **UNKNOWN** |
| PIN / login | `verify_pin` → `20 00 82` | not exercised | `AUTHENTICATION` | not tested (out of scope) |
| Signing / decipher | `epass2003_decipher` | not exercised | private key | not tested (out of scope) |

## 5. Required evidence table (with confidence and readiness)

| # | Operation | Source evidence | Application/protocol | Required session state | Classification | Auth needed | SM needed | Observed result | Confidence | Implementation readiness |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | Reader enumeration | B: 4× `SCardListReadersA`, 20 bytes | PC/SC | context | `READ_ONLY` | no | no | `0x0` | high | ready (exists in `native.rs`) |
| 2 | ATR match | A:61-68, B: ATR | ISO 7816 | card present | `READ_ONLY` | no | no | masked match | high | ready |
| 3 | GET DATA 0x86 | A:1663-1672, C: `00CA0186` recv 34 | ePass2003 config | none | `READ_ONLY` | no | no | `9000` | high | implementable today |
| 4 | INITIALIZE UPDATE | A:701-704, C: `80500000` recv 30 | SCP01 | none | `AUTHENTICATION` | key material | no | `9000` | high (encoding) | blocked on credentials |
| 5 | EXTERNAL AUTHENTICATE | A:878-881, C: `84820300` recv 2 | SCP01 | host cryptogram | `AUTHENTICATION`/`SESSION_STATE_CHANGE` | yes | no | `9000` | high (encoding) | blocked on credentials |
| 6 | SM wrap/unwrap | A:1312, C: all `CLA 0x0C` | SCP01 | session keys | `SESSION_STATE_CHANGE` | yes | yes | accepted | medium (semantics inferred) | blocked on credentials |
| 7 | SELECT | A:select_file, C: `0CA40000` ×21 | ISO 7816 | SM session | `READ_ONLY` | yes (pre-req) | yes | `9000` | high (presence) | needs session keys |
| 8 | READ BINARY | C: `0CB00000`, `0CB00738`, 325-1877 B | ISO 7816 | SM session | `READ_ONLY` | yes (pre-req) | yes | `9000` | high | needs session keys |
| 9 | Certificate parse | local code | X.509 | — | offline | no | no | 2 complete DER | high | ready (`native_certificate.rs`) |

## 6. Determination

**Does the firmware match the protocol OpenSC implements?**
At the transport/session layer: **yes, confirmed** — identical plain prologue, identical
`CLA 0x0C` envelope, and the token accepts it. At the application layer: **not
verified**, because every file-system command travels inside the secure channel and the
project deliberately does not decrypt it.

**Does it require a distinct adapter?**
Not a different *protocol*, but possibly a different *application* discovery path. The
vendor middleware drives the card through SCP01 + ISO 7816 file access, which is what
OpenSC's driver already models. Whether OpenSC's generic PKCS#15 assumptions (EF.DIR →
ODF → CDF, and the DF it selects) match this firmware is the open question, and it can
only be answered once a session can be opened legitimately.

**Is there a documented, supported read-only protocol to implement?**
No. The read *commands* are observable, but the channel that makes them valid needs
credentials the project does not have. Implementing raw `SELECT`/`READ BINARY` without
SM would at best return `6982` (security status not satisfied) and at worst trip an
authentication retry counter. Therefore no adapter command path is enabled in this
milestone; only the offline pieces (ATR match, bounded transport, DER parser, SW
handling) exist.

## 7. Adapter design that the evidence *would* support (not implemented)

If legitimate credentials or a vendor-documented read procedure are obtained, the
design is constrained to:

* allowlist: `GET DATA(0x86)` plain, then SCP01 `INITIALIZE UPDATE`, `EXTERNAL
  AUTHENTICATE`, and only `SELECT`, `READ BINARY`, `GET DATA(0x81-0x84)` inside SM;
* one session per operation, `SCardBeginTransaction`/`EndTransaction` pairing as the
  vendor does, `SCardDisconnect(LEAVE_CARD)`;
* bounded receive buffers (the largest observed payload is 1877 bytes; the current
  transport caps at 258 and would need an explicitly extended path);
* every response DER-validated locally; nothing derived from the vendor DLL;
* no `C_Login`, no signing, no PIN in this milestone.

Tests that can be written now, without hardware: SM wrap/unwrap vectors against
published SCP01 examples, APDU case encoding, `61xx`/`6Cxx` chaining, removal and busy
handling. Tests that cannot be written honestly yet: any test asserting this firmware's
certificate layout.

## 8. Gate position

* **G2 (FPT reference transport) — PASS.** Runtime evidence, §3 of
  `M4_FPT_TRANSPORT_TRACE.md`.
* **G3 (protocol identification) — BLOCKED, protocol half satisfied.** Protocol family
  and encoding are independently confirmed; device-specific *application* compatibility
  is not, because it is hidden behind SM.
* **G4 (native certificate read) — BLOCKED.** No credentials, no authorization, and the
  native path cannot open the channel without them.
