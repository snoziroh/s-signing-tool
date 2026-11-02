# M4 — OpenSC ePass2003 driver execution review (pre-hardware)

Status: **review complete, no device operation performed.**
Source under review: OpenSC `7531abdb1489754cd349f39aff0f0b9ea7217496` (pinned), files
`src/libopensc/card-epass2003.c`, `src/libopensc/ctx.c`, `win32/Make.rules.mak`.
Line numbers below refer to that revision.

This document answers one question: *if the newly built driver were pointed at the
real token, what would it actually do, and is any of it permitted?* It was written
**before** any hardware experiment and is the approval request for a future one.

## 1. Why the installed OpenSC has no ePass2003 driver

Registration is doubly conditional (`src/libopensc/ctx.c:122-128`):

```c
#ifdef ENABLE_OPENSSL
	{ "entersafe",(void *(*)(void)) sc_get_entersafe_driver },
#ifdef ENABLE_SM
	{ "epass2003",(void *(*)(void)) sc_get_epass2003_driver },
#endif
#endif
```

Both macros are required. On Windows the flags come from `win32/Make.rules.mak`:

| Macro | Where | Behaviour |
|---|---|---|
| `ENABLE_SM` | line 36 `SM_DEF = /DENABLE_SM` | unconditional |
| `ENABLE_OPENSSL` | lines 55-59 | only if `$(VCPKG_DIR)\lib\libcrypto.lib` exists |
| `ENABLE_OPENSSL` | line 82 | manual line, **commented out** in the pinned tree |
| feature string | line 101 | `openssl` appended to `OPENSC_FEATURES` **only** when `OPENSSL_DEF` is set |

So the shipped configuration has Secure Messaging on and OpenSSL off, which compiles
out `entersafe` *and* `epass2003`. This is confirmed independently of the comments by
the installed binary itself:

```
OpenSC 0.27.1.1146 [Microsoft 1944]
Enabled features:pcsc
```

`OPENSC_FEATURES` is baked in at compile time (`Make.rules.mak:151`,
`/DOPENSC_FEATURES=...`). A binary reporting only `pcsc` therefore did **not** define
`ENABLE_OPENSSL`, and consequently cannot register `epass2003`. Corroboration: the
installed driver list also lacks `entersafe`, which needs only `ENABLE_OPENSSL`.

**Hypothesis status: CONFIRMED at source level and by runtime self-report of the
installed binary.** Driver-registration failure is a build-configuration defect, not a
hardware or ATR problem.

## 2. What the driver does, function by function

| # | Function (line) | Card I/O | Purpose | Classification |
|---|---|---|---|---|
| 1 | `epass2003_match_card` (1686) | **none** | `_sc_match_atr()` against a 23-byte masked ATR table (61-68) | `READ_ONLY` (no command) |
| 2 | `epass2003_init` → `get_data(0x86)` (1722 → 1648) | `00 CA 01 86 00` (plain, SM temporarily off, 1667-1672) | read card configuration (FIPS flag, key type, SM policy) | `READ_ONLY` |
| 3 | `epass2003_init` → `epass2003_refresh` (1754 → 924) | yes, when `exdata->sm != 0` | entry to mutual authentication; `sm` defaults to `SM_SCP01` (1719) | `AUTHENTICATION` |
| 4 | `mutual_auth` (893) → `gen_init_key` (~680) | `80 50 00 00 08 ‖ host_random(8)` | SCP01 INITIALIZE UPDATE; card returns card random + key derivation data | `AUTHENTICATION`, may start card-side session state |
| 5 | `mutual_auth` → `verify_init_key` (~820) | `84 82 03 00 10 ‖ host_cryptogram(8) ‖ mac(8)` | SCP01 EXTERNAL AUTHENTICATE; card verifies the host and sets security status | `AUTHENTICATION` + `SESSION_STATE_CHANGE` |
| 6 | `init` tail (1756-1770) | none | `sm_mode = SM_MODE_TRANSMIT`, algorithm table, max APDU sizes | `SESSION_STATE_CHANGE` (host-side only) |
| 7 | `epass2003_select_file` (~1850) | `A4` SELECT | navigate PKCS#15 DF/EF | `READ_ONLY`, but SM-wrapped |
| 8 | certificate enumeration (generic PKCS#15) | `B0` READ BINARY | read ODF/TokenInfo/certificate objects | `READ_ONLY`, but SM-wrapped |
| 9 | `sc_transmit_apdu_t` (266) | re-runs step 3-5 on `6985`/`6988` | silent session re-authentication | `AUTHENTICATION` |
| 10 | `epass2003_decipher` (2138), sign paths | `2A`/`2C` etc. | private-key use | `WRITE_OR_PROVISION` / private key — **out of scope** |

### 2.1 The default/built-in key material

```c
static unsigned char g_init_key_enc[16] = {0x01,0x02,...,0x10};   /* 94-97  */
static unsigned char g_init_key_mac[16] = {0x01,0x02,...,0x10};   /* 99-102 */
```

`epass2003_refresh()` calls `mutual_auth(card, g_init_key_enc, g_init_key_mac)`
(937). These are **built-in key constants compiled into the driver**, not credentials
supplied by the user. Running the driver against the token would therefore perform an
authentication attempt with built-in key material — exactly what the milestone policy
forbids ("Do not attempt default secure-channel keys").

### 2.2 Secure Messaging is mandatory for the read path

After a successful authentication `sm_mode` stays `SM_MODE_TRANSMIT` and every APDU is
wrapped: `plain->cla |= 0x0C;` (`card-epass2003.c:1312`). Certificate reads are
therefore performed **inside the secure channel**; there is no plain-APDU fallback.

The only path that skips authentication is when the card reports it does not require
SM (`1739-1743`):

```c
if (0x84 == data[14]) { if (0x00 == data[16]) { exdata->sm = SM_PLAIN; } }
```

`data` is the response to the plain `GET DATA 0x86` of step 2. Whether this firmware
sets that condition is **unknown**; it is the one read-only observation that could
avoid authentication entirely, and it needs approval (see §4).

## 3. Operation classification summary

| Class | Operations |
|---|---|
| `READ_ONLY` | ATR match; `GET DATA 0x86`; `SELECT`/`READ BINARY` for certificates (once a channel exists) |
| `SESSION_STATE_CHANGE` | SCP01 session establishment; `sm_mode` change; automatic re-auth retry |
| `AUTHENTICATION` | INITIALIZE UPDATE + EXTERNAL AUTHENTICATE with built-in keys |
| `WRITE_OR_PROVISION` | none in the read path; personalisation/`pkcs15-init` paths are out of scope |
| `UNKNOWN` | card-side effect of a failed EXTERNAL AUTHENTICATE (retry counters are not documented for this firmware) |

## 4. Proposed hardware test (needs separate explicit approval)

**Stage A — read-only, no authentication.** Send exactly one command:

```
00 CA 01 86 00            GET DATA, tag 0x86, plain CLA
```

* Expected: `9000` with a short configuration block (observed length 34 bytes from the
  vendor middleware, see `M4_FPT_TRANSPORT_TRACE.md`).
* State change: none known; it is a read. It is the same first command OpenSC sends.
* Evidence produced: bytes 14 and 16 decide whether SM is mandatory (`SM_PLAIN` path).
* Recovery: none required; close the PC/SC context.
* Explicitly **not** done: INITIALIZE UPDATE, EXTERNAL AUTHENTICATE, any file operation.

**Stage B — only if Stage A shows `data[14]==0x84 && data[16]==0x00`.** Then the
driver would use plain APDUs and a certificate read could be attempted without
authentication. If the condition is absent, Stage B is cancelled.

**Stage C — never in this milestone.** `opensc-tool --name epass2003` and any command
that triggers `init` would authenticate with built-in keys and is prohibited. Note that
`--name epass2003` forces the driver and *will* run `init`, so it must not be used
against the token even as a "diagnostic".

### 4.1 Automatic-selection hazard (important)

The token's ATR satisfies OpenSC's mask completely — not merely as a family candidate:

| Byte | 0-11 | 12-14 | 15 | 16 | 17 | 18-22 |
|---|---|---|---|---|---|---|
| Table value | `3B9F958131FE9F0066465305` | don't care | `0x71` | `0xDF` | `0x00` | don't care |
| Observed ATR | `3B9F958131FE9F0066465305` | `10 52 39` | `0x71` | `0xDF` | `0x00` | `15 00 00 6D` |
| Masked match | yes | — | yes | yes | yes | — |

Therefore any tool from the new build that connects to the card will pick `epass2003`
**without being told to**, and `sc_connect_card()` calls `init` immediately, which
performs the mutual authentication of §2. Consequences for handling the diagnostic
build:

* never put the build's `tools\` directory on `PATH` on a machine with a token attached;
* never run `opensc-tool -a`, `opensc-tool --list-readers` (safe) *plus* any command that
  connects, `pkcs11-tool`, `opensc-explorer` or the PKCS#11 module against this token;
* the offline acceptance test for Gate G1 is `opensc-tool --list-drivers`, which needs no
  reader and no card — that is the only command approved for this build in M4.


## 5. Blockers

1. **Authorization:** no hardware command is approved yet; Stage A requires an explicit
   go-ahead.
2. **Credential gap:** if SM is mandatory (likely, given the vendor middleware
   authenticates before reading), the native read needs legitimate session credentials
   or a documented key-provisioning procedure from Feitian/FPT. The project has none.
3. **Retry-counter risk:** an unauthenticated or wrongly-keyed EXTERNAL AUTHENTICATE
   may consume a card retry counter. No documented recovery exists, so no attempt will
   be made without vendor confirmation.

## 6. What this review does *not* establish

Driver presence, successful registration and even a correct SCP01 handshake do not
prove that this firmware's file layout, PKCS#15 objects or certificate encoding match
OpenSC's expectations. That is Gate G3/G4 work and is addressed in
`M4_PROTOCOL_CORRELATION.md`.
