# Hardware policy result — read-only GET DATA

Date: 2026-10-30. Scope: audit the M5 single-command diagnostic and decide whether any
read-only hardware operation was permitted in this investigation.

**Result: `NO_HARDWARE_OPERATION_IN_THIS_TASK`.** No card was connected to, no APDU was
transmitted, no PIN was requested and no SCP01 authentication was attempted. The audit
below is a source and policy review, not a new hardware run.

The only application-level APDU sent by the project's own native/diagnostic code remains
the separately approved M6/G4 run, recorded in `M6_GATE_DECISION.md` §2: exactly one
`00 CA 01 86 00`, status `9000`, 32 response bytes, `data[14]=0x84`,
`data[16]=0x01`, clean `LeaveCard` disconnect. This task did not repeat it.

## 1. The one permitted command

`examples/m5_get_data_86.rs` defines exactly one command:

```rust
const APPROVED_COMMAND: [u8; 5] = [0x00, 0xCA, 0x01, 0x86, 0x00];
```

Decoded:

| Field | Value | Meaning |
|---|---|---|
| CLA | `00` | plain, no secure messaging |
| INS | `CA` | GET DATA |
| P1 | `01` | GET DATA reference qualifier |
| P2 | `86` | tag `0x86` (the object OpenSC's ePass2003 init reads first) |
| Lc | — | absent |
| Le | `00` | 256-byte short response |

This is the first APDU the FPT middleware sent in the M4 trace (`00CA0186`) and the first
APDU OpenSC's ePass2003 `init` sends (`get_data(card, 0x86)` at
`card-epass2003.c:1722`, with SM temporarily disabled inside `get_data`). The binary
exists because that single observation was the only remaining read-only test that could
distinguish "the card reports plain mode" from "the card requires SCP01".

## 2. Source audit — exactly one GET DATA, one transmit

| Check | Evidence | Verdict |
|---|---|---|
| Command is a fixed constant | `APPROVED_COMMAND`, line 27 | exact `00 CA 01 86 00` |
| No command-line APDU input | only `--i-approve-read-only-86` is parsed (line 34) | no caller-controlled APDU |
| Disabled by default | exits 2 without the flag (lines 41–45) | no accidental run |
| Second approval gate | requires typed `SEND 00CA0186` (lines 46–52) | human confirmation |
| Reader is constrained | name must contain `ePass2003Auto` and card must be present (lines 75–94) | not any reader |
| Ambiguity refused | more than one matching reader is an error (lines 84–90) | cannot pick the wrong card |
| Exactly one transmit | one `card.transmit(&APPROVED_COMMAND, ...)` at line 100 | one application APDU |
| No loop | no retry, no chaining, no second command, no `transmit` after line 100 | one shot |
| No authentication | no INITIALIZE UPDATE, EXTERNAL AUTHENTICATE, VERIFY, PSO, key or PIN code | none |
| Response handling is bounded | fixed 260-byte buffer; only status, length and bytes 14/16 printed | no bulk data output |
| Teardown | explicit `Disposition::LeaveCard` (line 131) | no reset-by-drop |
| Exit codes | 0 sent, 2 not approved, 1 transport error | deterministic |

The only `transmit` call in the file is line 100. `context.get_status_change` and
`context.connect` are PC/SC session operations, not APDUs. The card is activated by
`connect` (the reader/PC/SC layer may exchange protocol/ATR traffic), but the example
constructs and sends **one** application-level command.

No other command is reachable: there is no argument parser for APDUs, no environment
variable, no network input and no loop. The command is compile-time constant.

## 3. Secure Messaging policy — what the card reports

### 3.1 The pinned source

Source: OpenSC [`7531abd`](https://github.com/OpenSC/OpenSC/commit/7531abdb1489754cd349f39aff0f0b9ea7217496),
`src/libopensc/card-epass2003.c`.

Relevant behaviour:

```c
/* 0x00:plain; 0x01:scp01 sm */
#define SM_PLAIN  0x00
#define SM_SCP01  0x01

/* init: */
exdata->sm = SM_SCP01;                          /* line 1719 */
if (SC_SUCCESS != get_data(card, 0x86, ...))    /* line 1722 */
        return SC_ERROR_INVALID_CARD;

if (0x84 == data[14]) {                         /* line 1739 */
        if (0x00 == data[16]) {                 /* line 1740 */
                exdata->sm = SM_PLAIN;          /* line 1741 */
        }
}

epass2003_refresh(card);                        /* line 1754 */
```

`get_data(0x86)` explicitly turns SM off for this one command:

```c
if (0x86 == type) {
        unsigned char tmp_sm = exdata->sm;
        exdata->sm = SM_PLAIN;                  /* lines 1669-1672 */
        r = sc_transmit_apdu(card, &apdu);
        exdata->sm = tmp_sm;
}
```

`epass2003_refresh()` then calls `mutual_auth(card, g_init_key_enc, g_init_key_mac)`
when `exdata->sm` is non-zero; those are the driver's built-in `01..10` constants.
That is why pointing OpenSC at this token would perform an SCP01 authentication with
default key material — prohibited by this project.

### 3.2 The observed policy bytes

M6/G4 returned `9000` with 32 data bytes. The diagnostic printed:

```
Byte 14 : 84
Byte 16 : 01
```

Under OpenSC's own interpretation:

* `data[14] == 0x84` matches the expected tag;
* `data[16] == 0x00` is **not** true (the value is `0x01`);
* therefore `SM_PLAIN` is **not** selected; the driver keeps its default `SM_SCP01`
  and would authenticate before file operations.

The value `0x01` is also the driver's `SM_SCP01` constant. That is consistent with the
field meaning "SCP01", but the card's vendor documentation for this exact field has not
been obtained. The defensible statement is narrower: **the card did not report the
condition OpenSC uses for plain mode.**

### 3.3 What this does and does not prove

Proven by the G4 result:

* tag `0x86` is readable with a plain `GET DATA` and returns `9000`;
* the card's policy block is 32 bytes in that response;
* the two bytes OpenSC uses for its plain/SCP01 decision are `0x84` and `0x01`;
* OpenSC's `SM_PLAIN` condition (`0x84`/`0x00`) is not met;
* the vendor middleware's observed behaviour (SCP01 before reads) is consistent with
  that result.

Not proven:

* that `SELECT`/`READ BINARY` for certificates would succeed without SM;
* that the card has any certificate readable through a plain path;
* that the application AID or PKCS#15 layout is known;
* that no secure-channel credentials are needed;
* that the field at byte 16 has exactly the vendor meaning "SCP01 required";
* that a failed SCP01 attempt is safe with respect to retry counters.

A single successful plain `GET DATA` proves only that **this one object** is readable
plain. It is not a licence to send file-selection or read commands, and it does not
establish Gate B.

### 3.4 Why no further read was attempted

* **No approval.** Task 2 requires separate explicit approval for a hardware operation;
  none was given for this investigation. Prior M6 approval covered one command on one
  date, not a new run.
* **No legitimate SCP01 credentials.** G5 is still blocked. The project has no vendor
  key material and will not use OpenSC's built-in `01..10` keys.
* **No confirmed application layout.** Even with a channel, the AID and PKCS#15
  certificate layout are unverified (G3).
* **Retry-counter risk.** An EXTERNAL AUTHENTICATE with wrong/default keys could consume
  a card-side retry counter. The firmware's recovery policy is undocumented. No attempt
  is justified.
* **No test token.** There is no non-production token or isolated test environment for a
  risky probe.

## 4. Policy compliance checklist

| Rule | Status |
|---|---|
| Only one GET DATA command permitted | **Pass** — single `const` command, single transmit |
| Do not execute on the real device without separate approval | **Pass** — no hardware operation in this task |
| If approved, perform exactly one M5 read | **Not applicable** — no approval; the M6 run is the recorded approved instance |
| Do not send SCP01 authentication | **Pass** — no such code path in the example; none sent |
| Do not send PIN | **Pass** — no PIN input or VERIFY path |
| Do not try default keys | **Pass** — no key material in the example; OpenSC default keys explicitly prohibited |
| Do not read certificates | **Pass** — no certificate data was read or printed |
| Do not write/provision/reset | **Pass** — no write APDU, no reset; `LeaveCard` |
| Do not change driver/registry mapping | **Pass** — no installation or registry write |

## 5. If a future read is separately approved

The approved M5 procedure, if it is ever re-authorised, is:

```powershell
cargo run --example m5_get_data_86 -- --i-approve-read-only-86
# operator types exactly: SEND 00CA0186
```

It must remain one command, one transmit, one clean `LeaveCard` disconnect, and must
print only the status word, response length and bytes 14/16. It must not be extended into
a certificate read, a PIN prompt or an SCP01 handshake in the same run.

A certificate read is a **different** operation. It needs, at minimum:

1. a vendor-confirmed or independently verified application AID and file layout;
2. a documented SM policy for that application;
3. legitimate credentials or a vendor-supported unauthenticated path;
4. a separate approval bound to the exact command sequence and the test token;
5. a recovery plan for status words and retry counters.

None of those exist today.

## 6. Result

| Gate | Status after this task |
|---|---|
| G4 — one approved plain read | **PASS** (M6; not re-run here) |
| G5 — legitimate SCP01 credentials | **BLOCKED** |
| G6 — native certificate DER | **BLOCKED** |
| Gate B — native certificate read | **BLOCKED** |
| B — native read path possible | **Not established** |

The GET DATA result remains an important negative signal for the plain path, but it is
not an absolute impossibility proof. The honest conclusion is: **the only permitted
read-only observation was made and did not show a plain read path; no further native
read is justified without vendor credentials or a new documented policy.**
