# M5 — Controlled hardware diagnostic

**Gate G4: BLOCKED.** The diagnostic exists, compiles and is disabled by default; it has
**not been run** because the user has not approved a hardware operation.

## 1. The single command

```
00 CA 01 86 00          GET DATA, tag 0x86, plain CLA, no data, Le = 0
```

This is the first command the working FPT middleware sent (M4 trace, `00CA0186`,
response 34 bytes including the status word), and the first command OpenSC's ePass2003
driver sends (`get_data(card, 0x86)`, `card-epass2003.c:1663-1672`, called from
`init` at line 1722, with secure messaging temporarily disabled).

## 2. Binary and controls

`examples/m5_get_data_86.rs`:

| Requirement | Implementation |
|---|---|
| Disabled by default | exits with code 2 unless `--i-approve-read-only-86` is passed |
| Displays command and purpose | printed before any action |
| Separate explicit approval | also requires the operator to type `SEND 00CA0186` |
| Verified reader | matches the `ePass2003Auto` reader name and requires a present card |
| Sends once | a single `card.transmit` of a `const` 5-byte command |
| Never INITIALIZE UPDATE / EXTERNAL AUTHENTICATE | there is no code path for either; a test asserts the constant |
| Never keys or PIN | no key or PIN input exists |
| Records only what is needed | status word, data length, byte 14 and byte 16 |
| Disconnects | drops the card and context, then exits |
| Does not continue | no other operation follows; there is no loop |

## 3. Interpretation (from the pinned source)

OpenSC decides whether plain APDUs are allowed by inspecting the `GET DATA 0x86`
response (`card-epass2003.c:1739-1743`):

```c
if (0x84 == data[14]) { if (0x00 == data[16]) { exdata->sm = SM_PLAIN; } }
```

* `data[14] == 0x84 && data[16] == 0x00` → the driver would keep secure messaging off,
  i.e. this firmware claims plain APDUs are permitted.
* Anything else → the driver would establish SCP01 before any file operation, which is
  consistent with what the vendor middleware does.

The diagnostic prints that comparison but states its limits on the console.

## 4. What the result would and would not mean

**Would mean:** the card's own policy indicator, read with a read-only command that sends
no credential and changes no state, and whether it matches the condition OpenSC expects.

**Would not mean:**

* permission to read certificates;
* that secure-channel credentials are unnecessary (a plain `GET DATA` succeeding only
  proves that this one object is readable without a channel);
* that the application AID or file layout is now known;
* that Gate G3 is satisfied — the application layer stays unverified either way.

A positive result would change exactly one thing: it would tell us whether a
non-authenticated read path is even worth pursuing with the vendor. It would not lift
Gate B.

## 5. Why it was not run

The milestone requires explicit approval for a hardware operation and none was given.
Running it unapproved would violate both the milestone rules and the project policy of
not touching the token without a reviewed, approved command. All offline work was
completed instead.

## 6. Preconditions for approval

1. The reader reports the token present (verified in M1–M4).
2. The operator accepts that a single plain read will be sent.
3. The operator understands that this does **not** authorise further steps.

If approved, the run is: build the example, execute with the flag, type the phrase, read
the five output lines, disconnect. Recovery: none required — the command is a read.

## 7. Next verified prerequisite

Approval for this one command is the only outstanding item that a human can unblock
today. Everything else needs the vendor (see `M5_VENDOR_INTEGRATION_REQUIREMENTS.md`).

## 8. Verified offline (approval gates only)

Neither check touches the card; both were run and both exit before any PC/SC call.

| Situation | Result |
|---|---|
| no flag | exit 2, "Refusing to run: this diagnostic is disabled by default." |
| flag present, wrong phrase typed on stdin | exit 2, "Approval phrase did not match; nothing was sent." |

Only a matching flag **and** the exact phrase reach the reader lookup, and even then a
single `const` command is transmitted once.