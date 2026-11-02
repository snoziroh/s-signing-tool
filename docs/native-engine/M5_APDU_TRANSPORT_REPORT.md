# M5 — APDU transport report

**Gate G2: PASS** — bounded encoding, response handling and typed errors are covered by
tests. No hardware is required for these results.

## 1. What changed since M4

| Area | M4 | M5 |
|---|---|---|
| Receive bound | fixed 258 bytes | caller bound, default 4096, hard maximum 16384 |
| Command model | opaque `Vec<u8>` | `Command` with validated ISO 7816 cases 1/2/3/4 short and extended |
| Response | data + SW only | `Response` with `sw1`/`sw2`, `is_success`, `more_available` (`61xx`), `correct_le` (`6Cxx`) |
| Chaining | none | `exchange_chained` follows `61xx` up to 16 rounds |
| Errors | 9 variants | adds `ChainingLimit`, `Unsupported`, keeps removal/busy/cancel/reset mapping |
| Deadlines | pre/post check | same, documented explicitly as **not** a hard timeout |

The 258-byte limit existed because the M2 transport used a fixed stack buffer. It is
gone: `PcscTransport` allocates exactly the caller's bound and rejects a larger result.
The observed certificate reads returned up to 1877 bytes per APDU (M4 trace), so 4096 is
the default and 16384 the ceiling.

## 2. Encoding rules implemented

* Case 1 → `CLA INS P1 P2`.
* Case 2 short → `… Le` (1 byte), `Le = 256` encoded as `00`.
* Case 3 short → `… Lc Data` for `Lc ≤ 255`.
* Case 4 short → `… Lc Data Le`.
* Extended forms use the `00` prefix and a big-endian length; they are produced when the
  data field or `Le` exceeds 255.
* `Command::get_response(le)` builds the `00 C0 00 00 Le` continuation.

Tests assert the exact byte sequences for all four short cases and for the extended
form (`[00 A4 00 00 00 01 00 … ]` with a 256-byte body).

## 3. Response chaining

`exchange_chained` transmits the command, then follows `61xx` with GET RESPONSE, appending
data until a final status arrives. It enforces:

* at most `MAX_CHAIN_ROUNDS = 16` continuations (`ChainingLimit`);
* the caller's total capacity, including accumulated data (`ResponseTooLarge`);
* the deadline before every dispatch (`Timeout`).

`6Cxx` is **not** auto-retried: only a protocol layer that knows the intended `Le` may
re-issue the command with the corrected length, and the transport returns the status so
the adapter can decide. The adapter does not currently need it.

## 4. Cancellation — stated precisely

`SCardTransmit` is a synchronous, non-cancellable call. `Deadline` is checked **before**
dispatch and **after** completion; it cannot interrupt a blocked transmit. The code and
the documentation say so explicitly and no "timeout" behaviour is claimed. A genuinely
enforced cancellation would require an OS-level cancel or running the transmit in an
isolatable worker that can be abandoned; neither is implemented or tested, so neither is
claimed.

## 5. Tests (`src/token/native_transport.rs`)

| Test | Proves |
|---|---|
| `encodes_every_case_in_the_shortest_form` | cases 1–4 serialize exactly |
| `encodes_extended_lengths_and_rejects_oversized_data` | extended encoding, >64 KiB rejected as `InvalidCommand` |
| `parses_status_words_and_their_meaning` | truncation, `9000`, `61xx`, `6Cxx` |
| `enforces_the_caller_buffer_bound` | `ResponseTooLarge` at the capacity and at the hard maximum |
| `follows_sixty_one_chaining_and_reports_the_final_status` | three-round chaining, GET RESPONSE bytes, final SW |
| `chaining_stops_at_the_round_limit_and_respects_the_capacity` | `ChainingLimit`, capacity rejection |
| `maps_pcsc_failures_and_honours_the_deadline_before_dispatch` | removal/busy/reset mapping, no dispatch after expiry |

## 6. Exposure

`PcscTransport` is a library type. Nothing in this milestone adds a localhost or web
route that accepts APDU bytes: the CTSIGN API surface is unchanged and the adapter is the
only producer of commands, from a closed enum. The diagnostic binary
(`examples/m5_get_data_86.rs`) sends one hard-coded command and opens no server.

## 7. Residual limits

| Limit | Consequence |
|---|---|
| No hard timeout | a wedged card can block the calling thread; the UI must run it off-thread |
| Chaining assumes `61xx` semantics | correct for ISO 7816; the vendor trace did not exercise it |
| No extended-`Lc'` secure-messaging envelope | wrapping refused rather than guessed |
| No concurrency test with two processes | sharing/removal are mapped but not stress-tested on hardware |
