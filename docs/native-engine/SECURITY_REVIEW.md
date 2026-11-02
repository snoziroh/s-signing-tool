# Security review — preliminary

The new diagnostic does not accept or emit APDUs and has no network endpoint. No PIN, card writes or vendor modules are used. ATR is an identifier and should not be sent remotely or logged by default. PC/SC shared connections may still contend; no hard timeout or cancellation is implemented.

Existing ESIGN WebSocket has exact origin/host/path checks (`src/esign/websocket.rs`); this is not a complete security assessment of all localhost paths. Existing `app/src-tauri/src/bridge.rs` accepts an optional PIN from the request and prefers UI input only when supplied, so the requirement that native PIN never come from web is not satisfied by the existing bridge. Native provider authentication must explicitly reject this input and obtain PIN from local UI, without silently changing legacy contract. Request binding, localhost authentication, session expiry, cleanup, dependency audit, fuzzing, code signing and safe update require separate review and validation. No security gate is passed by this preliminary review.

## M5 — native engine security position

* **No key material in source.** `Scp01Keys` is caller-supplied; the adapter rejects
  all-zero or wrong-length keys and has no file, environment or network key-loading path.
  The published GP test keys appear only inside `#[cfg(test)]` vectors.
* **No web PIN path.** The adapter exposes no PIN, login or signing operation. The legacy
  ESIGN bridge remains the only place a PIN can arrive from a page, and it is now bounded
  and rejects control characters; it cannot reach the native engine.
* **No arbitrary APDU surface.** The adapter's command vocabulary is a three-variant
  enum. No localhost or web route accepts APDU bytes, and the CTSIGN API is unchanged.
* **No interception shim in production.** The M4 WinSCard observation shim lives only in
  `.m4-research/` (git-ignored) and is not referenced by any build.
* **Fail closed.** A failed card cryptogram, rejected EXTERNAL AUTHENTICATE, MAC mismatch,
  ICV overflow or read error closes the session and zeroises keys; responses cannot be
  replayed because each is consumed once.
* **Honest limits.** `SCardTransmit` cannot be cancelled; the deadline is checked around
  the call only and is documented as such. The extended-`Lc'` envelope is refused rather
  than guessed.
* **Residual risk unchanged.** CTSIGN still allows any origin by design (legacy portals);
  DNS rebinding is mitigated by the Host check added in M4, not by origin filtering.

No security gate is claimed by this milestone; it records the position of the new code.