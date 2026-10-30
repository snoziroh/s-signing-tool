# M6 — Security validation (localhost signing)

Date: 2026-10-30. Scope: the two loopback services (CTSIGN HTTP, ESIGN WebSocket),
the approval boundary, PIN handling, and the native provider's refusals.

## 1. Assets and threat model

Assets: the token private key and its PIN, the document/digest actually signed, and the
user's decision to sign it.

In scope:

* a web page in the user's browser that can reach `127.0.0.1` (drive-by request,
  DNS-rebinding domain, cross-site form, sandboxed frame);
* a malicious or compromised portal origin;
* a malformed or hostile request body (size, encoding, duplicate headers).

Out of scope (documented, not claimed): a local process running as the same user. It can
call loopback and will still be stopped by the per-request user approval, but it can
also attack the browser or the OS directly; that requires OS-level isolation, not this
service.

## 2. Controls

### CTSIGN (HTTP, `127.0.0.1:<port>`)

| Control | Implementation |
|---|---|
| Loopback bind only | `tokio::net::TcpListener::bind("127.0.0.1:<port>")` |
| DNS rebinding / Host | Exactly one `Host` header, equal to `127.0.0.1:<port>`, `localhost:<port>` or `[::1]:<port>` — checked before routing (`is_local_host_header`) |
| Opaque origin | `Origin: null` refused with 403 (`has_null_origin`) |
| Cross-site form (CSRF) | Signing routes require exactly one `Content-Type: application/json` (`is_json_content_type`); an HTML form cannot send it. Read routes remain open to the legacy contract |
| Per-request approval | `ctsign::approval::run` requires the desktop dialog for **every** SignHash/SignPDF; returning success without invoking the callback is a failure |
| Approval binding | Fingerprint = SHA-256 over the exact request body, which contains the digests (SignHash) or the PDF bytes (SignPDF); displayed in the dialog. A changed document produces a different fingerprint |
| Global switch re-check | `api_signing_enabled` is re-read inside the approval callback, so disabling during the prompt cancels the signature |
| Body bound | 1 MiB (`DefaultBodyLimit`) |
| No APDU surface | No route accepts raw APDU; `/api/HubClient/{RawApdu,Transmit}`, `/api/APDU`, `/api/HubClient/SelectApplication` all 404 (regression test) |
| CORS | Wildcard is **retained** for the legacy portal contract and is explicitly *not* an authorization boundary; the controls above are |

### ESIGN (WebSocket, `ws://127.0.0.1:<port>/plugin/sign`)

| Control | Implementation |
|---|---|
| Exact path, no query | `permitted()` |
| Host | exactly `localhost:<port>` or `127.0.0.1:<port>` |
| Origin allowlist | one `Origin` header, exact match against the configured list; duplicates refused |
| Origin syntax | `https://host[:port]` or `chrome-extension://id`, no path, no userinfo (`validate_origin`) |
| Session expiry | 30 s read timeout closes an idle connection; 16 concurrent connections maximum |
| Message bound | `MAX_MESSAGE` frame/message limit |
| Approval | `BrowserSigning` dialog per request, with the certificate choice and the request fingerprint (CTS) or command/origin (ESIGN) |
| Logging | the connection handler logs origin and command outcome only; never payloads, PINs or certificate material |

### PIN handling

| Rule | Evidence |
|---|---|
| A page-supplied PIN is never used | `KeyRequest` has no PIN field; only `page_pin_present: bool`. The dialog warns and requires typing. Regression test `a_web_page_cannot_supply_a_pin` |
| The native provider accepts no PIN | every `Credential` except `None` → `AuthenticationUnsupported`; `open_session` has no APDU |
| The Windows store accepts no app PIN | `Credential::Pin` → `AuthenticationUnsupported` before the store is touched |
| PIN is bounded and zeroised | `MAX_PIN_LEN = 64`, `Zeroizing<String>` in the vendor session, dropped on `close()` |
| PIN never logged or returned | activity entries are asserted not to contain the PIN or the signed bytes; ESIGN reply always has `PIN_CODE: ""` |

### Native provider

* no authentication, no signing, no session;
* `certificates()` returns `NativeUnavailable { reason }`, never an empty list;
* no APDU is constructed outside `token::feitian`, and nothing in the product calls it;
* the M5 hardware diagnostic is a separate binary, disabled by default.

## 3. Automated security regression (M6-D)

`tests/security_regression.rs` — 7 tests, all green:

| Test | Asserts |
|---|---|
| `foreign_duplicate_and_missing_hosts_are_refused` | 403 for attacker host, wrong port, duplicate Host, missing Host |
| `a_null_origin_is_refused_even_on_a_read_route` | `Origin: null` → 403; normal loopback read → 200 |
| `signing_requires_json_and_a_non_browser_form_is_refused` | 415 for `text/plain`, form encoding and missing media type; JSON passes the gate and is then refused for authorization (403) |
| `approval_is_bound_to_the_exact_signed_bytes` | two digests produce two different 64-hex fingerprints; origin/serial/count recorded; both signatures succeeded |
| `no_apdu_surface_exists_on_the_localhost_api` | 404 for four APDU-shaped routes, GET and POST |
| `native_capability_is_never_inferred_from_detection` | no `NATIVE_CERTIFICATE_AVAILABLE`; product selects vendor with `fallback_used`; native-only selects nothing and sets a refusal |
| `a_web_page_cannot_supply_a_pin` | `KeyRequest` records only the boolean and carries no PIN |

Additional unit tests: CTSIGN Host/media-type helpers (`src/ctsign/api.rs`),
`bridge::pin_policy_tests` (page PIN never a credential), provider tests
(`native` refusal, Windows store rejects app PIN, credential redaction), and
`windows_store::personal_store_enumerates_through_a_read_only_open`.

## 4. Migration plan for legacy PIN paths

**Before M6:** a portal could send `PIN_CODE`; if the user left the dialog's PIN field
empty, the page-supplied value was used for the token login.

**After M6:** the value is parsed only to detect that the page tried to send a PIN. It is
discarded, never stored, never logged, and never reaches a provider. The dialog shows:
"Trang web đã gửi kèm mã PIN. Digicore không dùng mã PIN do trang gửi — hãy tự nhập mã PIN
bên dưới." The user must type the PIN.

**Compatibility:** portals may keep sending `PIN_CODE`; nothing breaks at the protocol
level (the field is accepted and ignored; the reply's `PIN_CODE` stays empty). What
changes is that a fully unattended flow can no longer sign without the user typing the
PIN — that is the intended security property, not a regression to be reverted.

**No opt-back-in:** there is no setting that re-enables page-supplied PINs. If a
deployment truly needs unattended signing, the correct mechanism is a documented
server-side signing service with its own key custody, not a browser-supplied PIN.

**CTSIGN** never had a PIN path: `SignHash`/`SignPDF` act on an already-loaded identity
and still require the per-request desktop approval. The legacy read endpoints
(`GetInfoCert`, `Version`, `GetCert`) remain unauthenticated by contract; they expose no
signing capability.

## 5. Residual risks

| Risk | Status |
|---|---|
| CORS wildcard on CTSIGN | accepted for legacy compatibility; not an authorization boundary; documented |
| CTSIGN read endpoints unauthenticated | by contract; no key material or signing |
| Local malware as the same user | out of scope; approval still required per signature |
| User approves a malicious document | UI shows origin, command, count and fingerprint; that is the available evidence |
| Vendor DLL authenticity | hash + Authenticode recorded in `vendor/fpt-ca/PROVENANCE.md`; loaded only from `pkcs11/` beside the app; not verified at load time |
| No rate limiting | bounded body/timeouts; approval serialises signing |
| Installer/binaries unsigned locally | signing is a release requirement; see `M6_PACKAGING_REPORT.md` |

## 6. Logging review

Activity entries contain channel, action, origin/client, certificate serial, signer
display name, outcome, duration and a message. They do **not** contain: PINs, private
keys, certificate DER, document bytes, digests or request bodies. `tests/esign_bridge.rs`
asserts the PIN and signed payload never appear.
