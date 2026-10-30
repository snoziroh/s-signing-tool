# M5 — Vendor integration requirements (Feitian / FPT)

Purpose: list exactly what DigiCore needs to implement supported native access. This is
an integration request, not a request for secrets in chat. Nothing here asks for end-user
PINs, private keys or production credentials by message.

## 1. Required information

| # | Item | Why it is needed | Current state |
|---|---|---|---|
| 1 | Supported card model and firmware versions | the adapter must match a verified profile, not a family ATR | only the ATR family is known |
| 2 | Authorised card application identification (AID/DF name) | every read is application-scoped; the AID is encrypted in the vendor channel | unknown |
| 3 | SCP01 authentication-key provisioning or secure integration mechanism | the channel cannot be opened without legitimate keys | no credentials |
| 4 | Certificate directory and PKCS#15 layout | to select and read certificate objects without guessing | unknown |
| 5 | Secure-messaging policy (mandatory / optional, and how it is signalled) | decides whether a plain read path is even legal | observed mandatory via vendor middleware |
| 6 | Permitted read and signing operations with their APDUs | the allowlist must be the vendor's list, not our inference | inferred only |
| 7 | Supported cryptographic algorithms and key sizes | signature and hash policy must match the card | partially known for the card, not for signing |
| 8 | Key rotation and revocation responsibilities | who rotates, who revokes, what breaks | undefined |
| 9 | Retry counters and recovery procedures | an aborted authentication may consume attempts; recovery must be documented | unknown — this is why no auth was attempted |
| 10 | Licensing and redistribution terms for a native implementation | whether DigiCore may ship a native driver without the DLL | undefined |

## 2. Preferred delivery form

* A written integration guide with the items above, or
* a supported SDK whose licence permits a native Rust implementation, and
* a test card or sandbox with non-production keys for validation.

Credentials, if granted, must arrive through a provisioning mechanism the vendor
controls (for example an operator-entered key block or an HSM-backed service) — not
pasted into this repository, a document or a chat.

## 3. What DigiCore will not do, regardless of answer

* embed, extract or guess vendor authentication keys;
* attempt OpenSC's built-in default keys against production tokens;
* bypass or disable secure messaging;
* persist PINs, private keys or certificate contents in logs or source.

## 4. If native integration is not granted

Then the honest product position is:

> Native certificate access for this token family is **not available**; DigiCore
> continues to use the vendor PKCS#11 middleware for this device.

That is a compatibility constraint to document in `COMPATIBILITY_MATRIX.md` and in the
product documentation — not a problem to solve by attacking the device.

## 5. What can proceed in parallel

| Item | Depends on vendor? |
|---|---|
| SCP01 engine and its tests | no — done |
| Bounded transport and error handling | no — done |
| Adapter structure, allowlist, refusals | no — done |
| Single-command policy probe | no, but needs user approval |
| Filling the device profile | yes — items 1, 2, 4, 5 |
| Opening the channel | yes — item 3 |
| Native certificate read (Gate G6) | yes — 3, 4, 5 |
| Native signing | yes — 3, 6, 7, 9 plus a separate authorisation |
