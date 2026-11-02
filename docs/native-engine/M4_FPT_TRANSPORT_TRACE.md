# M4 — FPT PKCS#11 reference transport trace

Status: **runtime evidence obtained. Gate G2 = PASS.**
Scope: one read-only certificate enumeration with the vendor middleware. No login,
signing, PIN, key generation, token initialisation, provisioning or DLL modification.
The DLL was not patched; the file on disk is unchanged (SHA-256 below).

## 1. Method

The question "does the FPT DLL really use Windows PC/SC?" cannot be answered from the
import table. It was answered by loading a **process-scoped observation shim** next to
the harness executable:

* `WinSCard.dll` (159,232 bytes, built from `.m4-research/fpt-trace/winscard_proxy.c`)
  exports the complete PC/SC surface plus the `g_rgSCardT0Pci`/`g_rgSCardT1Pci`/
  `g_rgSCardRawPci` data symbols the DLL statically imports.
* Every call is forwarded unchanged to `%SystemRoot%\System32\winscard.dll` (loaded by
  absolute path, which is why the shim does not intercept itself).
* Because the shim sits in the harness directory and `WinSCard.dll` is not a KnownDLL,
  the loader resolves the DLL's import to the shim **for that process only**. Nothing
  global is installed, no registry redirect, no system-wide hooking.
* Logged: monotonic timestamp, function name, argument *shapes* (scope, reader-name
  length, share mode, preferred protocol, buffer capacities), return code, negotiated
  protocol, ATR length, and for `SCardTransmit` the APDU header (CLA/INS/P1/P2/Lc/Le),
  send length, receive length and status word.
* **Never logged:** reader names, certificate bytes, PINs, keys, SM cryptograms or any
  APDU data field. `M4_TRACE_DATA=1` exists but was **not** used for this run.

Harness: `examples/m3_vendor_reference.rs`, unmodified (aggregate counts only),
built with `cargo build --example m3_vendor_reference`.

Environment: Windows 11 26100, `winscard.dll` 10.0.26100.3323 (Microsoft), one reader
`FT ePass2003Auto 0`, T=1. Vendor module `vendor/fpt-ca/fptca_v4.dll`, file version
`1.1.20.1221`, SHA-256 `D5FBF36D2A586FBCD2DF69C10183F9E15C82801CC5CED5D8F35E017F7579188E`,
Authenticode Valid — **unmodified**.

## 2. Result of the permitted operation

```
token_count=1 certificate_objects=2 complete_x509_der=2
```

Three consecutive runs produced the same 43 APDUs in the same order (run 3 also
confirmed that no new process appears). Raw traces are kept outside the repository in
`.m4-research/fpt-trace/run/trace*.log` and are not committed.

## 3. Call accounting (one enumeration)

| Function | Calls |
|---|---|
| `SCardTransmit` | 43 |
| `SCardBeginTransaction` / `SCardEndTransaction` | 24 / 24 |
| `SCardIsValidContext` | 24 |
| `SCardEstablishContext` | 5 |
| `SCardListReadersA` | 4 |
| `SCardReleaseContext` | 4 |
| `SCardGetStatusChangeW` | 3 |
| `SCardConnectW` | 1 |
| `SCardDisconnect` | 1 |
| `SCardControl` | **0** |
| `SCardGetAttrib` / `SCardSetAttrib` / `SCardReconnect` / `SCardCancel` | **0** |

Only two calls returned non-success, both benign lifecycle probes:
`SCardGetStatusChangeW` → `0x8010000A` (`SCARD_E_TIMEOUT`, 1 s reader poll) and
`SCardIsValidContext` → `0x00000006` (`SCARD_E_INVALID_HANDLE`, stale context check).

## 4. Ordering (abridged)

```
0.66 s   shim loaded, real winscard resolved
2.8 s    SCardEstablishContext(scope=USER)         -> 0
3.1 s    SCardListReadersA (cap 0, then 20)        -> 0, 20 bytes  (one reader)
2.0 s    SCardGetStatusChangeW(timeout=1000, 2)    -> 0
2.0 s    SCardReleaseContext                       -> 0
2.0 s    SCardEstablishContext                     -> 0
3.0 s    SCardGetStatusChangeW                     -> SCARD_E_TIMEOUT
3.0 s    SCardReleaseContext / SCardIsValidContext
3.1 s    SCardEstablishContext                     -> 0
3.14 s   SCardIsValidContext x2                    -> 0
3.17 s   SCardConnectW(reader_chars=18, SHARED, ANY) -> 0, protocol = T1 (0x2)
3.17 s   SCardBeginTransaction
3.171 s  SCardTransmit  00 CA 01 86 00                 recv 34   SW 9000   <-- GET DATA 0x86
3.172 s  SCardTransmit  80 50 00 00 08 + 8 bytes       recv 30   SW 9000   <-- INITIALIZE UPDATE
3.173 s  SCardTransmit  84 82 03 00 10 + 16 bytes      recv  2   SW 9000   <-- EXTERNAL AUTHENTICATE
3.174 s  SCardTransmit  0C CA 01 84 + 13               recv 35   SW 9000   \  secure-messaging
3.176 s  SCardTransmit  0C A4 00 00 + 32               recv 67   SW 9000   |  wrapped file
   ...   21 x SELECT, 11 x READ BINARY, 5 x GET DATA    all SW 9000        /  navigation + reads
3.645 s  SCardDisconnect(LEAVE) / SCardReleaseContext
```

## 5. APDU semantics observed inside the session

All post-authentication APDUs carry `CLA = 0x0C`, i.e. the ISO 7816 secure-messaging
bit pattern. Inner headers are encrypted, so the following are the *wrapped* headers:

| Wrapped header | Count | Receive lengths | Meaning |
|---|---|---|---|
| `0C A4 00 00` | 21 | 51 or 67 | SELECT (DF/EF navigation) |
| `0C B0 00 00` | 8 | 325, 501, 517, 533, 1061, 1493, 1685, 1749, 1877 | READ BINARY offset 0 |
| `0C B0 07 38` | 1 | 1253 | READ BINARY continuation |
| `0C CA 01 81` | 3 | 67 | GET DATA (PKCS#15 objects) |
| `0C CA 01 82` | 1 | 35 | GET DATA |
| `0C CA 01 83` | 1 | 51 | GET DATA |
| `0C CA 01 84` | 1 | 35 | GET DATA (first command after authentication) |

The three plain commands precede the channel and match the OpenSC `epass2003` sequence
exactly (see §7).

## 6. Required evidence — direct answers

1. **Does the reference operation actually use Windows PC/SC?**
   *Yes, proven at runtime.* 9 distinct WinSCard entry points, 43 `SCardTransmit`
   calls, all returning normally, all inside the harness process.
2. **Does card communication occur during certificate enumeration?**
   *Yes.* Authentication plus 32 file/object commands with `9000`, several of which
   return 1–1.9 KB blocks — the certificate material itself.
3. **Is certificate data read from the token or from a cache?**
   *From the token.* Each fresh process re-establishes a session and re-issues the same
   43 APDUs; a run with a cold process still returns two complete certificates. No
   local file/registry/CNG cache was consulted: the payload bytes arrive as SM-wrapped
   `READ BINARY` responses.
4. **Does public-certificate access involve a secure channel?**
   *Yes, mandatorily.* INITIALIZE UPDATE + EXTERNAL AUTHENTICATE succeed **before** any
   SELECT/READ, and every subsequent APDU uses `CLA 0x0C`. There is no plain read path
   in this firmware, at least not through the vendor middleware.
5. **Can protocol/application identification be independently verified?**
   *Protocol family: yes* — the three plain commands are byte-for-byte the OpenSC
   ePass2003 SCP01 prologue. *Application identity: no* — the AID and all file IDs are
   encrypted inside the SM envelope and were deliberately not decrypted.
6. **Can the identified read operations be implemented without vendor middleware?**
   *Only with legitimate session credentials.* The read operations themselves are
   ordinary ISO 7816 SELECT/READ BINARY inside SCP01, and OpenSC already implements
   that envelope. But the channel cannot be opened without the card's authentication
   keys. The DLL holds them internally and uses them without the application supplying
   anything; the project does not have them and will not guess them.

## 7. Correlation with the OpenSC driver (summary; detail in `M4_PROTOCOL_CORRELATION.md`)

| Observation | OpenSC `card-epass2003.c` | Match |
|---|---|---|
| first command `00 CA 01 86 00`, plain | `get_data(card, 0x86)`, `exdata->sm` forced to `SM_PLAIN` (1663-1672) | identical |
| `80 50 00 00 08` + 8-byte random | `gen_init_key()`, `sc_format_apdu(..., 0x50, 0x00, 0x00)`, `cla = 0x80`, `lc = 8` (701-704) | identical |
| `84 82 03 00 10` + 16 bytes | `verify_init_key()`, `sc_format_apdu(..., 0x82, 0x03, 0x00)`, `cla = 0x84`, `lc = 16` (878-881) | identical |
| all later APDUs `CLA 0x0C` | `plain->cla |= 0x0C;` (1312) | identical |
| GET DATA tags `0x81..0x84` | `get_data()` used for card/PKCS#15 objects | consistent |

This is independent corroboration: two unrelated implementations (vendor middleware
and OpenSC) drive this token through the same SCP01 handshake.

## 8. Limitations and what must not be concluded

* Observing a command does **not** make it safe or authorised. The vendor DLL
  authenticates automatically; the project did not direct those commands.
* The inner (plaintext) APDUs, the AID, the file IDs and the session keys were not
  captured and will not be. Decrypting SM would require the session keys.
* "Implemented without the DLL" is true only at the protocol level. Without legitimate
  key material the native path cannot open the channel, so Gate G4 stays blocked.
* The two certificates were validated structurally only; no content, serial or
  fingerprint is recorded in this document or in any committed file.

## 9. Artifacts (outside the repository, not committed)

| Artifact | Path |
|---|---|
| Shim source / DEF | `.m4-research/fpt-trace/winscard_proxy.c`, `.def` |
| Built shim | `.m4-research/fpt-trace/WinSCard.dll` |
| Harness + module + shim run dir | `.m4-research/fpt-trace/run/` |
| Raw traces (3 runs) | `.m4-research/fpt-trace/run/trace*.log` |
| Build log | `.m4-research/fpt-trace/cl.log` |
