# M2 protocol verification — 2026-10-30

OpenSC pinned source: [`7531abdb1489754cd349f39aff0f0b9ea7217496`](https://github.com/OpenSC/OpenSC/tree/7531abdb1489754cd349f39aff0f0b9ea7217496), examined [ePass driver](https://github.com/OpenSC/OpenSC/blob/7531abdb1489754cd349f39aff0f0b9ea7217496/src/libopensc/card-epass2003.c), and existing research on PKCS#15. This is source evidence, not evidence that this particular card implements it. No OpenSC code or keys were copied.

| Topic | Evidence | Status on this token |
|---|---|---|
| ATR | Driver matches a masked 23-byte FTCOS/ePass2003 pattern before initialization (lines 61–68, 1686–1697). | ATR observed and matches; candidate only. |
| Initialization | Driver uses unprotected GET DATA 01/86 and interprets returned bytes for FIPS, AES/DES and plain/SM mode (1648–1683, 1700–1754). | Firmware, response shape, semantics and harmlessness on this card unverified. No APDU sent. |
| Secure messaging | Driver sets SCP01, calls refresh and may perform mutual authentication with configured initial keys; AES or DES selection is based on data (925–946, 1700–1754). | Mode, legitimate key provenance, and whether SM is needed for reads unknown. Never try source defaults. |
| Application and files | Driver delegates AID selection to ISO implementation and selects FIDs/path components (1958–2041); generic PKCS#15 handling is separate. | AID, directory layout, object paths, firmware compatibility and read permissions unknown; source does not establish them for FPT provisioning. |
| Certificate/key association | PKCS#15 may describe objects and paths; vendor baseline has two distinct CKA_IDs. | Native object layout and correspondence unverified. Vendor CKA_ID is not evidence of a native file path. |
| T=0/T=1 | PC/SC handles negotiated protocol. | Earlier native discovery observed T=1; no command transport or hotplug acceptance. |

Exact prerequisite: authoritative Feitian/FPT documentation or a vendor-approved, firmware-specific protocol identification procedure establishing safe non-authenticated commands, application identity, certificate layout and read access, plus authorized secure-channel credentials if required. Then implement a bounded adapter for that verified variant, test against a software card/fixtures, and obtain authorization for that specific read procedure before hardware use. A source ATR match or an unknown GET DATA response alone is insufficient. Do not invoke OpenSC initialization against the token: it can proceed to mutual authentication.
