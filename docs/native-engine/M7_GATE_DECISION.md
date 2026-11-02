# M7 gate decision — superseded for the R1 reference path

2026-10-30. The original M7 table below was written when only standalone
orchestration primitives existed. **M7-R1 now implements and hardware-tests the
reference FPT path.** The authoritative R1 result is
`M7R1_GATE_DECISION.md`; the detailed reports are:

* `M7R1_DEVICE_VOLUME_ASSOCIATION.md`
* `M7R1_FPT_NSIS_EXTRACTION.md`
* `M7R1_WORKER_SECURITY.md`
* `M7R1_PKCS11_HARDWARE_PROOF.md`
* `M7R1_RESOLVER_INTEGRATION.md`

## Current status at a glance

| Old gate | Status after R1 | Evidence |
|---|---|---|
| M7-A | **PASS** | PnP container + storage-number association, live; wrong/ambiguous cases unit-tested |
| M7-B | **PASS** | automatic scan of the verified volume found `E:\fptca_v4_installer.exe` |
| M7-C | **PASS** | 43 entries, 5 candidates, x86/x64 duplicates preserved |
| M7-D | **PASS** | pinned SHA-256/size + Authenticode + signer + exact DLL allow-list |
| M7-E | **PARTIAL** | embedded path is worker-only; installed/bundled legacy signing remains in-process and is reported/gated |
| M7-F | **PASS** | USB Embedded → DigiCore Bundled → Windows Installed, live and unit-tested |
| M7-G | **PARTIAL** | cache + integrity tests implemented; persistent cache disabled by policy |
| M7-H | **PASS (visual pending)** | Tauri `middleware_status`, React panel, source labels, progression; build passes |
| M7-I | **PASS** | 2 DER certificates from the extracted x64 DLL; fingerprints match the vendor baseline |
| M7-J | **PARTIAL** | reference-device hardware test passed; no clean Windows VM packaging run |
| M7-K | **PASS** | 179 Rust tests + 6 frontend tests; packaged extractor remains a deployment blocker |
| M7-L | **NOT ATTEMPTED** | no PIN, login or signing |

## Recorded blockers

1. Production extractor packaging: the pilot used system-installed 7-Zip
   (`C:\Program Files\7-Zip\7z.exe`), origin `SystemInstalled`. App-local
   `7za.exe`/`7zr.exe` (or an in-process NSIS reader) must be packaged before
   deployment; the current resolver fails closed without one.
2. Persistent cache/redistribution: not authorized. Extraction is temporary;
   no FPT DLL is committed or redistributed.
3. x86 embedded evidence: the x86 payload is identified/hashed but the evidence
   worker built here is x64.
4. Visual UI acceptance and multi-reader hardware acceptance were not captured.
5. The baseline comparison copy is byte-identical to the extracted payload; a
   clean-VM installed-FPT baseline is still needed.

## Original M7 table (historical)

The following was true before R1 and is retained only as history. Do not use it
for current status.

| Gate | Original status | Then-outstanding work |
|---|---|---|
| M7-A | BLOCKED | Windows reader-to-volume discovery and live association |
| M7-B | BLOCKED | automatic associated-volume scanning |
| M7-C | BLOCKED | NSIS extraction, duplicate handling, DLL analysis |
| M7-D | BLOCKED | application trust policy |
| M7-E | BLOCKED | trusted package binding and device association; some in-process paths |
| M7-F | BLOCKED | production resolver integration |
| M7-G | BLOCKED | secure cache |
| M7-H | BLOCKED | desktop integration |
| M7-I | BLOCKED | USB-extracted DLL certificate enumeration |
| M7-J | BLOCKED | clean Windows VM test |
| M7-K | BLOCKED | milestone security/packaging tests |
| M7-L | BLOCKED | operator approval for signing |

No gate is marked PASS because a contract or mock exists. Hardware claims in the
R1 reports cite worker evidence or live command output.
