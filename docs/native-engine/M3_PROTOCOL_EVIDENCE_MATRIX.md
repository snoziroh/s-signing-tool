# M3 protocol evidence matrix

| Operation / purpose | Evidence class and source | Expected result / card match | Mutation / auth / SM | Hardware allowlist, failure handling |
|---|---|---|---|---|
| PC/SC shared connect/status | VERIFIED_ON_DEVICE, native discovery and OpenSC reader list | reader, ATR, T1 | no explicit APDU; no PIN | permitted; report removal/busy and close session |
| OpenSC GET DATA 01/86 to decide mode | VERIFIED_FROM_OPEN_SOURCE, pinned ePass driver `get_data` and `init` | source interprets mode bytes; exact target firmware and response unknown | source transmits plain; semantics and access on FPT firmware UNKNOWN | NOT approved; do not send; unknown status recovery |
| Select AID/FID and read binary for certificate | VERIFIED_FROM_OPEN_SOURCE only for OpenSC generic driver mechanics | actual AID, path, response and firmware UNKNOWN | nominal reads may change session selection; PIN/SM requirements UNKNOWN | NOT approved; do not send; recovery unknown |
| SCP01 mutual authentication | VERIFIED_FROM_OPEN_SOURCE for OpenSC code | actual token mode, keys, response UNKNOWN | authenticated session, sensitive; uses keys in source | NOT approved; no defaults or guesses; fail closed |
| PKCS#11 public cert search/value | VERIFIED_ON_DEVICE via FPT middleware at API boundary | two certificate objects, two complete DER | no application C_Login/C_Sign; internal card operations UNKNOWN | authorized reference only, not native APDU evidence |

No official device-specific command specification was established. ATR is not protocol confirmation. No arbitrary APDU endpoint or actual device command was enabled. Command-specific response sizes, status meanings and recovery policies require an official variant-specific specification and fixtures.
