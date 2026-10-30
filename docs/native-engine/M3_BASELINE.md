# M3 baseline — 2026-10-30

Repository `D:\Workplace\digicore\digicore-signing-tool`, branch `feature/native-token-engine`, HEAD `0be60f4c203311b3e1ffbf79451caf9bfe0d8910`. At start: modified `.gitignore`, `src/cli_esign.rs`, `src/token/mod.rs`; untracked `docs/`, `src/token/native.rs`, `src/token/native_certificate.rs`, `src/token/native_transport.rs`. These existing changes were preserved. No commit was made. M3 adds `examples/m3_vendor_reference.rs` and M3 reports.

Previous and M3 PC/SC observation: `FT ePass2003Auto 0`, present, T=1, ATR `3B9F958131FE9F006646530510523971DF00001500006D`; only a family candidate. M3 `opensc-tool --list-readers` independently reports reader 0 and a present card. FPT `vendor/fpt-ca/fptca_v4.dll` file version `1, 1, 20, 1221`, SHA-256 `D5FBF36D2A586FBCD2DF69C10183F9E15C82801CC5CED5D8F35E017F7579188E`, Authenticode status Valid. This version identifies the file, not necessarily all installed dependencies.

Reproduced via `cargo run --quiet --example m3_vendor_reference -- <absolute FPT DLL path>`: `token_count=1 certificate_objects=2 complete_x509_der=2`. It uses read-only sessions, class-CERTIFICATE search and CKA_VALUE only; no application call to C_Login or C_Sign. Output contains aggregate counts, no DER, IDs or fingerprint. The library still executes its own internal initialization and lifecycle; opaque vendor internal behavior is not known. No traffic capture was made.

Legacy: `src/token/discovery/mod.rs` scans modules, probes token slots in child processes and calls `probe-cert` per recognized token. `src/token/pkcs11.rs::certificates` opens a read-only session, searches certificate objects, reads ID, label, value and summarizes DER. `src/token/context.rs` manages shared initialized contexts. DigiCore's existing discovery additionally emits attributes, unlike the aggregate-only diagnostic.

Software baseline results are in TEST_REPORT.md; no hardware signing test was deliberately run. Environment-dependent tests may skip or return early.
