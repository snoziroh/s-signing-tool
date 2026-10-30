# M3 native read report

`GATE_B_NATIVE_CERTIFICATE_READ = BLOCKED`. No native APDU, card application selection, certificate-directory read, native DER, fingerprint comparison, or native-process DLL-isolation check occurred. FPT reference read two DER objects through PKCS#11; it is not a native result. Standalone DER fixture parsing and internal transport mock tests do not prove device compatibility. No read-only adapter or provider flag was enabled because device-specific protocol, read authorization and response interpretation are not established.
