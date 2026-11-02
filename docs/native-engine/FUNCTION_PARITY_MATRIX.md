# Function parity

| Function | Existing code | Native engine |
|---|---|---|
| Reader/card events | Tauri PC/SC watcher | Existing watcher retained; CLI diagnostic added |
| ATR and protocol | Existing reader inventory; protocol now in new CLI diagnostic | PC/SC discovery only |
| Certificates and key association | PKCS#11 / Windows store | BLOCKED, no native adapter |
| PIN, raw signing, PDF/CMS | Existing code; hardware proof absent | BLOCKED |
| ESIGN/CTSIGN, UI, installer | Existing implementation retained | No native signing route yet |

No UI or document signing path has been migrated to a common provider abstraction. A matching ATR does not grant signing capability.
