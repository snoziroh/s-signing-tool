# Browser approval dialog — overrides

> Overrides `../MASTER.md` for `BrowserSignDialog.tsx`.

- Origin block first: host in 16 px semibold, scheme stated; non-HTTPS shown in warning colour.
- Then action, item count, TIN, request SHA-256; then certificate radio list; then PIN (only when needed).
- Footer: countdown (danger under 30 s) · Từ chối · Ký. Ký disabled when expired, no certificate, or PIN missing.
- One answer per request id (ref guard); never auto-approve; Esc/close = reject.
