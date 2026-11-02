# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

(Tauri 2 desktop shell rendering a React 19 web UI; Windows is the primary target. Design language follows Windows 11 desktop conventions, not a native iOS/Android one.)

## Users

- **Everyday signer** — signs a PDF with a USB token or an installed certificate; does not know or care about PKCS#11, PC/SC or middleware. Needs to understand which certificate will sign and whether the device is ready.
- **Business user** — signs repeatedly; relies on recent documents, saved signature templates, default signing information and keyboard shortcuts.
- **Integration user** — uses DigiCore as the local bridge for signing requests started on trusted web portals (e-tax via ESIGN WebSocket, CTSigningHub-compatible CTSIGN HTTP API). Needs clear service state and trustworthy approval prompts.
- **Technical support operator** — diagnoses token, middleware and provider discovery; needs detailed, copyable technical information that ordinary users never have to read.

## Product Purpose

A local, security-sensitive desktop utility for Vietnamese digital signatures: sign PDF documents (visible or invisible signature) with certificates from USB tokens, the Windows certificate store or a session-only P12/PFX; verify PDF signatures; inspect certificates and tokens; and approve signing requests initiated by browser workflows. Success is a correctly signed file the user signed knowingly, with no surprise about certificate, placement or output location.

## Positioning

Runs entirely on the user's machine (services bound to 127.0.0.1), discovers token middleware itself (USB-embedded → DigiCore-bundled → Windows-installed), and never trusts a browser-supplied PIN or auto-approves a browser request.

## Operating Context

Windows 10/11 office desktops, often with a USB token plugged in; Vietnamese government and enterprise workflows (e-tax portal, contracts, minutes). Frameless 1320×840 window, minimum 980×620. Vietnamese UI; light, dark and system themes.

## Capabilities and Constraints

- PDF open/render (pdf.js), page navigation, zoom, click-to-place stamp (fractions of the page; 230×95 pt stamp mirrored from `src-tauri/src/stamp.rs`).
- Signature modes: visible signature, note, invisible. Templates: image+text, image only, text only; fields signer, organization, unit, email, position, signing time.
- Verification reports only: digest integrity, cryptographic signature, byte-range coverage, certificate validity dates. **Not implemented:** CA chain trust, OCSP/CRL revocation, timestamp verification.
- TSA endpoint is stored but **no timestamp request is performed**.
- PINs and OTPs are never persisted; browser-sent PINs are ignored; every browser request needs explicit approval and expires.
- Many CAs and readers are untested; "Chưa test" never means "Không hỗ trợ". Middleware detection can fail while the USB device is physically present.

## Brand Commitments

- Name: DigiCore Signing Tool (product), FPT IS–inspired identity.
- Existing identity kept and evolved (confirmed 2026-10-30): ink neutrals, Trust Blue accent, tri-bar logo (`app/public/logo.svg`), reference sheet `assets/digicore-design-system.html`.
- Service brands: eSigner (ESIGN), CTSigningHub (CTSIGN) logos in `app/src/assets/services/`. CA logos in `app/src/assets/brands/`.
- Voice: plain Vietnamese, calm and exact; technical terms (PKCS#11, PC/SC, SHA-256) only where an operator needs them.

## Evidence on Hand

- 26 NEAC-licensed CA brands with logos; support levels from `ETOKEN-SUPPORT.md` (verified: CA2, E-CA on Windows).
- No customer testimonials, certifications or trust-chain guarantees exist; none may be implied.

## Product Principles

1. Never imply a guarantee the backend does not establish.
2. The signer always sees document, certificate, readiness, placement, output and the exact action before confirming.
3. Simple by default, detailed on request: technical diagnostics are one click away, never in the signing path.
4. Explicit consent for every browser-originated signature.
5. Desktop density and keyboard efficiency over web-dashboard spectacle.

## Accessibility & Inclusion

WCAG 2.2 AA target: 4.5:1 text contrast in both themes, visible focus on every control, keyboard alternative for stamp placement, no color-only status, Vietnamese diacritics must never clip.
