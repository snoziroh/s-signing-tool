# Design System Master File — DigiCore Signing Tool

> **LOGIC:** When building a screen, first check `design-system/digicore-signing-tool/pages/<screen>.md`.
> Rules there override this file. Code is the final authority: `app/src/styles/globals.css` and `app/src/components/ui/`.
> Full rationale, including UI UX Pro Max recommendations that were rejected and why: `docs/uiux/04_DESIGN_SYSTEM.md`.

Generated with UI UX Pro Max (`--design-system`, variance 3 / motion 3 / density 7) on 2026-10-30, then reconciled with the
incumbent DigiCore identity (kept by user decision) and the Tauri CSP. Category: enterprise Windows desktop utility for
digital signing. Impeccable mode: Operate.

## Style

Minimalism / Swiss, Windows 11 layering: shell background + work surface rounded top-left; navigation pill marks the
current page. No glass, no gradients, no decorative motion, no uppercase tracked labels, no coloured side borders.

## Colour (semantic tokens in `globals.css`; light / dark)

| Role | Light | Dark |
|---|---|---|
| Shell `--background` | #eef2f6 | #0d1726 |
| Surface `--surface` | #ffffff | #13213a |
| Quiet fill `--surface-secondary` | #f6f8fa | #182a45 |
| Text `--foreground` | #1b2d45 | #eef2f6 |
| Secondary text `--muted` | #5d6f85 | #9dabbc |
| Border | #e1e7ee | #253a57 |
| Primary / selection `--accent` | #3f7aad | #3f78aa |
| Accent as text | #2f6795 | #8fbbdc |
| Success | #3f7352 | #7fb393 |
| Warning | #8a6326 | #dcab5c |
| Danger | #a7505a | #e08a94 |

Accent = primary action, current selection, focus only. Green = valid/ready only (never a CTA). Status always has text.

## Typography

Inter Variable (bundled; full Vietnamese). JetBrains Mono only for hashes, serials, ports, paths. No remote fonts (CSP).
Sizes: 11 / 12 / 13 (body) / 14 / 16 / 20 (page title) via Tailwind `text-2xs…text-xl`. Weights 400/500/600.

## Spacing, radius, elevation, motion

4 px grid (Tailwind spacing at 14 px root). Radii 8 field · 12 button/callout · 18 card · 21 dialog. Borders before
shadows; 1 px card shadow max. Transitions 100–200 ms, ease-out, state changes only; honour reduced motion.

## Layout

Title bar 44 px; sidebar 220 px / rail 56 px (auto ≤1000 px or user-collapsed); inspectors 300–340 px. Min window
980×620 must not scroll horizontally.

## Components

`Page`, `Section`, `Panel`, `SettingRow`, `Subhead`, `Dialog`, `Dropzone`, `TextInput`, `SecretInput`, `SelectField`,
`SearchInput`, `Segmented`, `Toggle`, `StatusChip`, `StatusDot`, `Stages`, `EmptyState`, `ErrorState`, `LoadingState`,
`IconButton`, `CodeBlock`, `KeyValueList`, `BrandMark`, `ServiceLogo`. Reuse before adding.

## Truth rules (non-negotiable)

- Verification shows performed checks (integrity, signature, coverage, validity dates) and lists CA chain, OCSP/CRL and
  timestamp as "Chưa kiểm tra". Never "đáng tin cậy".
- TSA is "Chưa hoạt động": stored, not requested.
- CA support: "Đã kiểm chứng" / "Chưa test" / "Chưa có bộ kết nối" — never "Không hỗ trợ" without evidence.
- Device readiness is five separate stages; never a single connected/disconnected.
- Browser requests: origin first, explicit Ký / Từ chối, page PIN ignored, countdown, single submission.

## Anti-patterns (from UI UX Pro Max, adopted)

Confusing signing flow · weak audit trail · hidden consent · emoji icons · placeholder-only labels · colour-only status.
