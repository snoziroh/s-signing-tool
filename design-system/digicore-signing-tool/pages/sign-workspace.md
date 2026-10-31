# Sign workspace — overrides

> Overrides `../MASTER.md` for `app/src/components/views/SignView.tsx`.

- Layout: toolbar (48 px) · PDF canvas (fills) · inspector 340 px (300 px ≤1100 px). No page max-width.
- Inspector order is the decision order: Chứng thư ký → Hiển thị và vị trí → Mẫu chữ ký → Lưu tệp đã ký → footer.
- Footer shows the unmet-requirements checklist while anything is missing; the primary "Ký số…" stays disabled until
  certificate, placement (or invisible mode), template and output path are all present.
- Placement has a keyboard path: "Đặt ở trang N" and arrow keys (Shift = 5%) on the focused stamp. Coordinates stay
  page fractions (`lib/placement.ts`, tested); never change the stamp size (230×95 pt mirrors `stamp.rs`).
- Confirmation dialog lists document, certificate (issuer, MST, validity), visibility + page, full output path, and
  shows PIN only when the certificate needs it. Errors stay inline in the dialog.
