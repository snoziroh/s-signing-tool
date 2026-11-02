# Certificates — overrides

> Overrides `../MASTER.md` for `CertificatesView.tsx` and `DiagnosticsView.tsx`.

- Tabs: Chứng thư (default) · USB token · Nhà cung cấp CA. Width "wide" (1180 px).
- Chứng thư tab: search + source filter, list (listbox, arrow keys) + 300 px inspector. Selecting a row never changes
  the signing certificate; only "Dùng để ký" does.
- USB token tab: one card per plugged token with `Stages` (Nhận USB → Bộ kết nối → Truy cập token → Đọc chứng thư →
  Sẵn sàng ký) from `lib/devices.ts`; recovery text + "Tìm lại" + "Chẩn đoán chi tiết".
- PKCS#11 / PC/SC / ATR / SHA-256 appear only in Nâng cao › Chẩn đoán thiết bị.
- CA logos keep a white frame in both themes.
