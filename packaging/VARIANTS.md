# Bản dựng và cấu hình đóng gói

Biến thể sản phẩm mặc định là `usb-first`: đóng gói 7-Zip và hai worker, không đóng gói
DLL hãng. Ứng dụng ưu tiên bộ cài được xác minh trên USB; chỉ tìm DLL trên máy khi không
thấy bộ cài trên USB. Bộ cài không thuộc hồ sơ cố định được quét cả khi chữ ký hết hạn
hoặc không xác minh được; DLL được nạp trong worker, không phải sandbox bảo mật. Bộ cài USB
không đọc được sẽ báo lỗi, không âm thầm
chuyển sang DLL trên máy. Gói cập nhật tự động tắt trong biến thể này.

```powershell
pwsh -File scripts/build-variant.ps1 -Variant usb-first
```

Hai biến thể bổ sung dùng cấu hình riêng. Không biến thể nào được tạo bằng cách sửa tay cấu hình
của biến thể kia.

| | **Compatibility** | **Native-only diagnostic** |
|---|---|---|
| Cấu hình gốc | `app/src-tauri/tauri.conf.json` (không khai báo tài nguyên hãng) | cùng cấu hình gốc |
| Lớp cấu hình | `packaging/variants/compatibility-vendor.conf.json` — chỉ dùng khi có DLL được phép phân phối | `packaging/variants/native-only.conf.json` |
| Product name | `Digicore Signing Tool` | `Digicore Signing Tool Native Diagnostic` |
| Identifier | `vn.digicore.signingtool` | `vn.digicore.signingtool.native` |
| Tài nguyên `pkcs11/` | có, nếu (và chỉ nếu) DLL khớp hash trong `vendor/fpt-ca/PROVENANCE.md` | **không có** |
| Extractor `resources/7-Zip/` | có: 7-Zip 26.05 (`7z.exe`, `7z.dll`, licence, source offer) | **không có** |
| Worker `resources/token-worker/` | có: worker x64 + worker x86 (payload USB) | **không có** |
| Updater | bật (khi phát hành có ký) | tắt, không endpoint |
| Bundle | tất cả (msi/nsis/…) | chỉ NSIS |
| Feature Rust | mặc định | `native-only` |
| Mục đích | sản phẩm | chẩn đoán, không phát hành đại trà |

## Lệnh

```powershell
# Tương thích: cần vendor/fpt-ca/fptca_v4.dll cục bộ + quyền phân phối lại
pwsh -File scripts/build-variant.ps1 -Variant compatibility

# Chẩn đoán native: không có DLL hãng
pwsh -File scripts/build-variant.ps1 -Variant native-only
```

Script kiểm tra: hash DLL so với PROVENANCE; hash `7z.exe`, `7z.dll`, `License.txt` và sự
tồn tại của `SOURCE-OFFER.md`; build và stage worker x64/x86 vào
`packaging/token-worker/`; `resources` rỗng ở biến thể native-only; `installer.nsi` không
tham chiếu `pkcs11`/`fptca`/`7-Zip`/`token-worker` ở biến thể native-only; bộ cài tương
thích phải tham chiếu đủ cả ba nhóm tài nguyên; không có thư mục `pkcs11/` cạnh tệp chạy;
in SHA-256 và trạng thái Authenticode của bộ cài. Bộ cài chưa ký chỉ được dùng nội bộ.

## Vì sao DLL hãng không còn trong Git

Quyền phân phối lại `fptca_v4.dll` chưa được FPT-CA xác nhận bằng văn bản. Từ M6, tệp này
không được theo dõi trong Git (`.gitignore` chặn `vendor/**/*.dll`); bản sao cục bộ vẫn
dùng được cho bản tương thích nội bộ. Bản phát hành công khai chỉ được đóng gói DLL sau khi
mục 7 của `M6_VENDOR_INTEGRATION_REQUEST.md` được trả lời.

Lưu ý lịch sử: blob DLL vẫn tồn tại trong commit đầu tiên. Việc viết lại lịch sử cần một
quyết định riêng; M6 chỉ loại bỏ nó khỏi cây hiện tại.

## Yêu cầu ký

* Bộ cài và tệp chạy phải được Authenticode ký trước khi phát hành.
* Gói cập nhật (`.sig`) chỉ được tạo khi có khóa ký updater; CI không ký ở nhánh thường.
* Biến thể native-only không có updater: không thể tự cập nhật thành bản có middleware.
