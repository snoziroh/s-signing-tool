# Bộ kết nối đi kèm ứng dụng

Mục tiêu là cài Digicore Signing Tool một lần, sau đó cắm USB và nhập PIN trong ứng dụng, không yêu cầu cài trình quản lý token riêng. Chưa đạt mục tiêu này cho mọi USB hoặc cho E-CA/CA2 trên Mac M2.

## Trạng thái gói cục bộ

| Nhà cung cấp | Nền tảng / kiến trúc bộ kết nối | Mức bằng chứng | Được đưa vào gói hiện tại |
|---|---|---|---|
| E-CA | Windows x86, qua worker trong ứng dụng x64 | Đã đọc chứng thư trước đây trên máy Windows; chưa test full ký bằng PIN | Có |
| CA2 ACE | Windows x86, qua worker trong ứng dụng x64 | Đã đọc chứng thư trước đây trên máy Windows; chưa test full ký bằng PIN | Có |
| E-CA / CA2 | macOS ARM64 / universal | Chưa có bộ đọc độc lập hoàn chỉnh; đang phân tích giao thức | Không |
| Các biến thể / nhà cung cấp khác | Theo từng bộ kết nối | Có tên hàm, khởi tạo được hoặc có gói cài không đồng nghĩa đã đọc/ký được | Chưa tự động đưa vào |

Lần thử gói mới ngày 21/10/2026: cả hai bộ kết nối Windows khởi tạo thành công nhưng trả về không có token. Không dùng PIN và không ký. Đây không phải phép thử trên máy sạch hoặc trên Mac.

## Chuẩn bị và build

`token-connectors.local.json` chỉ định chính xác từng tệp, SHA-256, nền tảng, kiến trúc và mức bằng chứng. Các tệp nhị phân nguồn là dữ liệu cục bộ, không nằm trong Git. Manifest này phục vụ bản build thử nội bộ; chưa xác nhận điều kiện phân phối lại thành phần bên thứ ba cho bản phát hành công khai.

Từ M6, cấu hình gói mặc định không còn khai báo tài nguyên hãng; bản tương thích dùng lớp
`packaging/variants/compatibility-vendor.conf.json` và chỉ đóng gói DLL khi có quyền phân
phối lại. Xem `packaging/VARIANTS.md`. Các lệnh dưới đây vẫn dùng manifest cục bộ và tạo
`tauri.tokens.conf.json` riêng, nên không bị ảnh hưởng.

Từ thư mục gốc, dùng một thư mục đầu ra mới có thư mục cha tồn tại:

```powershell
node scripts/prepare-token-bundle.mjs packaging/token-connectors.local.json . .tools/token-build-new windows x86_64
scripts/node-env.ps1 pnpm exec tauri build --debug --bundles nsis --config ../.tools/token-build-new/tauri.tokens.conf.json
node --test scripts/prepare-token-bundle.test.mjs
```

Script không tải, chạy trình cài của hãng, sửa trust store hoặc ghi vào USB. Trước khi staging, script kiểm tra đường dẫn tương đối, từ chối liên kết tượng trưng, xác minh hash và header kiến trúc. Gói x64 chứa bộ kết nối x86 phải có worker x86 đúng hash. Giữ nguyên tên tệp và thành phần phụ thuộc của hãng. Không ghi đè thư mục staging đã tồn tại.

Tauri nhận bản cấu hình tài nguyên được tạo riêng; không làm thay đổi cấu hình build mặc định hoặc tự động phát hành. Bộ kết nối đặt tại `pkcs11/<nhà-cung-cấp>/<kiến-trúc>/`, worker Windows đặt cạnh tệp chạy chính. Trên macOS, tài nguyên tương ứng nằm trong `Contents/Resources/pkcs11`. Báo cáo `token-bundle.json` đi cùng gói, giữ nguyên mức bằng chứng; `static-only` không được nâng thành đã ký thành công.

Không có bộ kết nối phù hợp thì bước chuẩn bị thất bại thay vì tạo một gói rỗng rồi công bố có hỗ trợ. Hiện lệnh chọn macOS với manifest cục bộ này sẽ thất bại có chủ đích. Một thư viện universal có cả Intel và ARM64 cũng chưa chứng minh phụ thuộc, ký mã, giao thức hoặc thiết bị tương thích.

## Thêm nhà cung cấp

1. Kiểm tra nguồn, hash, phụ thuộc và kiến trúc của bộ kết nối, tách USB vật lý khỏi dịch vụ ký từ xa.
2. Nếu cần bộ đọc độc lập, khôi phục và xác minh giao thức đọc chứng thư trước; không suy đoán lệnh APDU hoặc tự gửi lệnh PIN/ghi dữ liệu.
3. Thử khởi tạo và đọc chứng thư không đăng nhập; lưu kết quả đúng biến thể thiết bị và hệ điều hành.
4. Thử ký tệp mẫu với PIN chỉ nhập trực tiếp trong ứng dụng, xác minh chữ ký bằng khóa công khai.
5. Thêm manifest khi có đủ thành phần và hash; xác nhận quyền phân phối trước khi đưa vào bản phát hành công khai. Gia hạn/cấp lại và cập nhật CA cần kiểm thử riêng.
