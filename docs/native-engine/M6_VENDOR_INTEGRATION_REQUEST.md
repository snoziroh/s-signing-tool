# M6 — Vendor integration request (FPT-CA / Feitian)

Status: **prepared, not sent.** This document is the technical request to send through the
official FPT-CA / Feitian integration channel. It asks for documentation, a legitimate
provisioning mechanism and a non-production test device. It does **not** ask for
production private keys, production authentication keys or any end-user PIN by email,
chat or any other message.

---

# Part A — English

## A0. Who is asking and why

DigiCore Signing Tool is a Windows desktop signing tool (Rust core + Tauri UI) used with
Vietnamese CA USB tokens. It already signs through the vendor PKCS#11 middleware. We are
adding a **native** PC/SC path and need the vendor's supported integration information so
that the native path is legitimate, documented and testable — not reverse-engineered.

We have completed, without vendor credentials:

* a bounded ISO 7816 APDU transport and an SCP01 implementation verified against
  independent 3DES vectors (offline);
* a read-only diagnostic that sent exactly one command to the reference token:
  `00 CA 01 86 00` → `90 00`, 32 bytes, `data[14]=0x84`, `data[16]=0x01`;
* an observation of the vendor middleware: SCP01 `INITIALIZE UPDATE` /
  `EXTERNAL AUTHENTICATE`, then wrapped commands with `CLA 0x0C` and a `84 82 03 00`
  header; certificate reads of up to 1877 bytes; two certificates enumerated through
  `fptca_v4.dll` 1.1.20.1221.

We have **not** authenticated, read a certificate natively, or signed anything natively.
That is what this request is for.

Reference device: Feitian ePass2003Auto, ATR
`3B9F958131FE9F006646530510523971DF00001500006D`, reader name `FT ePass2003Auto 0`,
middleware `fptca_v4.dll` 1.1.20.1221 (FPT Certification Authority).

## A1. Hardware and firmware identification documentation

Please provide:

1. Exact product model(s) and hardware revision(s) covered by the integration.
2. Card operating system / firmware version string, and the command or tag that reports
   it (for example a `GET DATA` tag), so a runtime check can distinguish firmware.
3. Personalization profile identifiers and how they differ between FPT-CA product
   generations.
4. ATR table for supported products, with the significant/non-significant byte mask and
   the meaning of each historical byte.
5. Any published lifecycle/end-of-support statement for the above.

Acceptance: we can map a connected reader to a documented model + firmware profile
without guessing from the ATR alone.

## A2. Smart-card application AID and certificate layout

Please provide:

1. The application identifier (AID / DF name) that must be selected, and the exact SELECT
   command form you support (P1/P2, Le, expected SW).
2. Whether selection is required before or after secure messaging is established.
3. PKCS#15 or proprietary file layout: MF/DF/EF identifiers, certificate EF IDs, record
   vs transparent file, offsets, maximum certificate size, and where the private key and
   public key objects live.
4. How multiple certificates are distinguished (CKA_ID equivalent, label, serial).
5. The mapping between a certificate and its key container as the card exposes it.

Acceptance: we can enumerate and read each certificate object deterministically, with the
same bytes the vendor middleware returns.

## A3. Approved SCP01 credential provisioning / integration mechanism

We will not embed, guess or extract keys. Please provide an **approved** mechanism, for
example:

1. a vendor provisioning tool or HSM-backed service that injects the SCP01 key set
   (ENC / MAC / DEK) into a card or a test card under vendor control; or
2. an operator-entered key block delivered through a vendor-controlled secure channel at
   runtime; or
3. a documented integration API/SDK whose licence permits a native Rust implementation.

Please specify: key set identifiers and version, which keys are required for the read
path and for signing, whether per-card diversification is used, and whether any default
or development key exists (we will not use default keys against production tokens).

Acceptance: a documented, auditable path by which DigiCore obtains a working SCP01
session on a **non-production** card without any key appearing in source, logs or chat.

## A4. Secure Messaging policy

Please document:

1. Whether secure messaging is mandatory, optional or command-dependent for: SELECT,
   READ BINARY, VERIFY PIN, PSO/SIGN, and any `GET DATA`.
2. How the card signals its policy (for example the `00 CA 01 86 00` response and the
   meaning of bytes 14/16 — on our reference token `0x84` / `0x01`).
3. Which commands may legally be sent in plain text and which must be wrapped.
4. SCP01 variant details: protocol identifier, implementation options, ICV/SSD rules,
   response MAC rules, maximum wrapped command/response size, and `61xx` chaining rules.
5. Any difference between the vendor middleware's behaviour and the published policy.

Acceptance: a written policy that matches observed card behaviour; our adapter will
refuse anything not covered by it.

## A5. Certificate and signing API specifications

Please provide the supported command sequences and semantics:

1. Reading a certificate: SELECT/READ sequence, expected SW values, error meanings.
2. PIN verification: VERIFY vs protected authentication path, PIN policy, encoding, what
   happens after a wrong PIN.
3. Signing: the exact mechanism (for example PSO: COMPUTE DIGITAL SIGNATURE), supported
   algorithms and key sizes (RSA PKCS#1 v1.5 SHA-1/256/384/512), whether the card hashes
   or accepts a DigestInfo, output length and chaining.
4. Whether the vendor middleware performs any transformation we must reproduce (for
   example DigestInfo construction, byte order, padding).
5. Certificate chain/CA retrieval if the card stores intermediates.

Acceptance: a specification precise enough to produce byte-identical signatures to the
vendor path on the same input, verified against the certificate's public key.

## A6. Retry counter and recovery policy

Please document:

1. The PIN retry counter: initial value, decrement rules, and whether an **aborted**
   secure-messaging authentication consumes attempts.
2. Behaviour at low/final/blocked state, and the exact status words.
3. Unblock/recovery procedure (PUK, SO PIN, vendor tool), who is authorised to perform it,
   and whether it can be done locally or requires the CA.
4. Whether a failed SCP01 authentication affects the PIN counter or locks the card.
5. Logging/audit expectations on the vendor side.

Acceptance: DigiCore can refuse an operation before it risks the user's retry budget, and
can give the user a correct recovery instruction.

## A7. Permission to distribute a native implementation or licensed component

Please state, in writing:

1. Whether DigiCore may ship a native read-only implementation for this token family.
2. Whether the vendor PKCS#11 module (`fptca_v4.dll`, x64, 1.1.20.1221) may be
   redistributed inside the DigiCore installer, and under which licence/conditions.
3. Whether a licensed compatibility component or SDK may be bundled instead, and with
   what obligations (notice, EULA, version pinning, update responsibility).
4. Any export-control or cryptography-notification obligations for the native code.
5. Trademark usage rules for naming the supported device.

Until this is answered, DigiCore ships **without** the vendor DLL: users install the
vendor middleware themselves, and the compatibility build documents this.

## A8. Non-production test token and credentials via a secure channel

Please provide, through a vendor-controlled secure channel (not email/chat):

1. one non-production/test token of the supported model, with non-production keys and a
   non-production PIN/PUK policy; and
2. the matching SCP01 test credentials via the provisioning mechanism of A3; and
3. the test card's expected certificate(s), so we can compare fingerprints privately.

We will use it only for: SCP01 authentication, certificate read, and test signing on
synthetic documents; results are recorded privately. Production tokens, production keys
and user PINs are out of scope.

---

## A9. What we will not do

* embed, extract, derive or guess authentication keys;
* try default/development keys against production tokens;
* bypass or disable secure messaging;
* accept a PIN from a web page or log a PIN, private key or certificate content;
* publish a "native" build as FPT-compatible before G6 (native DER read) and real signing
  validation pass.

## A10. Response checklist

| # | Item | Delivered (Y/N) | Reference |
|---|---|---|---|
| 1 | Model/firmware identification | | |
| 2 | AID + certificate layout | | |
| 3 | Approved credential provisioning | | |
| 4 | Secure-messaging policy | | |
| 5 | Certificate/signing API spec | | |
| 6 | Retry counter + recovery | | |
| 7 | Distribution/licence permission | | |
| 8 | Non-production token via secure channel | | |

---

# Phần B — Tiếng Việt

## B0. Đơn vị yêu cầu và mục đích

DigiCore Signing Tool là công cụ ký số trên Windows (lõi Rust + giao diện Tauri), dùng với
USB Token của các CA Việt Nam. Sản phẩm hiện ký qua PKCS#11 của hãng. Chúng tôi đang bổ
sung đường dẫn **native** qua PC/SC và cần thông tin tích hợp chính thức từ hãng để đường
dẫn này hợp lệ, có tài liệu và kiểm thử được — không phải bằng cách dò ngược giao thức.

Những gì đã hoàn thành mà **không** cần khóa của hãng:

* tầng truyền APDU ISO 7816 có giới hạn và một cài đặt SCP01 đã đối chiếu với vector 3DES
  độc lập (ngoại tuyến);
* một lệnh chẩn đoán chỉ đọc, gửi **đúng một** lệnh tới token tham chiếu:
  `00 CA 01 86 00` → `90 00`, 32 byte, `data[14]=0x84`, `data[16]=0x01`;
* quan sát phần mềm của hãng: SCP01 `INITIALIZE UPDATE` / `EXTERNAL AUTHENTICATE`, sau đó
  các lệnh được bọc với `CLA 0x0C`, header `84 82 03 00`; đọc chứng thư tới 1877 byte;
  hai chứng thư được liệt kê qua `fptca_v4.dll` 1.1.20.1221.

Chúng tôi **chưa** xác thực, chưa đọc chứng thư native và chưa ký native. Đó chính là nội
dung của yêu cầu này.

Thiết bị tham chiếu: Feitian ePass2003Auto, ATR
`3B9F958131FE9F006646530510523971DF00001500006D`, tên đầu đọc `FT ePass2003Auto 0`,
middleware `fptca_v4.dll` 1.1.20.1221 (FPT Certification Authority).

## B1. Tài liệu nhận diện phần cứng / firmware

Đề nghị cung cấp:

1. Mẫu sản phẩm và phiên bản phần cứng áp dụng cho tích hợp.
2. Chuỗi phiên bản hệ điều hành thẻ / firmware và lệnh hoặc tag báo phiên bản (ví dụ tag
   `GET DATA`), để phần mềm kiểm tra được firmware khi chạy.
3. Mã hồ sơ cá nhân hóa (personalization profile) và khác biệt giữa các thế hệ sản phẩm
   FPT-CA.
4. Bảng ATR của các sản phẩm hỗ trợ, kèm mask byte có nghĩa/không có nghĩa và ý nghĩa các
   byte lịch sử.
5. Chính sách vòng đời / ngừng hỗ trợ nếu có.

Tiêu chí: xác định được mẫu + firmware từ đầu đọc đang kết nối mà không suy đoán chỉ từ ATR.

## B2. AID ứng dụng trên thẻ và bố cục chứng thư

Đề nghị cung cấp:

1. AID / DF name cần chọn và dạng lệnh SELECT chính thức (P1/P2, Le, SW mong đợi).
2. Thời điểm chọn ứng dụng: trước hay sau khi thiết lập secure messaging.
3. Bố cục PKCS#15 hoặc bố cục riêng: MF/DF/EF, EF chứng thư, record hay transparent,
   offset, kích thước chứng thư tối đa, vị trí khóa công khai và khóa bí mật.
4. Cách phân biệt nhiều chứng thư (tương đương CKA_ID, label, serial).
5. Cách thẻ ánh xạ chứng thư sang vùng khóa.

Tiêu chí: liệt kê và đọc từng chứng thư một cách xác định, đúng từng byte so với
middleware của hãng.

## B3. Cơ chế cấp/nhúng khóa SCP01 được hãng chấp thuận

Chúng tôi không nhúng, không đoán và không trích xuất khóa. Đề nghị một cơ chế chính thức,
ví dụ:

1. công cụ provisioning hoặc dịch vụ có HSM do hãng kiểm soát để nạp bộ khóa SCP01
   (ENC / MAC / DEK) vào thẻ test; hoặc
2. khối khóa do người vận hành nhập, chuyển qua kênh bảo mật do hãng kiểm soát; hoặc
3. SDK/API tích hợp có giấy phép cho phép cài đặt native bằng Rust.

Cần nêu rõ: định danh và phiên bản bộ khóa, khóa nào cần cho đường đọc và cho ký, có
diversification theo thẻ hay không, có khóa mặc định/phát triển hay không (chúng tôi sẽ
không dùng khóa mặc định trên token sản xuất).

Tiêu chí: có đường dẫn được tài liệu hóa để mở phiên SCP01 trên thẻ **phi sản xuất** mà
không đưa khóa vào mã nguồn, log hay chat.

## B4. Chính sách Secure Messaging

Đề nghị nêu rõ:

1. Secure messaging là bắt buộc, tùy chọn hay phụ thuộc lệnh đối với: SELECT, READ BINARY,
   VERIFY PIN, PSO/SIGN và `GET DATA`.
2. Cách thẻ báo chính sách (ví dụ phản hồi `00 CA 01 86 00` và ý nghĩa byte 14/16 — trên
   token tham chiếu là `0x84` / `0x01`).
3. Lệnh nào được phép gửi dạng plain và lệnh nào phải bọc.
4. Chi tiết biến thể SCP01: protocol identifier, implementation options, quy tắc ICV/SSD,
   MAC phản hồi, kích thước lệnh/phản hồi được bọc tối đa, quy tắc nối `61xx`.
5. Khác biệt (nếu có) giữa hành vi middleware của hãng và chính sách công bố.

Tiêu chí: chính sách bằng văn bản khớp với hành vi quan sát; adapter của chúng tôi từ chối
mọi thứ nằm ngoài chính sách.

## B5. Đặc tả API đọc chứng thư và ký

Đề nghị cung cấp trình tự lệnh và ngữ nghĩa:

1. Đọc chứng thư: trình tự SELECT/READ, các giá trị SW mong đợi và ý nghĩa lỗi.
2. Xác thực PIN: VERIFY hay protected authentication path, chính sách PIN, cách mã hóa,
   điều gì xảy ra sau khi nhập sai.
3. Ký: cơ chế chính xác (ví dụ PSO: COMPUTE DIGITAL SIGNATURE), thuật toán và kích thước
   khóa hỗ trợ (RSA PKCS#1 v1.5 SHA-1/256/384/512), thẻ tự băm hay nhận DigestInfo, độ dài
   đầu ra và quy tắc nối.
4. Middleware của hãng có thực hiện biến đổi nào mà chúng tôi phải tái tạo (ví dụ tạo
   DigestInfo, thứ tự byte, padding) hay không.
5. Cách lấy chuỗi chứng thư/CA trung gian nếu thẻ lưu.

Tiêu chí: đặc tả đủ chính xác để tạo chữ ký trùng từng byte với đường dẫn của hãng trên
cùng dữ liệu, và kiểm tra được bằng khóa công khai trong chứng thư.

## B6. Bộ đếm số lần nhập PIN và quy trình phục hồi

Đề nghị nêu rõ:

1. Giá trị ban đầu của bộ đếm, quy tắc giảm, và việc **hủy giữa chừng** một lần xác thực
   secure messaging có bị tính là một lần nhập hay không.
2. Hành vi khi sắp hết / còn 1 lần / bị khóa, và các status word tương ứng.
3. Quy trình mở khóa (PUK, SO PIN, công cụ của hãng), ai được phép, thực hiện cục bộ hay
   phải qua CA.
4. Xác thực SCP01 thất bại có ảnh hưởng bộ đếm PIN hoặc khóa thẻ hay không.
5. Yêu cầu ghi log/audit phía hãng.

Tiêu chí: DigiCore từ chối thao tác trước khi tiêu tốn số lần nhập PIN của người dùng, và
hướng dẫn phục hồi chính xác.

## B7. Quyền phân phối cài đặt native hoặc thành phần có giấy phép

Đề nghị trả lời bằng văn bản:

1. DigiCore có được phép phát hành cài đặt native chỉ đọc cho dòng token này không.
2. Module PKCS#11 của hãng (`fptca_v4.dll`, x64, 1.1.20.1221) có được phép đóng gói trong
   bộ cài DigiCore không, theo giấy phép/điều kiện nào.
3. Có thể đóng gói thành phần tương thích/SDK có giấy phép thay thế không, kèm nghĩa vụ
   (thông báo bản quyền, EULA, cố định phiên bản, trách nhiệm cập nhật).
4. Nghĩa vụ xuất khẩu/thông báo mật mã đối với mã native.
5. Quy tắc sử dụng nhãn hiệu khi nêu tên thiết bị hỗ trợ.

Cho tới khi có trả lời, DigiCore **không** đóng gói DLL của hãng: người dùng tự cài
middleware, và bản tương thích ghi rõ điều này.

## B8. Token test phi sản xuất và thông tin xác thực qua kênh bảo mật

Đề nghị cung cấp qua kênh bảo mật do hãng kiểm soát (không qua email/chat):

1. một token test đúng mẫu hỗ trợ, dùng khóa phi sản xuất, chính sách PIN/PUK phi sản xuất;
2. bộ khóa test SCP01 tương ứng theo cơ chế tại B3;
3. danh sách chứng thư mong đợi trên thẻ test để chúng tôi đối chiếu dấu vân tay một cách
   riêng tư.

Chúng tôi chỉ dùng cho: xác thực SCP01, đọc chứng thư và ký thử trên tài liệu tổng hợp;
kết quả lưu nội bộ. Token sản xuất, khóa sản xuất và PIN người dùng nằm ngoài phạm vi.

---

## B9. Những điều DigiCore cam kết không làm

* không nhúng, trích xuất, suy ra hoặc đoán khóa xác thực;
* không thử khóa mặc định/phát triển trên token sản xuất;
* không bỏ qua hoặc vô hiệu hóa secure messaging;
* không nhận PIN từ trang web, không ghi log PIN, khóa bí mật hay nội dung chứng thư;
* không công bố bản "native" là tương thích FPT trước khi G6 (đọc được DER native) và
  kiểm thử ký thật thành công.

## B10. Danh mục phản hồi

| # | Nội dung | Đã cung cấp (C/K) | Tài liệu tham chiếu |
|---|---|---|---|
| 1 | Nhận diện mẫu/firmware | | |
| 2 | AID + bố cục chứng thư | | |
| 3 | Cơ chế cấp khóa được chấp thuận | | |
| 4 | Chính sách secure messaging | | |
| 5 | Đặc tả đọc/ký | | |
| 6 | Bộ đếm PIN + phục hồi | | |
| 7 | Quyền phân phối/giấy phép | | |
| 8 | Token test qua kênh bảo mật | | |

---

## C. Transmission

Send Part A (English) and Part B (Vietnamese) together, on letterhead if the channel
requires it, through the official FPT-CA / Feitian integration contact. Do not attach key
material, PINs or production certificates. The non-production token and SCP01 test
credentials must come back through the vendor-controlled secure channel described in A8 /
B8.
