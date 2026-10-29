# DigiCore Signing Tool

Công cụ hỗ trợ ký số sử dụng USB Token (Windows/macOS), gồm lõi Rust và giao diện Tauri.

## Build

```powershell
cargo build --locked
cargo test --locked
cargo run --locked -- selftest
cd app
pnpm install --frozen-lockfile
pnpm build
```


## Giấy phép

Apache-2.0, xem `LICENSE` và `NOTICE`.
