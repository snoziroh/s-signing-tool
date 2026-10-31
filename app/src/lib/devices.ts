// Turns what the backend reports about USB tokens into separate, honest readiness stages.
// Only facts the UI already receives are used; nothing here probes hardware.
import type { Authenticode, CapabilityState, Certificate, DeviceAssessment, InstallerFormat, MiddlewareStatus, ProgressionStep, ProviderKind, SetupPackageKind, TokenDevice } from "../ipc/api";
import type { Stage } from "../components/ui/Stages";
import type { Tone } from "../components/ui/StatusChip";
import { caBrand, issuerLabel } from "./brands";
import type { Reader } from "./usb";

/** Pair each readable token with the reader it sits in (by maker name, else in order). */
export function pairReaders(devices: TokenDevice[], readers: Reader[]) {
  const free = [...readers];
  const take = (i: number) => (i >= 0 ? free.splice(i, 1)[0] : undefined);
  const paired = devices.map((d) => {
    const maker = d.manufacturer.split(/\s+/)[0]?.toLowerCase() ?? "";
    return { device: d, reader: take(maker ? free.findIndex((r) => r.name.toLowerCase().includes(maker)) : -1) };
  });
  for (const p of paired) p.reader ??= take(free.length ? 0 : -1);
  return { paired, unread: free };
}

/** CA providers of the certificates on a token ("CA2 · NACENCOMM SCT"), each with its brand. */
export function providers(device: TokenDevice) {
  const seen = new Map<string, Certificate>();
  for (const c of device.certificates) {
    const label = issuerLabel(c);
    if (label && !seen.has(label)) seen.set(label, c);
  }
  return [...seen].map(([label, c]) => ({ label, brand: caBrand(c) }));
}

export function pinState(d: TokenDevice): { tone: Tone; text: string; help: string } | null {
  if (d.pinLocked) return { tone: "fail", text: "PIN đã khóa", help: "Token đã khóa PIN. Liên hệ nhà cung cấp chứng thư số để mở khóa; không thử thêm." };
  if (d.pinFinalTry) return { tone: "fail", text: "Còn 1 lần nhập PIN", help: "Nhập sai thêm một lần, token sẽ bị khóa. Kiểm tra kỹ mã PIN trước khi ký." };
  if (d.pinCountLow) return { tone: "warn", text: "Đã nhập sai PIN", help: "Token ghi nhận lần nhập PIN sai gần đây. Số lần thử còn lại đang giảm." };
  return null;
}

export const providerLabel: Record<ProviderKind, string> = {
  vendor_pkcs11: "Phần mềm của hãng (PKCS#11)",
  native_pcsc: "Native PC/SC",
  windows_crypto: "Kho chứng thư Windows",
};

/** Why native access is unavailable, in user language. `nativeDetail` stays in diagnostics. */
export const blockerText: Record<string, string> = {
  application_unconfirmed: "Chưa xác nhận AID và chính sách bảo mật của thẻ với hãng",
  credentials_unavailable: "Thiếu thông tin xác thực kênh bảo mật do hãng cung cấp",
  secure_messaging_unknown: "Chưa xác nhận chế độ secure messaging",
  layout_unverified: "Chưa xác nhận bố cục tệp chứng thư",
  atr_not_matched: "ATR không khớp hồ sơ thiết bị đã xác minh",
  unsupported_firmware: "Firmware chưa được hỗ trợ",
  native_only_policy: "Chính sách chỉ native đang bật",
};

export const capabilityLabel: Record<CapabilityState, string> = {
  DEVICE_DETECTED: "Đã nhận qua PC/SC",
  PROTOCOL_CANDIDATE: "Đúng họ giao thức",
  NATIVE_PROTOCOL_CONFIRMED: "Đã xác nhận giao thức native",
  NATIVE_CERTIFICATE_AVAILABLE: "Đọc chứng thư trực tiếp",
  NATIVE_SIGNING_AVAILABLE: "Ký trực tiếp",
  VENDOR_MIDDLEWARE_AVAILABLE: "Đã tìm thấy phần mềm hãng",
  MIDDLEWARE_REQUIRED: "Bắt buộc qua phần mềm hãng",
  UNSUPPORTED_DEVICE: "Chưa hỗ trợ",
};

export const capabilityTone = (state: CapabilityState): Tone => {
  if (state === "NATIVE_CERTIFICATE_AVAILABLE" || state === "NATIVE_SIGNING_AVAILABLE" || state === "VENDOR_MIDDLEWARE_AVAILABLE") return "ok";
  if (state === "NATIVE_PROTOCOL_CONFIRMED" || state === "PROTOCOL_CANDIDATE") return "info";
  if (state === "UNSUPPORTED_DEVICE") return "fail";
  if (state === "MIDDLEWARE_REQUIRED") return "warn";
  return "neutral";
};

export const middlewareStepLabel: Record<ProgressionStep, string> = {
  usb_token_detected: "Đã nhận USB token",
  virtual_cd_rom_identified: "Đã nhận ổ CD ảo của token",
  embedded_installer_found: "Tìm thấy bộ cài middleware trên token",
  middleware_verified: "Đã xác minh middleware",
  pkcs11_initialized: "Đã khởi tạo PKCS#11",
  certificates_discovered: "Đã tìm thấy chứng thư",
  certificate_selection_available: "Có thể chọn chứng thư",
  fallback_bundled: "Dùng middleware đi kèm DigiCore",
  fallback_installed: "Dùng middleware đã cài trên Windows",
  unsupported: "Chưa hỗ trợ",
};

export const middlewareSourceLabel: Record<string, string> = {
  usb_embedded: "Middleware trên USB token",
  digi_core_bundled: "Middleware đi kèm DigiCore",
  system_installed: "Middleware đã cài trên Windows",
};

export const setupKindLabel: Record<SetupPackageKind, string> = {
  installer: "Bộ cài",
  executable: "Chương trình",
  driver_info: "Driver (.inf)",
  script: "Script",
  archive: "Tệp nén",
};

export const installerFormatLabel: Record<InstallerFormat, string> = {
  windows_installer: "Windows Installer (MSI)",
  app_package: "Gói MSIX/APPX",
  nsis: "Trình cài NSIS",
  inno_setup: "Trình cài Inno Setup",
  install_shield: "Trình cài InstallShield",
  pe: "Chương trình Windows",
  unknown: "Không nhận dạng được",
};

/** Signature in plain words. Only programs and installers carry one. */
export function signatureText(signature: Authenticode): { tone: Tone; text: string } {
  const { status, signerSubject } = signature;
  if (status === "valid") return { tone: "ok", text: signerSubject ? `Ký bởi ${signerSubject}` : "Chữ ký hợp lệ" };
  if (status === "unsigned") return { tone: "warn", text: "Không có chữ ký số" };
  if (typeof status === "object" && "invalid" in status) return { tone: "fail", text: "Chữ ký không hợp lệ" };
  return { tone: "neutral", text: "Không kiểm tra được chữ ký" };
}

/** Size with a decimal comma, as Vietnamese readers expect: "974,6 KB", "1,0 MB". */
export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1).replace(".", ",")} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1).replace(".", ",")} MB`;
}

/** Everything the UI knows about one plugged token. */
export interface DeviceEntry {
  key: string;
  name: string;
  reader?: Reader;
  device?: TokenDevice;
  assessment?: DeviceAssessment;
  middleware?: MiddlewareStatus;
}

/**
 * Five separate stages. A stage is "done" only on positive evidence; absence of evidence while
 * a scan runs is "active", otherwise "unknown" — never "failed" without a reported failure.
 */
export function deviceStages(e: DeviceEntry, scanning: boolean): Stage[] {
  const mw = e.middleware;
  // A CD-only token has no TokenDevice: its certificates come from the isolated worker.
  const embedded = !!mw?.readerless && mw.connected;
  const read = !!e.device || embedded;
  const certs = e.device?.certificates ?? [];
  const embeddedCerts = embedded ? (mw?.certificates.length ?? 0) : 0;
  const mwFailed = !!mw && !mw.connected && (mw.status === "failed" || mw.status === "unsupported");
  const middlewareStage: Stage =
    read || mw?.connected
      ? { label: "Bộ kết nối", state: "done", detail: mw?.source ? middlewareSourceLabel[mw.source] ?? mw.sourceLabel ?? "Đã nạp" : e.assessment?.selected ? providerLabel[e.assessment.selected] : "Đã nạp" }
      : mwFailed
        ? { label: "Bộ kết nối", state: "failed", detail: "Không nạp được" }
        : scanning
          ? { label: "Bộ kết nối", state: "active", detail: "Đang thử" }
          : { label: "Bộ kết nối", state: "unknown" };
  const accessStage: Stage = read
    ? { label: "Truy cập token", state: "done", detail: "Đã mở phiên đọc" }
    : scanning
      ? { label: "Truy cập token", state: "active", detail: "Đang thử" }
      : { label: "Truy cập token", state: "unknown", detail: "Chưa truy cập được" };
  const certStage: Stage = !read
    ? { label: "Đọc chứng thư", state: "unknown", detail: "Chưa đọc" }
    : embeddedCerts
      ? { label: "Đọc chứng thư", state: "done", detail: `${embeddedCerts} chứng thư` }
      : certs.length
      ? { label: "Đọc chứng thư", state: "done", detail: `${certs.length} chứng thư` }
      : { label: "Đọc chứng thư", state: "warn", detail: "Không có chứng thư" };
  const pin = e.device ? pinState(e.device) : null;
  const usable = certs.some((c) => c.validNow);
  const readyStage: Stage = !read
    ? { label: "Sẵn sàng ký", state: "unknown", detail: "Chưa xác định" }
    : embedded
      ? { label: "Sẵn sàng ký", state: "warn", detail: "Mới đọc chứng thư; chưa ký được qua USB Embedded" }
    : e.device?.pinLocked
      ? { label: "Sẵn sàng ký", state: "failed", detail: "PIN đã khóa" }
      : !usable
        ? { label: "Sẵn sàng ký", state: "warn", detail: certs.length ? "Chứng thư hết hiệu lực" : "Không có chứng thư" }
        : pin
          ? { label: "Sẵn sàng ký", state: "warn", detail: pin.text }
          : { label: "Sẵn sàng ký", state: "done", detail: "Có chứng thư hợp lệ" };
  return [
    { label: "Nhận USB", state: e.reader?.present || read || mw?.readerless ? "done" : "unknown", detail: e.reader?.present || read || mw?.readerless ? "Đã cắm" : "Chưa thấy" },
    middlewareStage,
    accessStage,
    certStage,
    readyStage,
  ];
}

/** One-line summary for a device, matching its weakest stage. */
export function deviceSummary(stages: Stage[]): { tone: Tone; text: string } {
  const failed = stages.find((s) => s.state === "failed");
  if (failed) return { tone: "fail", text: `${failed.label}: ${failed.detail ?? "không đạt"}` };
  if (stages.some((s) => s.state === "active")) return { tone: "info", text: "Đang đọc token…" };
  const last = stages[stages.length - 1];
  if (last.state === "done") return { tone: "ok", text: "Sẵn sàng ký" };
  const warn = stages.find((s) => s.state === "warn");
  if (warn) return { tone: "warn", text: warn.detail ?? warn.label };
  return { tone: "warn", text: "Chưa đọc được chứng thư" };
}
