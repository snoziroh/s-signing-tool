// Turns what the backend reports about USB tokens into separate, honest readiness stages.
// Only facts the UI already receives are used; nothing here probes hardware.
import type { DeviceAssessment, MiddlewareStatus, ProviderKind, TokenDevice } from "../ipc/api";
import type { Stage } from "../components/ui/Stages";
import type { Tone } from "../components/ui/StatusChip";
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

/** Match a readerless middleware result only when its certificate identifies one device. */
export function pairReaderless(devices: TokenDevice[], middleware: MiddlewareStatus[]) {
  const hexSerial = (s: string) => s.replace(/[^a-f0-9]/gi, "").replace(/^0+/, "").toLowerCase();
  const decimalSerial = (s: string) => {
    try { return /^\d+$/.test(s) ? BigInt(s).toString(16) : ""; } catch { return ""; }
  };
  const paired = new Map<TokenDevice, MiddlewareStatus>();
  const unmatched: MiddlewareStatus[] = [];
  for (const status of middleware.filter((m) => m.readerless)) {
    const ids = new Set(status.certificates.map((c) => decimalSerial(c.serial)).filter(Boolean));
    const matches = devices.filter((device) => !paired.has(device) && device.certificates.some((c) => ids.has(hexSerial(c.id))));
    if (matches.length === 1) paired.set(matches[0], status);
    else unmatched.push(status);
  }
  return { paired, unmatched };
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

export const middlewareSourceLabel: Record<string, string> = {
  usb_embedded: "Middleware trên USB token",
  digi_core_bundled: "Middleware đi kèm DigiCore",
  system_installed: "Middleware đã cài trên Windows",
};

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
  const embedded = !!mw?.connected;
  const read = !!e.device || embedded;
  const certs = e.device?.certificates ?? [];
  const embeddedCerts = embedded ? (mw?.certificates.length ?? 0) : 0;
  const mwFailed = !!mw && !mw.connected && ["failed", "unsupported", "blocked", "uncertain_association", "authentication_required"].includes(mw.status);
  const middlewareStage: Stage =
    read || mw?.connected
      ? { label: "Bộ kết nối", state: "done", detail: mw?.source ? middlewareSourceLabel[mw.source] ?? mw.sourceLabel ?? "Đã nạp" : e.assessment?.selected ? providerLabel[e.assessment.selected] : "Đã nạp" }
      : mwFailed
        ? { label: "Bộ kết nối", state: "failed", detail: mw?.errors?.filter(Boolean).join("; ") || "Không nạp được" }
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
    : embedded && !e.device
      ? { label: "Sẵn sàng ký", state: "unknown", detail: "Đã đọc chứng thư; chưa xác nhận khả năng ký" }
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

/**
 * The four steps the USB token tab shows, read from the readiness stages. A label says what
 * is happening; a detail is only given when a step did not succeed, to say why.
 */
export function tokenProgress(e: DeviceEntry, scanning: boolean): Stage[] {
  const [usb, middleware, access, certs, ready] = deviceStages(e, scanning);
  const identified = middleware.state === "done" && access.state === "done";
  const identifying = middleware.state === "active" || access.state === "active";
  return [
    usb.state === "done" ? { label: "Đã phát hiện USB Token", state: "done" } : { label: "Phát hiện USB Token", state: "unknown" },
    middleware.state === "failed"
      ? { label: "Không nhận diện được USB Token", state: "failed", detail: middleware.detail }
      : identified
        ? { label: "Đã nhận diện USB Token", state: "done" }
        : identifying
          ? { label: "Đang nhận diện USB Token", state: "active" }
          : { label: "Nhận diện USB Token", state: "unknown" },
    certs.state === "done"
      ? { label: "Đã đọc danh sách CTS", state: "done", detail: certs.detail }
      : certs.state === "warn"
        ? { label: "Đã đọc danh sách CTS", state: "warn", detail: certs.detail }
        : identified && scanning
          ? { label: "Đang đọc danh sách CTS", state: "active" }
          : { label: "Đọc danh sách CTS", state: "unknown" },
    ready.state === "done"
      ? { label: "Đã đọc được và sẵn sàng để ký", state: "done" }
      : ready.state === "failed"
        ? { label: "Chưa sẵn sàng để ký", state: "failed", detail: ready.detail }
        : ready.state === "warn"
          ? { label: "Sẵn sàng để ký", state: "warn", detail: ready.detail }
          : { label: "Sẵn sàng để ký", state: "unknown" },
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
