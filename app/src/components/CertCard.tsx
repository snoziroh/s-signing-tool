import type { Certificate } from "../ipc/api";
import type { Tone } from "./ui/StatusChip";

export function expiresSoon(validTo: string) {
  const t = Date.parse(validTo.replace(" ", "T"));
  return !Number.isNaN(t) && t - Date.now() < 30 * 24 * 3600 * 1000;
}

export function formatDate(value: string) {
  const t = Date.parse(value.replace(" ", "T"));
  return Number.isNaN(t) ? value : new Date(t).toLocaleDateString("vi-VN");
}

export function daysLeft(validTo: string) {
  const t = Date.parse(validTo.replace(" ", "T"));
  return Number.isNaN(t) ? null : Math.ceil((t - Date.now()) / (24 * 3600 * 1000));
}

/** Validity dates only (not CA trust, not revocation) as a status chip tone and label. */
export function validity(c: Certificate): { tone: Tone; text: string } {
  if (!c.validNow) return { tone: "fail", text: "Hết hiệu lực" };
  if (expiresSoon(c.validTo)) return { tone: "warn", text: "Sắp hết hạn" };
  return { tone: "ok", text: "Còn hiệu lực" };
}

export const certName = (c: Certificate) => c.fields.commonName || c.subject;

export const sourceLabel: Record<Certificate["source"], string> = {
  store: "Kho Windows",
  file: "Tệp P12/PFX",
  "token-session": "USB token",
  token: "USB token",
};

/** What happens about the PIN when this certificate signs. */
export function pinNote(c: Certificate) {
  if (c.needsPin) return "Nhập PIN của token khi ký";
  if (c.source === "store") return "Windows sẽ hỏi PIN của token nếu cần";
  if (c.source === "file") return "Đã mở bằng mật khẩu trong phiên này";
  return "Không cần nhập PIN";
}
