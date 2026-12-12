import type { Certificate, TokenRef } from "../ipc/api";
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

export function formatDateTime(value: string) {
  const t = Date.parse(value);
  return Number.isNaN(t) ? value : new Date(t).toLocaleString("vi-VN");
}

export const sourceLabel: Record<Certificate["source"], string> = {
  file: "Tệp P12/PFX",
  "token-session": "USB token",
  token: "USB token",
  saved: "USB token (đã đọc)",
};

/** Name of the token a certificate sits on, as the user knows it. */
export function tokenName(token?: TokenRef | null) {
  return token ? token.label || token.model || token.manufacturer || "USB token" : "";
}

/** What happens about the PIN when this certificate signs. */
export function pinNote(c: Certificate) {
  if (c.source === "saved") return "Cắm lại USB token để ký";
  if (c.needsPin) return "Nhập PIN của token khi ký";
  if (c.source === "file") return "Đã mở bằng mật khẩu trong phiên này";
  return "Không cần nhập PIN";
}
