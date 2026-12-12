import type { Certificate, Services } from "../ipc/api";
import type { Tone } from "../components/ui/StatusChip";

/** Keep an explicit choice, including an expired certificate, visible instead of silently changing identity. */
export function assistantCertificate(list: Certificate[], selectedId: string | null) {
  return list.find((c) => c.id === selectedId)
    ?? list.find((c) => c.validNow && (c.source === "token" || c.source === "token-session"))
    ?? list.find((c) => c.validNow)
    ?? list[0];
}

/** A running listener is only a place to receive requests; it is never proof of a website connection. */
export function websiteSigningStatus(services: Services | undefined, failed = false): { tone: Tone; text: string; detail: string } {
  if (failed) return { tone: "warn", text: "Chưa kiểm tra được", detail: "Không đọc được trạng thái dịch vụ. Thử lại sau." };
  if (!services) return { tone: "neutral", text: "Đang kiểm tra…", detail: "Đang đọc trạng thái nhận yêu cầu ký." };
  if (!services.apiSigning) return { tone: "neutral", text: "Chưa bật ký", detail: "Ứng dụng chưa cho phép xử lý yêu cầu ký từ website." };
  const listeners = [services.esign, services.ctsign];
  const running = listeners.filter((s) => s.available && s.running && !s.error).length;
  if (running) return {
    tone: running === 2 ? "ok" : "info",
    text: "Đang chờ yêu cầu",
    detail: `${running} dịch vụ đang nhận yêu cầu. Mỗi lần ký đều cần bạn xác nhận.`,
  };
  if (listeners.some((s) => s.error)) return { tone: "warn", text: "Dịch vụ gặp lỗi", detail: "Chưa có dịch vụ nào nhận được yêu cầu ký. Xem chi tiết kết nối." };
  return { tone: "neutral", text: "Chưa nhận yêu cầu", detail: "Các dịch vụ ký từ website hiện chưa chạy hoặc chưa khả dụng." };
}
