import { Button, cn, Spinner } from "@heroui/react";
import { ArrowRight, BadgeCheck, ChevronRight, FileText, Globe, History, PenLine, ShieldCheck, Usb } from "lucide-react";
import { useEffect, useState } from "react";
import { assistantCertificate, websiteSigningStatus } from "../../lib/assistant";
import { pickPdf } from "../../lib/files";
import { pinState } from "../../lib/devices";
import { useDevices } from "../../lib/useDevices";
import { useActivity, useCertificates, useDeveloperMode, useServices } from "../../queries";
import { fileName, useApp } from "../../stores/app";
import { certName, formatDate, pinNote, sourceLabel, validity } from "../CertCard";
import { serviceBrands } from "../ServiceBrand";
import { Dialog } from "../ui/Dialog";
import { StatusChip, StatusDot } from "../ui/StatusChip";

export function AssistantView() {
  const app = useApp();
  const certs = useCertificates();
  const { entries, scanning, usbReady, devices } = useDevices({ detail: false });
  const services = useServices();
  const activity = useActivity();
  const developer = useDeveloperMode();
  const [connectionsOpen, setConnectionsOpen] = useState(false);
  const certificate = assistantCertificate(certs.data?.certificates ?? [], app.certId);
  const certificateStatus = certificate ? validity(certificate) : null;
  useEffect(() => {
    if (certificate && certificate.id !== app.certId) app.setCert(certificate.id);
  }, [certificate?.id, app.certId, app.setCert]);
  const website = websiteSigningStatus(services.data, services.isError);
  const last = activity.data?.filter((e) => e.signing).reduce<(NonNullable<typeof activity.data>)[number] | undefined>(
    (latest, entry) => !latest || Date.parse(entry.time) > Date.parse(latest.time) ? entry : latest,
    undefined,
  );
  const reading = scanning || !usbReady || certs.isLoading;
  const tokenTitle = reading ? "Đang kiểm tra thiết bị ký số…"
    : entries.length > 1 ? `Đã phát hiện ${entries.length} USB token`
    : entries.length ? "Đã phát hiện USB token"
    : devices.isError ? "Chưa đọc được thiết bị ký số"
    : "Kết nối USB token của bạn";
  const tokenDetail = reading ? "DigiCore tự tìm thiết bị và đọc chứng thư, chưa cần nhập PIN."
    : entries.length ? entries.map((entry) => entry.name).join(" · ")
    : "Cắm USB token để đọc chứng thư.";
  const pinWarning = entries.map((entry) => entry.device && pinState(entry.device)).find(Boolean);
  const choose = async () => {
    const path = await pickPdf();
    if (path) {
      if (certificate) app.setCert(certificate.id);
      app.openFile(path);
    }
  };

  return (
    <div className="h-full overflow-y-auto bg-surface-secondary">
      <div className="assistant-home mx-auto flex w-full max-w-[680px] flex-col gap-6 px-7 py-8">
        <header className="flex items-start gap-4" aria-live="polite">
          <span className="grid size-14 shrink-0 place-items-center rounded-2xl bg-accent-soft text-accent-text">
            {reading ? <Spinner size="md" /> : <Usb className="size-7" strokeWidth={1.5} />}
          </span>
          <div className="min-w-0 pt-0.5">
            <p className="mb-1 text-2xs font-medium tracking-[0.12em] text-muted uppercase">Trợ lý ký số</p>
            <h1 className="text-xl font-semibold tracking-[-0.02em]">{tokenTitle}</h1>
            <p className="mt-1.5 text-sm text-muted">{tokenDetail}</p>
          </div>
        </header>

        <section aria-label="Chứng thư đang chọn" className="rounded-xl border border-border bg-surface p-5 shadow-[var(--card-shadow)]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-muted">Chứng thư đang chọn</span>
            {certificateStatus && <StatusChip tone={certificateStatus.tone}>{certificateStatus.text}</StatusChip>}
          </div>
          {certificate ? (
            <>
              <h2 className="mt-3 text-base font-semibold break-words">{certName(certificate)}</h2>
              <p className="mt-1 text-sm text-muted">{certificate.issuerName} · {sourceLabel[certificate.source]} · Đến {formatDate(certificate.validTo)}</p>
              <p className="mt-2 text-xs text-muted">{pinNote(certificate)}</p>
            </>
          ) : (
            <div className="mt-3">
              <h2 className="text-base font-medium">{certs.isError ? "Chưa đọc được chứng thư" : reading ? "Đang tìm chứng thư…" : "Chưa có chứng thư số"}</h2>
              <p className="mt-1 text-sm text-muted">{certs.isError ? "Mở Chứng thư & USB token để kiểm tra và tìm lại." : "Kết nối USB token để chọn chứng thư ký."}</p>
            </div>
          )}
          {pinWarning && <p role="status" className={cn("mt-3 text-xs", pinWarning.tone === "fail" ? "text-danger" : "text-warning")}>{pinWarning.text} · {pinWarning.help}</p>}
          <Button variant="ghost" size="sm" className="mt-3 -ml-2 text-accent-text" onPress={() => app.setRoute("certificates")}>
            <BadgeCheck className="size-4" />
            Chứng thư & USB token
            <ChevronRight className="size-4" />
          </Button>
        </section>

        <div className="grid grid-cols-2 gap-3" aria-label="Thao tác ký số">
          <Button fullWidth onPress={choose} className="assistant-task h-auto min-h-32 flex-col items-start justify-start gap-2.5 rounded-xl p-5 text-left whitespace-normal">
            <PenLine className="mb-0.5 size-6" strokeWidth={1.6} />
            <span className="text-base font-semibold">Ký tài liệu PDF</span>
            <span className="text-xs font-normal opacity-90">Mở tệp trên máy tính</span>
          </Button>
          <Button fullWidth variant="secondary" onPress={() => app.setRoute("verify")} className="assistant-task h-auto min-h-32 flex-col items-start justify-start gap-2.5 rounded-xl border border-border bg-surface p-5 text-left whitespace-normal">
            <ShieldCheck className="mb-0.5 size-6 text-accent-text" strokeWidth={1.6} />
            <span className="text-base font-semibold">Kiểm tra chữ ký</span>
            <span className="text-xs font-normal text-muted">Xem tính toàn vẹn của PDF</span>
          </Button>
        </div>

        {app.file && (
          <button type="button" onClick={() => app.setRoute("sign")} className="flex cursor-pointer items-center gap-3 rounded-lg text-left text-sm outline-none hover:text-accent-text focus-visible:ring-2 focus-visible:ring-focus">
            <FileText className="size-4 shrink-0 text-accent-text" />
            <span className="min-w-0 flex-1 truncate">Tiếp tục: {fileName(app.file)}</span>
            <ArrowRight className="size-4 shrink-0" />
          </button>
        )}

        <button type="button" onClick={() => setConnectionsOpen(true)} className="flex cursor-pointer items-center gap-3 border-y border-border py-4 text-left outline-none hover:text-accent-text focus-visible:ring-2 focus-visible:ring-focus" aria-label={`Ký từ website. ${website.text}. Xem chi tiết kết nối`}>
          <Globe className="size-5 shrink-0" strokeWidth={1.6} />
          <span className="min-w-0 flex-1">
            <span className="block text-sm font-medium">Ký từ website</span>
            <span className="mt-0.5 block text-xs text-muted">Mỗi yêu cầu đều cần bạn xác nhận</span>
          </span>
          <span className="flex shrink-0 items-center gap-1.5 text-xs text-muted"><StatusDot tone={website.tone} />{website.text}</span>
          <ChevronRight className="size-4 shrink-0 text-muted" />
        </button>

        <div className="flex items-center justify-between gap-3">
          <div className="min-w-0 text-xs text-muted" aria-live="polite">
            {activity.isError ? "Chưa đọc được hoạt động gần nhất" : last ? (
              <><span className="block truncate">{last.channel === "app" ? "Ký PDF" : "Ký từ website"} · {last.ok ? "Thành công" : "Không thành công"}</span><time dateTime={last.time}>{new Date(last.time).toLocaleString("vi-VN")}</time></>
            ) : activity.isLoading ? "Đang đọc hoạt động…" : "Chưa có hoạt động ký số"}
          </div>
          <Button variant="ghost" size="sm" onPress={() => app.setRoute("history")}><History className="size-4" />Lịch sử<ChevronRight className="size-4" /></Button>
        </div>
      </div>

      <Dialog isOpen={connectionsOpen} onClose={() => setConnectionsOpen(false)} title="Ký từ website" description={website.detail} className="sm:max-w-[520px]" footer={<>
        {developer && <Button variant="secondary" onPress={() => { setConnectionsOpen(false); app.setRoute("services"); }}>Cấu hình kết nối</Button>}
        <Button variant="secondary" onPress={() => services.refetch()}>Kiểm tra lại</Button>
        <Button onPress={() => setConnectionsOpen(false)}>Đóng</Button>
      </>}>
        <div className="flex flex-col gap-3">
          {(["esign", "ctsign"] as const).map((name) => {
            const service = services.data?.[name];
            const active = service?.available && service.running && !service.error;
            return <div key={name} className="rounded-lg border border-border p-3.5">
              <div className="flex items-center justify-between gap-3"><h3 className="font-medium">{serviceBrands[name].name}</h3><StatusChip tone={active ? "ok" : service?.error ? "warn" : "neutral"}>{active ? "Đang nhận yêu cầu" : service?.error ? "Gặp lỗi" : service ? service.available ? "Đã dừng" : "Chưa khả dụng" : "Chưa xác định"}</StatusChip></div>
              {(service?.error || service?.unavailableReason) && <p className="mt-2 text-xs text-muted break-words">{service.error || service.unavailableReason}</p>}
            </div>;
          })}
          <p className="text-sm text-muted">Thực hiện thao tác ký trên website bạn đang dùng. Khi có yêu cầu, DigiCore sẽ hiển thị nơi gửi, chứng thư và bước xác nhận ký.</p>
        </div>
      </Dialog>
    </div>
  );
}
