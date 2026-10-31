// Technical view for support: provider modules, reader capability assessments and the
// USB-embedded → DigiCore-bundled → Windows-installed middleware walk, exactly as reported.
import { Button, cn, Spinner } from "@heroui/react";
import { useQueryClient } from "@tanstack/react-query";
import { CircleCheck, CircleDashed, CircleMinus, CircleX, ClipboardCopy, RefreshCw, Stethoscope, Usb } from "lucide-react";
import type { ReactNode } from "react";
import type { DeviceAssessment, MiddlewareStatus, StepState } from "../../ipc/api";
import { blockerText, capabilityLabel, capabilityTone, formatBytes, middlewareSourceLabel, middlewareStepLabel, providerLabel } from "../../lib/devices";
import { shortName, useUsb } from "../../lib/usb";
import { keys, useCertificates, useMiddlewareStatus, useProviderStatus, useTokenDevices } from "../../queries";
import { Page } from "../Page";
import { toast } from "../Toasts";
import { Panel, Section } from "../ui/Section";
import { EmptyState, ErrorState, LoadingState } from "../ui/States";
import { SetupPackageList } from "../ui/SetupPackages";
import { StatusChip } from "../ui/StatusChip";

const stepIcon: Record<StepState, ReactNode> = {
  done: <CircleCheck className="size-4 text-success" aria-label="Đạt" />,
  failed: <CircleX className="size-4 text-danger" aria-label="Lỗi" />,
  skipped: <CircleMinus className="size-4 text-muted" aria-label="Bỏ qua" />,
  pending: <CircleDashed className="size-4 text-muted" aria-label="Chưa chạy" />,
};

function Row({ label, children, mono }: { label: string; children: ReactNode; mono?: boolean }) {
  return (
    <div className="grid grid-cols-[10rem_minmax(0,1fr)] gap-3 px-4 py-2 text-sm max-[1100px]:grid-cols-[8.5rem_minmax(0,1fr)]">
      <dt className="text-muted">{label}</dt>
      <dd className={cn("selectable min-w-0 break-words", mono && "font-mono text-xs leading-5 break-all")}>{children}</dd>
    </div>
  );
}

function AssessmentPanel({ a }: { a: DeviceAssessment }) {
  return (
    <Panel>
      <div className="flex items-center gap-3 px-4 py-3">
        <Usb className="size-4 text-muted" />
        <h3 className="min-w-0 flex-1 truncate text-sm font-semibold">{shortName(a.reader)}</h3>
        <span className="flex flex-wrap justify-end gap-1.5">
          {a.states.map((s) => (
            <StatusChip key={s} tone={capabilityTone(s)}>
              {capabilityLabel[s]}
            </StatusChip>
          ))}
        </span>
      </div>
      <dl className="divide-y divide-separator">
        <Row label="Đầu đọc">{a.reader}</Row>
        <Row label="ATR" mono>
          {a.atrHex ?? "—"}
        </Row>
        <Row label="Họ thiết bị">{a.family ?? "Chưa có bằng chứng cho ATR này"}</Row>
        <Row label="Kết nối đang dùng">{a.selected ? providerLabel[a.selected] : "Chưa có"}</Row>
        <Row label="Kết nối được phép">{a.usable.length ? a.usable.map((p) => providerLabel[p]).join(", ") : "—"}</Row>
        <Row label="Đọc trực tiếp (native)">
          {a.nativeBlocker ? `Chưa hỗ trợ: ${blockerText[a.nativeBlocker] ?? a.nativeBlocker}` : "Không bị chặn"}
          {a.nativeDetail && <span className="block font-mono text-xs text-muted">{a.nativeDetail}</span>}
        </Row>
        {a.fallbackUsed && <Row label="Dự phòng">Dùng phần mềm của hãng vì chưa đọc trực tiếp được</Row>}
        {a.policyRefusal && <Row label="Chính sách từ chối">{a.policyRefusal}</Row>}
      </dl>
    </Panel>
  );
}

function MiddlewarePanel({ m }: { m: MiddlewareStatus }) {
  const tone = m.connected ? "ok" : m.status === "unsupported" || m.status === "failed" ? "fail" : "warn";
  return (
    <Panel>
      <div className="flex items-center gap-3 px-4 py-3">
        <Usb className="size-4 text-muted" />
        <div className="min-w-0 flex-1">
          <h3 className="truncate text-sm font-semibold">{shortName(m.reader)}</h3>
          <div className="truncate text-xs text-muted">
            {m.source ? (middlewareSourceLabel[m.source] ?? m.sourceLabel) : "Chưa xác định nguồn middleware"}
            {m.selectedModule && ` · ${m.selectedModule.architecture}`}
          </div>
        </div>
        <StatusChip tone={tone}>{m.connected ? "Đã kết nối" : m.status}</StatusChip>
      </div>
      <ol aria-label="Các bước tìm middleware" className="grid grid-cols-2 gap-x-6 gap-y-1.5 px-4 py-3 max-[1100px]:grid-cols-1">
        {m.progression.map((step) => (
          <li key={step.step} className="flex items-start gap-2 text-sm">
            <span className="mt-0.5">{stepIcon[step.state]}</span>
            <span className="min-w-0">
              {middlewareStepLabel[step.step]}
              {step.detail && <span className="block truncate font-mono text-xs text-muted" title={step.detail}>{step.detail}</span>}
            </span>
          </li>
        ))}
      </ol>
      <dl className="divide-y divide-separator">
        {m.setup && (
          <Row label="Ổ đã rà soát" mono>
            {m.setup.drive}
            {m.setup.capacityBytes !== null && ` · ${formatBytes(m.setup.capacityBytes)}`}
            {m.setup.skipped && <span className="block font-sans">Không rà gói cài đặt: {m.setup.skipped}</span>}
          </Row>
        )}
        {m.setup && m.setup.packages.length > 0 && (
          <Row label="Gói cài đặt">
            <SetupPackageList setup={m.setup} detailed />
          </Row>
        )}
        {m.installer && (
          <>
            <Row label="Bộ cài" mono>
              {m.installer.path}
            </Row>
            <Row label="SHA-256 bộ cài" mono>
              {m.installer.sha256}
            </Row>
            <Row label="Chữ ký bộ cài">
              {m.installer.signature.status}
              {m.installer.signature.signerSubject && ` · ${m.installer.signature.signerSubject}`}
              {` · ${m.installer.trusted ? "được tin cậy theo chính sách" : "không được tin cậy theo chính sách"}`}
            </Row>
          </>
        )}
        {m.selectedModule && (
          <>
            <Row label="Mô-đun PKCS#11" mono>
              {m.selectedModule.path}
            </Row>
            <Row label="SHA-256 mô-đun" mono>
              {m.selectedModule.sha256}
            </Row>
            <Row label="Trong gói" mono>
              {m.selectedModule.archivePath}
            </Row>
          </>
        )}
        {m.attempts.length > 0 && (
          <Row label="Các lần thử">
            <ul className="flex flex-col gap-0.5">
              {m.attempts.map((a, i) => (
                <li key={i}>
                  {a.ok ? "Đạt" : "Không đạt"} · {middlewareSourceLabel[a.source] ?? a.source} · <span className="font-mono text-xs">{a.detail}</span>
                </li>
              ))}
            </ul>
          </Row>
        )}
        {m.certificates.length > 0 && (
          <Row label="Chứng thư từ worker">
            {m.certificates.length} chứng thư (tiến trình worker riêng)
            {m.certificates.map((c) => (
              <span key={c.fingerprintSha256} className="block font-mono text-xs text-muted">
                {c.fingerprintSha256} {c.hasPrivateKey ? "· có khóa riêng" : "· không có khóa riêng"}
              </span>
            ))}
          </Row>
        )}
        {m.legacyInProcessPath && <Row label="Ghi chú">Đường dẫn nạp trong tiến trình cũ (legacy) đang được dùng</Row>}
        {m.errors.length > 0 && (
          <Row label="Lỗi">
            <span className="text-danger">{m.errors.join(" · ")}</span>
          </Row>
        )}
      </dl>
    </Panel>
  );
}

export function DiagnosticsView() {
  const status = useProviderStatus();
  const middleware = useMiddlewareStatus();
  const devices = useTokenDevices();
  const certs = useCertificates();
  const usb = useUsb();
  const qc = useQueryClient();
  const refreshing = status.isFetching || middleware.isFetching;

  const refresh = () => {
    qc.invalidateQueries({ queryKey: keys.providers });
    qc.invalidateQueries({ queryKey: keys.middleware });
    qc.invalidateQueries({ queryKey: keys.tokens });
  };

  // Device facts only: no PIN, no certificate contents beyond what the screens already show.
  const copyReport = () => {
    const report = {
      generatedAt: new Date().toISOString(),
      readers: usb.readers,
      providerStatus: status.data ?? null,
      middleware: middleware.data ?? null,
      tokenDevices: (devices.data ?? []).map((d) => ({ ...d, certificates: d.certificates.map((c) => ({ id: c.id, issuer: c.issuer, validTo: c.validTo, source: c.source })) })),
      certificateReader: certs.data?.readerStatus ?? null,
    };
    navigator.clipboard.writeText(JSON.stringify(report, null, 2)).then(
      () => toast.ok("Đã sao chép báo cáo chẩn đoán", "Không chứa PIN hay khóa riêng"),
      (e) => toast.error("Không sao chép được", e),
    );
  };

  return (
    <Page
      title="Chẩn đoán thiết bị"
      subtitle="Thông tin kỹ thuật cho hỗ trợ: nhà cung cấp kết nối, đánh giá đầu đọc và quá trình tìm middleware. Không cần để ký thông thường."
      width="wide"
      actions={
        <>
          <Button variant="secondary" size="sm" isDisabled={refreshing} onPress={refresh}>
            {refreshing ? <Spinner size="sm" color="current" /> : <RefreshCw className="size-4" />}
            Làm mới
          </Button>
          <Button variant="secondary" size="sm" onPress={copyReport}>
            <ClipboardCopy className="size-4" />
            Sao chép báo cáo
          </Button>
        </>
      }
    >
      <Section title="Nhà cung cấp kết nối" description="Thứ tự tìm middleware: trên USB token → đi kèm DigiCore → đã cài trên Windows.">
        {status.isLoading ? (
          <LoadingState>Đang đọc trạng thái…</LoadingState>
        ) : status.isError ? (
          <Panel>
            <ErrorState title="Không đọc được trạng thái kết nối" detail={status.error} onRetry={() => status.refetch()} />
          </Panel>
        ) : (
          <Panel>
            {(status.data?.providers ?? []).map((p) => (
              <div key={p.provider} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-3">
                <span className="min-w-0 flex-1 basis-56 text-sm font-medium">{providerLabel[p.provider]}</span>
                <span className="min-w-0 flex-[2] basis-72 font-mono text-xs text-muted">{p.detail}</span>
                <StatusChip tone={p.available ? "ok" : "warn"}>{p.available ? "Khả dụng" : "Không khả dụng"}</StatusChip>
              </div>
            ))}
            {status.data?.nativeOnly && (
              <div className="px-4 py-3 text-sm">
                <StatusChip tone="info">Chế độ chỉ native (chẩn đoán)</StatusChip>
                <span className="ml-2 text-muted">Phần mềm của hãng không được dùng làm dự phòng.</span>
              </div>
            )}
            {status.data?.errors.length ? <div className="px-4 py-3 text-sm text-danger">{status.data.errors.join(" · ")}</div> : null}
          </Panel>
        )}
      </Section>

      <Section title="Đánh giá đầu đọc" description="Phân loại từng thẻ theo ATR và bằng chứng có trong bản dựng này.">
        {status.data?.readers.length ? (
          status.data.readers.map((a) => <AssessmentPanel key={a.reader} a={a} />)
        ) : (
          <Panel>
            <EmptyState icon={Usb} title="Không có đầu đọc nào">
              Cắm USB token để xem đánh giá.
            </EmptyState>
          </Panel>
        )}
      </Section>

      <Section title="Tìm middleware" description="Các bước đã chạy thật cho từng token, kèm mã băm của bộ cài và mô-đun.">
        {middleware.isLoading ? (
          <LoadingState>Đang tìm middleware… lần đầu có thể mất vài giây.</LoadingState>
        ) : middleware.isError ? (
          <Panel>
            <ErrorState title="Không đọc được kết quả tìm middleware" detail={middleware.error} onRetry={() => middleware.refetch()} />
          </Panel>
        ) : middleware.data?.length ? (
          middleware.data.map((m) => <MiddlewarePanel key={m.reader} m={m} />)
        ) : (
          <Panel>
            <EmptyState icon={Stethoscope} title="Chưa có kết quả">
              Chưa có token nào đi qua bước tìm middleware.
            </EmptyState>
          </Panel>
        )}
      </Section>
    </Page>
  );
}
