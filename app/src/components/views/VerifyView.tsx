import { Alert, Button, cn } from "@heroui/react";
import { useQuery } from "@tanstack/react-query";
import { CircleCheck, CircleDashed, CircleX, FileText, FolderOpen, RefreshCw, ShieldCheck, ShieldQuestion } from "lucide-react";
import { useState, type ReactNode } from "react";
import { api, type SignatureReport } from "../../ipc/api";
import { fileName } from "../../stores/app";
import { Page } from "../Page";
import { Dropzone } from "../ui/Dropzone";
import { Panel } from "../ui/Section";
import { ErrorState, LoadingState } from "../ui/States";
import { StatusChip } from "../ui/StatusChip";
import { pickPdf } from "./SignView";

type Result = boolean | null;

function Mark({ ok }: { ok: Result }) {
  if (ok === null) return <CircleDashed className="size-4 text-muted" aria-label="Chưa kiểm tra" />;
  return ok ? <CircleCheck className="size-4 text-success" aria-label="Đạt" /> : <CircleX className="size-4 text-danger" aria-label="Không đạt" />;
}

function CheckRow({ ok, label, value, hint }: { ok: Result; label: string; value: ReactNode; hint?: string }) {
  return (
    <li className="grid grid-cols-[1rem_10rem_minmax(0,1fr)] items-start gap-3 px-4 py-2.5 text-sm">
      <span className="mt-0.5 flex">
        <Mark ok={ok} />
      </span>
      <span className="font-medium">{label}</span>
      <span className={cn("min-w-0", ok === null ? "text-muted" : ok ? "" : "text-danger")}>
        {value}
        {hint && <span className="block text-xs text-muted">{hint}</span>}
      </span>
    </li>
  );
}

function ReportCard({ report, index }: { report: SignatureReport; index: number }) {
  return (
    <Panel>
      <div className="flex items-center gap-3 px-4 py-3.5">
        <span className={cn("grid size-9 shrink-0 place-items-center rounded-lg", report.valid ? "bg-success-soft text-success" : "bg-danger-soft text-danger")}>
          {report.valid ? <CircleCheck className="size-5" /> : <CircleX className="size-5" />}
        </span>
        <div className="min-w-0 flex-1">
          <h3 className="truncate text-sm font-semibold">{report.signer || "Không rõ người ký"}</h3>
          <div className="text-xs text-muted">
            Chữ ký {index + 1} · {report.signingTime ? `ký lúc ${report.signingTime} (theo đồng hồ máy người ký)` : "không ghi thời gian ký"}
          </div>
        </div>
        <StatusChip tone={report.valid ? "ok" : "fail"}>{report.valid ? "Toàn vẹn" : "Không hợp lệ"}</StatusChip>
      </div>
      <div className="px-4 pt-3 pb-1 text-xs font-semibold text-muted">Đã kiểm tra</div>
      <ul className="divide-y divide-separator">
        <CheckRow ok={report.digestOk} label="Toàn vẹn dữ liệu" value={report.digestOk ? "Nội dung được ký không bị thay đổi" : "Nội dung đã bị thay đổi sau khi ký"} />
        <CheckRow ok={report.signatureOk} label="Chữ ký mật mã" value={report.signatureOk ? "Khớp khóa công khai trong chứng thư" : "Không khớp chứng thư"} />
        <CheckRow
          ok={report.coversWholeFile ? true : null}
          label="Phạm vi ký"
          value={report.coversWholeFile ? "Toàn bộ tệp tại thời điểm ký" : "Tệp có phần bổ sung sau chữ ký này"}
          hint={report.coversWholeFile ? undefined : "Thường gặp khi có chữ ký khác ký sau; phần bổ sung không thuộc chữ ký này."}
        />
        <CheckRow
          ok={report.certificateValidNow}
          label="Ngày hiệu lực chứng thư"
          value={report.certificateValidNow ? "Hôm nay nằm trong thời hạn chứng thư" : "Hôm nay ngoài thời hạn chứng thư"}
          hint="Chỉ so ngày, không xác nhận chứng thư còn được tin cậy."
        />
      </ul>
      <div className="px-4 pt-3 pb-1 text-xs font-semibold text-muted">Chưa kiểm tra (chưa hỗ trợ)</div>
      <ul className="divide-y divide-separator">
        <CheckRow ok={null} label="Chuỗi CA tin cậy" value="Chưa xác minh chứng thư do CA được tin cậy cấp" />
        <CheckRow ok={null} label="Thu hồi (OCSP/CRL)" value="Chưa kiểm tra chứng thư có bị thu hồi hay không" />
        <CheckRow ok={null} label="Dấu thời gian" value="Chưa xác minh dấu thời gian tin cậy" />
      </ul>
      <dl className="grid grid-cols-2 gap-4 bg-surface-secondary px-4 py-3 text-sm max-[1100px]:grid-cols-1">
        <div className="min-w-0">
          <dt className="text-xs text-muted">Đơn vị cấp</dt>
          <dd className="selectable break-words">{report.issuer || "—"}</dd>
        </div>
        <div className="min-w-0">
          <dt className="text-xs text-muted">Số sê-ri chứng thư</dt>
          <dd className="selectable font-mono text-xs leading-5 break-all">{report.serial || "—"}</dd>
        </div>
      </dl>
      {report.error && (
        <div className="p-3">
          <Alert status="danger">
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Title>Lỗi khi kiểm tra chữ ký này</Alert.Title>
              <Alert.Description className="selectable break-words">{report.error}</Alert.Description>
            </Alert.Content>
          </Alert>
        </div>
      )}
    </Panel>
  );
}

export function VerifyResults({ path }: { path: string }) {
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ["verify", path], queryFn: () => api.verifyPdf(path) });
  if (isLoading) return <LoadingState>Đang kiểm tra chữ ký…</LoadingState>;
  if (error) return <ErrorState title="Không kiểm tra được tệp" detail={error} onRetry={() => refetch()} />;
  if (!data?.length)
    return (
      <Alert>
        <Alert.Indicator />
        <Alert.Content>
          <Alert.Title>Tài liệu chưa có chữ ký số</Alert.Title>
          <Alert.Description>Không tìm thấy chữ ký số nhúng trong tệp này.</Alert.Description>
        </Alert.Content>
      </Alert>
    );
  const intact = data.filter((r) => r.valid).length;
  const all = intact === data.length;
  return (
    <div className="flex flex-col gap-4">
      <div role="status" className={cn("flex items-start gap-3 rounded-xl border px-4 py-3.5", all ? "border-success/30 bg-success-soft/50" : "border-danger/30 bg-danger-soft/50")}>
        {all ? <ShieldCheck className="mt-0.5 size-5 shrink-0 text-success" /> : <ShieldQuestion className="mt-0.5 size-5 shrink-0 text-danger" />}
        <div className="min-w-0">
          <div className="text-sm font-semibold">
            {all ? `${data.length}/${data.length} chữ ký toàn vẹn về mật mã` : `${data.length - intact}/${data.length} chữ ký không hợp lệ`}
          </div>
          <p className="text-sm text-muted">
            {all
              ? "Nội dung không bị sửa sau khi ký và chữ ký khớp chứng thư. Đây chưa phải kết luận tin cậy: chưa kiểm tra chuỗi CA, thu hồi (OCSP/CRL) và dấu thời gian."
              : "Ít nhất một chữ ký không khớp hoặc nội dung đã bị sửa sau khi ký. Không nên tin nội dung tệp này."}
          </p>
        </div>
      </div>
      {data.map((r, i) => (
        <ReportCard key={i} report={r} index={i} />
      ))}
    </div>
  );
}

export function VerifyView() {
  const [path, setPath] = useState<string | null>(null);
  const [run, setRun] = useState(0);
  const choose = async () => setPath((await pickPdf()) ?? path);
  return (
    <Page
      title="Kiểm tra chữ ký"
      subtitle="Xác minh tính toàn vẹn và chữ ký số trong tệp PDF."
      width="narrow"
      actions={
        path && (
          <>
            <Button variant="ghost" size="sm" onPress={() => setRun((n) => n + 1)}>
              <RefreshCw className="size-4" />
              Kiểm tra lại
            </Button>
            <Button variant="secondary" size="sm" onPress={choose}>
              <FolderOpen className="size-4" />
              Chọn PDF khác
            </Button>
          </>
        )
      }
    >
      {path ? (
        <>
          <div className="flex items-center gap-2.5 rounded-lg border border-border bg-surface-secondary px-3 py-2">
            <FileText className="size-4 shrink-0 text-danger" />
            <span className="min-w-0 flex-1">
              <span className="block truncate text-sm font-medium" title={path}>
                {fileName(path)}
              </span>
              <span className="block truncate text-xs text-muted">{path}</span>
            </span>
          </div>
          <VerifyResults key={run} path={path} />
        </>
      ) : (
        <Dropzone
          icon={ShieldCheck}
          title="Chọn tài liệu PDF để kiểm tra"
          hint="Kiểm tra từng chữ ký: nội dung có bị sửa không, chữ ký có khớp chứng thư không."
          onActivate={choose}
          action={
            <Button onPress={choose}>
              <FolderOpen className="size-4" />
              Chọn tệp PDF
            </Button>
          }
        />
      )}
    </Page>
  );
}
