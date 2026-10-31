import { Alert, Button, Spinner } from "@heroui/react";
import { useMutation } from "@tanstack/react-query";
import { FlaskConical, Play } from "lucide-react";
import { useState } from "react";
import { api, type Check } from "../../ipc/api";
import { useCertificates } from "../../queries";
import { certName } from "../CertCard";
import { Page } from "../Page";
import { toast } from "../Toasts";
import { CodeBlock } from "../ui/CodeBlock";
import { SelectField, TextInput } from "../ui/Fields";
import { Panel, Section } from "../ui/Section";
import { EmptyState, ErrorState, LoadingState } from "../ui/States";
import { StatusChip, type Tone } from "../ui/StatusChip";

const outcome: Record<Check["outcome"], { tone: Tone; text: string }> = {
  pass: { tone: "ok", text: "Đạt" },
  fail: { tone: "fail", text: "Lỗi" },
  skip: { tone: "neutral", text: "Bỏ qua" },
};

function ModuleTag({ children }: { children: string }) {
  return <span className="w-16 shrink-0 rounded-md bg-surface-secondary px-1.5 py-0.5 text-center font-mono text-2xs font-medium text-muted">{children}</span>;
}

export function TestsView() {
  const certs = useCertificates();
  const [text, setText] = useState("Nội dung ký thử");
  const [module, setModule] = useState<"esign" | "ctsign">("ctsign");
  const [certChoice, setCertChoice] = useState<string>("sample");
  const [result, setResult] = useState("");
  const tests = useMutation({ mutationFn: () => api.runSelftest("all") });
  const sample = useMutation({
    mutationFn: () => api.sampleSign(module, text, certChoice === "sample" ? undefined : certChoice),
    onSuccess: (r) => {
      setResult(r);
      toast.ok("Ký thử thành công", "Chữ ký khớp khóa công khai của chứng thư.");
    },
    onError: (e) => toast.error("Ký thử thất bại", e),
  });
  const list = certs.data?.certificates ?? [];
  const counts = { pass: 0, fail: 0, skip: 0 };
  for (const c of tests.data ?? []) counts[c.outcome] += 1;

  return (
    <Page title="Kiểm thử tích hợp" subtitle="Công cụ kỹ thuật để kiểm tra ESIGN và CTSIGN. Mục chưa hỗ trợ được ghi Bỏ qua, không tính là đạt.">
      <Alert status="warning">
        <Alert.Indicator />
        <Alert.Content>
          <Alert.Title>Chỉ dùng để kiểm thử</Alert.Title>
          <Alert.Description>
            Không tạo tài liệu đã ký. "Chứng thư mẫu (TEST ONLY)" là chứng thư thử nghiệm, không có giá trị pháp lý. Để ký tài liệu thật, dùng Ký tài liệu.
          </Alert.Description>
        </Alert.Content>
      </Alert>

      <Section
        title="Tự kiểm tra"
        description={
          tests.data
            ? `${tests.data.length} mục · ${counts.pass} đạt · ${counts.fail} lỗi · ${counts.skip} bỏ qua`
            : "Chạy client thử và vector chữ ký cho ESIGN và CTSIGN."
        }
        actions={
          <Button size="sm" variant="secondary" isDisabled={tests.isPending} onPress={() => tests.mutate()}>
            {tests.isPending ? <Spinner size="sm" color="current" /> : <Play className="size-4" />}
            {tests.isPending ? "Đang chạy…" : tests.data ? "Chạy lại" : "Chạy tự kiểm tra"}
          </Button>
        }
      >
        <Panel>
          {tests.isPending && <LoadingState>Đang kiểm tra…</LoadingState>}
          {tests.isError && <ErrorState title="Không chạy được tự kiểm tra" detail={tests.error} onRetry={() => tests.mutate()} />}
          {!tests.isPending && !tests.data && !tests.isError && (
            <EmptyState icon={FlaskConical} title="Chưa chạy">
              Bấm Chạy tự kiểm tra để kiểm tra danh mục lệnh, vector chữ ký và chặn origin lạ.
            </EmptyState>
          )}
          {tests.data && (
            <ul className="divide-y divide-separator">
              {tests.data.map((c, i) => (
                <li key={i} className="flex items-center gap-3 px-4 py-2.5">
                  <ModuleTag>{c.module}</ModuleTag>
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-sm font-medium">{c.name}</div>
                    <div className="selectable truncate text-xs text-muted" title={c.detail}>
                      {c.detail}
                    </div>
                  </div>
                  <StatusChip tone={outcome[c.outcome].tone}>{outcome[c.outcome].text}</StatusChip>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </Section>

      <Section title="Ký thử" description="Ký một đoạn văn bản qua ESIGN hoặc CTSIGN để kiểm tra chứng thư và PIN, không cần tài liệu.">
        <Panel>
          <div className="flex flex-wrap items-end gap-3 p-4">
            <TextInput className="min-w-48 flex-[2]" label="Nội dung" value={text} onChange={setText} />
            <SelectField
              className="w-32"
              label="Mô-đun"
              value={module}
              onChange={setModule}
              options={[
                { value: "ctsign", label: "CTSIGN" },
                { value: "esign", label: "ESIGN" },
              ]}
            />
            <SelectField
              className="min-w-64 flex-[1.4]"
              label="Chứng thư"
              value={certChoice}
              onChange={setCertChoice}
              options={[
                { value: "sample", label: "Chứng thư mẫu (TEST ONLY)" },
                ...list.map((c) => ({ value: c.id, label: `${certName(c)} · …${c.id.slice(-6)}` })),
              ]}
            />
            <Button variant="secondary" isDisabled={sample.isPending || !text} onPress={() => sample.mutate()}>
              {sample.isPending ? <Spinner size="sm" color="current" /> : <FlaskConical className="size-4" />}
              {sample.isPending ? "Đang ký thử…" : "Ký thử"}
            </Button>
          </div>
          {certChoice !== "sample" && (
            <p className="px-4 py-2.5 text-xs text-muted">Dùng chứng thư thật: có thể cần PIN của token. Kết quả chỉ là chữ ký thử trên đoạn văn bản, không lưu tệp.</p>
          )}
          {result && (
            <div className="p-4">
              <CodeBlock label="Kết quả ký thử">{result}</CodeBlock>
            </div>
          )}
        </Panel>
      </Section>
    </Page>
  );
}
