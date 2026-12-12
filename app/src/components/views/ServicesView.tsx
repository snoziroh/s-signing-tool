import { Alert, Button, Label, NumberField, Spinner } from "@heroui/react";
import { useMutation } from "@tanstack/react-query";
import { ArrowRight, FlaskConical, Lock, Play, Square } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { api, type Check, type ServiceName, type ServiceState, type Settings } from "../../ipc/api";
import { useSaveSettings, useServiceMutation, useServices, useSettings } from "../../queries";
import { Page } from "../Page";
import { ServiceLogo, serviceBrands } from "../ServiceBrand";
import { toast } from "../Toasts";
import { Dialog } from "../ui/Dialog";
import { Panel, SettingRow } from "../ui/Section";
import { ErrorState, LoadingState } from "../ui/States";
import { StatusChip, type Tone } from "../ui/StatusChip";
import { Toggle } from "../ui/Toggle";

function serviceStatus(s?: ServiceState): { tone: Tone; text: string } {
  if (!s) return { tone: "neutral", text: "Đang đọc…" };
  if (s.available === false) return { tone: "neutral", text: "Chưa sẵn sàng" };
  if (s.running) return { tone: "ok", text: "Đang chạy" };
  if (s.error) return { tone: "fail", text: "Lỗi" };
  return { tone: "neutral", text: "Đã dừng" };
}

function PortField({ label, port, isDisabled, onCommit }: { label: string; port: number; isDisabled: boolean; onCommit: (p: number) => void }) {
  const [draft, setDraft] = useState(port);
  useEffect(() => setDraft(port), [port]);
  const commit = () => {
    if (!Number.isInteger(draft) || draft < 1 || draft > 65535) {
      setDraft(port);
      toast.error("Cổng không hợp lệ", "Cổng phải là số nguyên từ 1 đến 65535.");
      return;
    }
    if (draft !== port) onCommit(draft);
  };
  return (
    <NumberField
      aria-label={label}
      className="w-28"
      isDisabled={isDisabled}
      minValue={1}
      maxValue={65535}
      value={draft}
      formatOptions={{ useGrouping: false }}
      onChange={setDraft}
    >
      <Label className="sr-only">{label}</Label>
      <NumberField.Group>
        <NumberField.Input
          className="text-center font-mono"
          onBlur={commit}
          onKeyDown={(event) => {
            if (event.key === "Enter") event.currentTarget.blur();
          }}
        />
      </NumberField.Group>
    </NumberField>
  );
}

/** The header row that every item on this page shares: logo, name, status, purpose and one action. */
function ItemHeader({
  id,
  logo,
  name,
  status,
  purpose,
  detail,
  action,
}: {
  id: string;
  logo: ReactNode;
  name: string;
  status: { tone: Tone; text: string };
  purpose: string;
  detail?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-3 px-4 py-4">
      <span className="grid size-10 shrink-0 place-items-center rounded-lg border border-border bg-white">{logo}</span>
      <div className="min-w-0 flex-1 basis-64">
        <div className="flex flex-wrap items-center gap-2">
          <h2 id={id} className="text-base font-semibold">
            {name}
          </h2>
          <StatusChip tone={status.tone}>{status.text}</StatusChip>
        </div>
        <p className="text-sm text-muted">{purpose}</p>
        {detail}
      </div>
      {action}
    </div>
  );
}

function Service({
  id,
  purpose,
  protocol,
  state,
  port,
  autostart,
  busy,
  onRun,
  onPort,
  onAutostart,
  children,
}: {
  id: ServiceName;
  purpose: string;
  protocol: string;
  state?: ServiceState;
  port: number;
  autostart: boolean;
  busy: boolean;
  onRun: (v: boolean) => void;
  onPort: (p: number) => void;
  onAutostart: (v: boolean) => void;
  children?: ReactNode;
}) {
  const brand = serviceBrands[id];
  const st = serviceStatus(state);
  const name = `${brand.name} ${brand.version}`;
  const unavailable = state?.available === false;
  return (
    <section aria-labelledby={`svc-${id}`}>
      <Panel>
        <ItemHeader
          id={`svc-${id}`}
          logo={<ServiceLogo service={id} className="size-7 object-contain" />}
          name={name}
          status={st}
          purpose={purpose}
          detail={
            <p className="mt-0.5 font-mono text-xs text-muted">
              {state?.running && state.address ? `${protocol} · ${state.address}` : `${protocol} · 127.0.0.1:${port}`}
            </p>
          }
          action={
            state?.running ? (
              <Button variant="secondary" size="sm" isDisabled={busy || !state} onPress={() => onRun(false)}>
                <Square className="size-3.5" />
                Dừng
              </Button>
            ) : (
              <Button size="sm" isDisabled={busy || !state || unavailable} onPress={() => onRun(true)}>
                {busy ? <Spinner size="sm" color="current" /> : <Play className="size-3.5" />}
                Khởi động
              </Button>
            )
          }
        />
        {unavailable && state?.unavailableReason && (
          <div className="px-4 py-3 text-sm text-muted">Chưa sẵn sàng: {state.unavailableReason}</div>
        )}
        {state?.error && !state.running && (
          <div className="px-4 py-3">
            <Alert status="danger">
              <Alert.Indicator />
              <Alert.Content>
                <Alert.Title>Không chạy được dịch vụ</Alert.Title>
                <Alert.Description className="selectable break-words">
                  {state.error} · Nếu cổng đang bị ứng dụng khác dùng, đổi cổng bên dưới rồi khởi động lại.
                </Alert.Description>
              </Alert.Content>
            </Alert>
          </div>
        )}
        <SettingRow title="Cổng cục bộ" description="Chỉ nhận kết nối từ chính máy này (127.0.0.1). Đổi cổng có hiệu lực khi khởi động lại dịch vụ.">
          <PortField label={`Cổng ${brand.name}`} port={port} isDisabled={busy} onCommit={onPort} />
        </SettingRow>
        <SettingRow title="Tự khởi động" description="Bật dịch vụ ngay khi mở DigiCore Signing Tool.">
          <Toggle label={`Tự khởi động ${brand.name}`} isSelected={autostart} isDisabled={busy || !state || unavailable} onChange={onAutostart} />
        </SettingRow>
        {children}
      </Panel>
    </section>
  );
}

/** Trusted websites may send the token PIN typed on their own page, so signing needs no dialog here. */
function WebPinOrigins({ origins, onChange }: { origins: string[]; onChange: (origins: string[]) => void }) {
  const [draft, setDraft] = useState(origins.join("\n"));
  useEffect(() => setDraft(origins.join("\n")), [origins]);
  const commit = () => {
    const list = [...new Set(draft.split(/[\s,;]+/).map((o) => o.trim().replace(/\/+$/, "")).filter(Boolean))];
    const bad = list.find((o) => !/^https?:\/\/[^/\s]+$/i.test(o));
    if (bad) {
      toast.error("Địa chỉ không hợp lệ", `"${bad}" phải có dạng https://tên-miền (không có đường dẫn).`);
      setDraft(origins.join("\n"));
      return;
    }
    if (list.join("\n") !== origins.join("\n")) onChange(list);
  };
  return (
    <div className="px-4 py-3.5">
      <div className="text-sm font-medium">Website được nhập PIN trên web</div>
      <p className="text-sm text-muted">
        Mỗi dòng một địa chỉ (ví dụ https://digicore.congty.vn). Website trong danh sách có thể gửi PIN do bạn nhập trên trang của họ; khi đó yêu cầu ký
        không hiện hộp thoại trong ứng dụng: bước xác nhận và nhập PIN đã làm trên trang đó. Với khóa trong tệp P12/PFX (không có PIN để kiểm tra), website này ký được mà không cần PIN đúng. Để trống để luôn duyệt và nhập PIN tại đây. Chỉ thêm website bạn tin cậy hoàn toàn.
      </p>
      <textarea
        aria-label="Website được nhập PIN trên web"
        className="mt-2 min-h-16 w-full rounded-lg border border-border bg-surface px-3 py-2 font-mono text-xs"
        placeholder="https://digicore.congty.vn"
        value={draft}
        onChange={(e) => setDraft(e.target.value)}
        onBlur={commit}
        spellCheck={false}
      />
    </div>
  );
}

/** The gates a web request passes; API signing itself is always on while the app runs. */
function Gates({ running }: { running: boolean }) {
  const gate = (label: string, value: string, tone: Tone) => (
    <div className="min-w-0 flex-1 basis-40 rounded-lg border border-border bg-surface px-3 py-2">
      <div className="text-xs text-muted">{label}</div>
      <div className="mt-0.5">
        <StatusChip tone={tone}>{value}</StatusChip>
      </div>
    </div>
  );
  const arrow = <ArrowRight aria-hidden="true" className="size-4 shrink-0 text-muted max-[1100px]:hidden" />;
  return (
    <div className="flex flex-col gap-2 px-4 py-3.5">
      <div className="text-sm font-medium">Một yêu cầu ký từ trang web phải qua hai bước</div>
      <div className="flex flex-wrap items-center gap-2">
        {gate("1. Dịch vụ", running ? "Đang chạy" : "Đã dừng", running ? "ok" : "neutral")}
        {arrow}
        {gate("2. Từng yêu cầu", "Luôn hỏi bạn", "info")}
      </div>
    </div>
  );
}

/** Digicore Web has no connection in this build, so the item says so instead of showing a state. */
function DigicoreWeb() {
  return (
    <section aria-labelledby="svc-digicore-web">
      <Panel>
        <ItemHeader
          id="svc-digicore-web"
          logo={<img src="/logo.svg" alt="" className="h-4 w-auto" draggable={false} />}
          name="Digicore Web"
          status={{ tone: "neutral", text: "Chưa kết nối" }}
          purpose="Kết nối tới Digicore Web."
        />
        <div className="px-4 py-3 text-sm text-muted">Chưa có cấu hình kết nối cho Digicore Web trong phiên bản này. Không có kết nối nào được mở.</div>
      </Panel>
    </section>
  );
}

const outcome: Record<Check["outcome"], { tone: Tone; text: string }> = {
  pass: { tone: "ok", text: "Đạt" },
  fail: { tone: "fail", text: "Lỗi" },
  skip: { tone: "neutral", text: "Bỏ qua" },
};

function ModuleTag({ children }: { children: string }) {
  return <span className="w-16 shrink-0 rounded-md bg-surface-secondary px-1.5 py-0.5 text-center font-mono text-2xs font-medium text-muted">{children}</span>;
}

/** The integration self-test, run from one button; its results open in a list. */
function IntegrationTests() {
  const [open, setOpen] = useState(false);
  const run = useMutation({ mutationFn: () => api.runSelftest("all") });
  const results = run.data ?? [];
  const count = (o: Check["outcome"]) => results.filter((c) => c.outcome === o).length;
  const start = () => {
    setOpen(true);
    run.mutate();
  };
  return (
    <section aria-labelledby="svc-tests">
      <Panel>
        <ItemHeader
          id="svc-tests"
          logo={<FlaskConical aria-hidden="true" className="size-5 text-muted" />}
          name="Kiểm thử tích hợp"
          status={run.data ? { tone: count("fail") ? "fail" : "ok", text: `${count("pass")} đạt · ${count("fail")} lỗi` } : { tone: "neutral", text: "Chưa chạy" }}
          purpose="Kiểm tra danh mục lệnh, vector chữ ký và chặn origin lạ của ESIGN và CTSIGN. Chỉ dùng để kiểm thử, không tạo tài liệu đã ký."
          action={
            <Button size="sm" variant="secondary" isDisabled={run.isPending} onPress={start}>
              {run.isPending ? <Spinner size="sm" color="current" /> : <Play className="size-3.5" />}
              {run.isPending ? "Đang chạy…" : "Chạy kiểm thử"}
            </Button>
          }
        />
      </Panel>
      <Dialog
        isOpen={open}
        onClose={() => setOpen(false)}
        title="Kết quả kiểm thử tích hợp"
        description={run.data ? `${results.length} mục · ${count("pass")} đạt · ${count("fail")} lỗi · ${count("skip")} bỏ qua` : undefined}
        className="sm:max-w-[640px]"
        footer={
          <>
            <Button variant="tertiary" onPress={() => setOpen(false)}>
              Đóng
            </Button>
            <Button variant="secondary" isDisabled={run.isPending} onPress={() => run.mutate()}>
              Chạy lại
            </Button>
          </>
        }
      >
        {run.isPending && <LoadingState>Đang kiểm tra…</LoadingState>}
        {run.isError && <ErrorState title="Không chạy được kiểm thử" detail={run.error} onRetry={() => run.mutate()} />}
        {run.data && (
          <ul className="divide-y divide-separator overflow-hidden rounded-lg border border-border">
            {run.data.map((c, i) => (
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
      </Dialog>
    </section>
  );
}

export function ServicesView() {
  const services = useServices();
  const settings = useSettings();
  const save = useSaveSettings();
  const toggle = useServiceMutation();
  const s = settings.data;
  const update = (next: Settings) =>
    save.mutate(next, {
      onSuccess: () => toast.ok("Đã lưu", "Áp dụng khi dịch vụ được khởi động lại."),
      onError: (e) => toast.error("Cài đặt không hợp lệ", e),
    });
  const setRunning = (name: ServiceName, running: boolean) =>
    toggle.mutate({ name, running }, { onError: (e) => toast.error(running ? "Không khởi động được dịch vụ" : "Không dừng được dịch vụ", e) });
  const busy = toggle.isPending || save.isPending;

  return (
    <Page
      title="Dịch vụ kết nối"
      subtitle="Cầu nối cục bộ cho trang web cần ký số. Dịch vụ chỉ lắng nghe trên máy này (127.0.0.1); không nhận kết nối từ mạng."
      width="narrow"
    >
      {settings.isLoading && <LoadingState>Đang đọc cấu hình dịch vụ…</LoadingState>}
      {settings.isError && (
        <Panel>
          <ErrorState title="Không đọc được cấu hình dịch vụ" detail={settings.error} onRetry={() => settings.refetch()} />
        </Panel>
      )}
      {s && (
        <>
          <Service
            id="esign"
            purpose="Plugin ký số cho cổng Thuế điện tử (thuedientu.gdt.gov.vn)."
            protocol="WebSocket /plugin/sign"
            state={services.data?.esign}
            port={s.esign.port}
            autostart={s.esign.enabled}
            busy={busy}
            onRun={(v) => setRunning("esign", v)}
            onPort={(port) => update({ ...s, esign: { ...s.esign, port } })}
            onAutostart={(enabled) => update({ ...s, esign: { ...s.esign, enabled } })}
          >
            <div className="px-4 py-3.5">
              <div className="text-sm font-medium">Trang được phép kết nối</div>
              <p className="text-sm text-muted">Kết nối từ trang khác bị từ chối. Mỗi yêu cầu ký vẫn cần bạn duyệt.</p>
              <ul className="mt-2 flex flex-wrap gap-1.5">
                {s.esign.origins.map((o) => (
                  <li key={o} className="flex items-center gap-1.5 rounded-md bg-surface-secondary px-2 py-1 font-mono text-xs">
                    <Lock className="size-3 text-muted" />
                    {o}
                  </li>
                ))}
              </ul>
            </div>
          </Service>
          <Service
            id="ctsign"
            purpose="Kết nối Digicore Web (cổng mặc định 32001): trang /usb-tokens và các trang web Digicore dùng dịch vụ này để đọc chứng thư và ký hash/PDF."
            protocol="HTTP"
            state={services.data?.ctsign}
            port={s.ctsign.port}
            autostart={s.ctsign.enabled}
            busy={busy}
            onRun={(v) => setRunning("ctsign", v)}
            onPort={(port) => update({ ...s, ctsign: { ...s.ctsign, port } })}
            onAutostart={(enabled) => update({ ...s, ctsign: { ...s.ctsign, enabled } })}
          >
            <Gates running={!!services.data?.ctsign.running} />
            <WebPinOrigins
              origins={s.ctsign.web_pin_origins ?? []}
              onChange={(web_pin_origins) => update({ ...s, ctsign: { ...s.ctsign, web_pin_origins } })}
            />
          </Service>
        </>
      )}
      <DigicoreWeb />
      <IntegrationTests />
    </Page>
  );
}
