import { Alert, Button, Label, NumberField, Spinner } from "@heroui/react";
import { useQueryClient } from "@tanstack/react-query";
import { ArrowRight, Lock, Play, Square } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { api, type ServiceName, type ServiceState, type Settings } from "../../ipc/api";
import { keys, useSaveSettings, useServiceMutation, useServices, useSettings } from "../../queries";
import { Page } from "../Page";
import { ServiceLogo, serviceBrands } from "../ServiceBrand";
import { toast } from "../Toasts";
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
        <div className="flex flex-wrap items-center gap-x-4 gap-y-3 px-4 py-4">
          <span className="grid size-10 shrink-0 place-items-center rounded-lg border border-border bg-white">
            <ServiceLogo service={id} className="size-7 object-contain" />
          </span>
          <div className="min-w-0 flex-1 basis-64">
            <div className="flex flex-wrap items-center gap-2">
              <h2 id={`svc-${id}`} className="text-base font-semibold">
                {name}
              </h2>
              <StatusChip tone={st.tone}>{st.text}</StatusChip>
            </div>
            <p className="text-sm text-muted">{purpose}</p>
            <p className="mt-0.5 font-mono text-xs text-muted">
              {state?.running && state.address ? `${protocol} · ${state.address}` : `${protocol} · 127.0.0.1:${port}`}
            </p>
          </div>
          {state?.running ? (
            <Button variant="secondary" size="sm" isDisabled={busy || !state} onPress={() => onRun(false)}>
              <Square className="size-3.5" />
              Dừng
            </Button>
          ) : (
            <Button size="sm" isDisabled={busy || !state || unavailable} onPress={() => onRun(true)}>
              {busy ? <Spinner size="sm" color="current" /> : <Play className="size-3.5" />}
              Khởi động
            </Button>
          )}
        </div>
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

/** The three separate gates a web request passes; none implies the next. */
function Gates({ running, apiSigning }: { running: boolean; apiSigning: boolean }) {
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
      <div className="text-sm font-medium">Một yêu cầu ký từ trang web phải qua cả ba bước</div>
      <div className="flex flex-wrap items-center gap-2">
        {gate("1. Dịch vụ", running ? "Đang chạy" : "Đã dừng", running ? "ok" : "neutral")}
        {arrow}
        {gate("2. Ký qua API", apiSigning ? "Cho phép" : "Không cho phép", apiSigning ? "ok" : "neutral")}
        {arrow}
        {gate("3. Từng yêu cầu", "Luôn hỏi bạn", "info")}
      </div>
    </div>
  );
}

export function ServicesView() {
  const services = useServices();
  const settings = useSettings();
  const save = useSaveSettings();
  const toggle = useServiceMutation();
  const qc = useQueryClient();
  const [apiBusy, setApiBusy] = useState(false);
  const s = settings.data;
  const update = (next: Settings) =>
    save.mutate(next, {
      onSuccess: () => toast.ok("Đã lưu", "Áp dụng khi dịch vụ được khởi động lại."),
      onError: (e) => toast.error("Cài đặt không hợp lệ", e),
    });
  const setRunning = (name: ServiceName, running: boolean) =>
    toggle.mutate({ name, running }, { onError: (e) => toast.error(running ? "Không khởi động được dịch vụ" : "Không dừng được dịch vụ", e) });
  const setApiSigning = (v: boolean) => {
    setApiBusy(true);
    api
      .setApiSigning(v)
      .then((d) => qc.setQueryData(keys.services, d))
      .catch((e) => toast.error("Không đổi được quyền ký qua API", e))
      .finally(() => setApiBusy(false));
  };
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
            purpose="API tương thích CTSigningHub (bản gốc dùng cổng 32001) cho phần mềm và trang web: GetCert, SignHash, signpdf."
            protocol="HTTP"
            state={services.data?.ctsign}
            port={s.ctsign.port}
            autostart={s.ctsign.enabled}
            busy={busy}
            onRun={(v) => setRunning("ctsign", v)}
            onPort={(port) => update({ ...s, ctsign: { ...s.ctsign, port } })}
            onAutostart={(enabled) => update({ ...s, ctsign: { ...s.ctsign, enabled } })}
          >
            <SettingRow
              title="Cho phép ký qua API"
              description="Khi tắt, SignHash và signpdf trả lỗi 403; GetCert vẫn hoạt động. Khi bật, mỗi yêu cầu vẫn phải được bạn duyệt trong hộp thoại."
            >
              <Toggle label="Cho phép ký qua API" isSelected={!!services.data?.apiSigning} isDisabled={apiBusy || !services.data} onChange={setApiSigning} />
            </SettingRow>
            <Gates running={!!services.data?.ctsign.running} apiSigning={!!services.data?.apiSigning} />
          </Service>
        </>
      )}
    </Page>
  );
}
