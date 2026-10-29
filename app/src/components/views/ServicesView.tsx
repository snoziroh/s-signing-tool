import { Label, NumberField } from "@heroui/react";
import { useQueryClient } from "@tanstack/react-query";
import { Power, RefreshCcw, ShieldCheck } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { api, type ServiceName, type ServiceState, type Settings } from "../../ipc/api";
import { keys, useSaveSettings, useServiceMutation, useServices, useSettings } from "../../queries";
import { Page } from "../Page";
import { ServiceLogo, serviceBrands } from "../ServiceBrand";
import { toast } from "../Toasts";
import { Panel, SettingRow } from "../ui/Section";
import { StatusChip } from "../ui/StatusChip";
import { Toggle } from "../ui/Toggle";

function status(s?: ServiceState) {
  if (s?.available === false) return <StatusChip tone="neutral">Chưa sẵn sàng</StatusChip>;
  if (s?.running) return <StatusChip tone="ok">Đang chạy · {s.address}</StatusChip>;
  if (s?.error) return <StatusChip tone="fail" title={s.error}>{s.error}</StatusChip>;
  return <StatusChip tone="neutral">Đã tắt</StatusChip>;
}

function Service({
  id,
  title,
  desc,
  state,
  port,
  autostart,
  busy,
  onToggle,
  onPort,
  onAutostart,
  children,
}: {
  id: ServiceName;
  title: string;
  desc: string;
  state?: ServiceState;
  port: number;
  autostart: boolean;
  busy: boolean;
  onToggle: (v: boolean) => void;
  onPort: (p: number) => void;
  onAutostart: (v: boolean) => void;
  children?: ReactNode;
}) {
  const [draftPort, setDraftPort] = useState(port);
  useEffect(() => setDraftPort(port), [port]);
  const commitPort = () => {
    if (!Number.isInteger(draftPort) || draftPort < 1 || draftPort > 65535) {
      setDraftPort(port);
      toast.error("Cổng không hợp lệ", "Cổng phải là số nguyên từ 1 đến 65535.");
      return;
    }
    if (draftPort !== port) onPort(draftPort);
  };
  return (
    <Panel>
      <div className="flex items-center gap-4 bg-surface-secondary/40 px-4 py-4">
        <span className="grid size-10 shrink-0 place-items-center rounded-xl border border-border bg-surface text-accent shadow-[var(--card-shadow)]">
          <ServiceLogo service={id} className="size-8 object-contain" />
        </span>
        <div className="min-w-0 flex-1">
          <div className="text-sm font-semibold">{title}</div>
          <div className="mt-1">{status(state)}</div>
        </div>
        <Toggle label={`Bật ${title}`} isSelected={!!state?.running} isDisabled={busy || !state || !state.available} onChange={onToggle} />
      </div>
      <SettingRow icon={Power} title="Cổng" description={desc}>
        <NumberField
          aria-label={`Cổng ${title}`}
          className="w-28"
          isDisabled={busy}
          minValue={1}
          maxValue={65535}
          value={draftPort}
          formatOptions={{ useGrouping: false }}
          onChange={setDraftPort}
        >
          <Label className="sr-only">Cổng</Label>
          <NumberField.Group>
            <NumberField.Input
              className="text-center font-mono"
              onBlur={commitPort}
              onKeyDown={(event) => {
                if (event.key === "Enter") event.currentTarget.blur();
              }}
            />
          </NumberField.Group>
        </NumberField>
      </SettingRow>
      <SettingRow icon={RefreshCcw} title="Tự bật khi mở Digicore Signing Tool" description="Dịch vụ chạy ngay khi ứng dụng khởi động.">
        <Toggle label="Tự bật" isSelected={autostart} isDisabled={busy || !state || !state.available} onChange={onAutostart} />
      </SettingRow>
      {children}
    </Panel>
  );
}

export function ServicesView() {
  const services = useServices();
  const settings = useSettings();
  const save = useSaveSettings();
  const toggle = useServiceMutation();
  const qc = useQueryClient();
  const s = settings.data;
  const update = (next: Settings) =>
    save.mutate(next, {
      onSuccess: () => toast.ok("Đã lưu", "Cấu hình áp dụng khi dịch vụ sẵn sàng và được bật lại."),
      onError: (e) => toast.error("Cài đặt không hợp lệ", e),
    });
  const setRunning = (name: ServiceName, running: boolean) =>
    toggle.mutate({ name, running }, { onError: (e) => toast.error("Không bật được dịch vụ", e) });

  return (
    <Page title="Dịch vụ" subtitle="Chỉ lắng nghe trên máy này (127.0.0.1)." width="narrow">
      {s && (
        <>
          <Service
            id="esign"
            title={`${serviceBrands.esign.name} ${serviceBrands.esign.version}`}
            desc="WebSocket /plugin/sign cho thuedientu.gdt.gov.vn"
            state={services.data?.esign}
            port={s.esign.port}
            autostart={s.esign.enabled}
            busy={toggle.isPending || save.isPending}
            onToggle={(v) => setRunning("esign", v)}
            onPort={(port) => update({ ...s, esign: { ...s.esign, port } })}
            onAutostart={(enabled) => update({ ...s, esign: { ...s.esign, enabled } })}
          />
          <Service
            id="ctsign"
            title={`${serviceBrands.ctsign.name} ${serviceBrands.ctsign.version}`}
            desc="HTTP GetCert, SignHash, signpdf — tương thích CTSigningHub (gốc dùng 32001)"
            state={services.data?.ctsign}
            port={s.ctsign.port}
            autostart={s.ctsign.enabled}
            busy={toggle.isPending || save.isPending}
            onToggle={(v) => setRunning("ctsign", v)}
            onPort={(port) => update({ ...s, ctsign: { ...s.ctsign, port } })}
            onAutostart={(enabled) => update({ ...s, ctsign: { ...s.ctsign, enabled } })}
          >
            <SettingRow icon={ShieldCheck} title="Cho phép trang web yêu cầu ký qua API" description="Mỗi yêu cầu cần bạn duyệt trong hộp thoại. Khi tắt, SignHash và signpdf trả 403.">
              <Toggle
                label="Cho phép ký qua API"
                isSelected={!!services.data?.apiSigning}
                onChange={(v) => api.setApiSigning(v).then((d) => qc.setQueryData(keys.services, d))}
              />
            </SettingRow>
          </Service>
        </>
      )}
    </Page>
  );
}

