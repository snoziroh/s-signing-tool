import { Alert, Button, cn, Spinner, Tabs } from "@heroui/react";
import { useQueryClient } from "@tanstack/react-query";
import { open } from "@tauri-apps/plugin-dialog";
import { BadgeCheck, Check, Copy, FileKey, Lock, PenLine, Plus, RefreshCw, SearchX, Usb } from "lucide-react";
import { useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { api, isTauri, type Certificate } from "../../ipc/api";
import { caBrand, tokenBrand } from "../../lib/brands";
import { deviceStages, deviceSummary, tokenProgress, type DeviceEntry } from "../../lib/devices";
import { useDevices } from "../../lib/useDevices";
import { keys, useCertificates, useRescanMiddleware } from "../../queries";
import { useApp } from "../../stores/app";
import { BrandMark, WindowsIcon } from "../BrandMark";
import { certName, daysLeft, formatDate, pinNote, sourceLabel, validity } from "../CertCard";
import { Page } from "../Page";
import { toast } from "../Toasts";
import { Dialog } from "../ui/Dialog";
import { normalize, SearchInput, SecretInput, TextInput } from "../ui/Fields";
import { IconButton } from "../ui/IconButton";
import { Panel } from "../ui/Section";
import { Segmented } from "../ui/Segmented";
import { Stages } from "../ui/Stages";
import { EmptyState, LoadingState } from "../ui/States";
import { StatusChip } from "../ui/StatusChip";

type SourceFilter = "all" | "token" | "store" | "file";

const sourceGroup = (c: Certificate): Exclude<SourceFilter, "all"> => (c.source === "store" ? "store" : c.source === "file" ? "file" : "token");

function copy(text: string, what: string) {
  navigator.clipboard.writeText(text).then(
    () => toast.ok(`Đã sao chép ${what}`),
    (e) => toast.error("Không sao chép được", e),
  );
}

/* ---------------------------------------------------------------- certificate list + inspector */

const cols = "grid-cols-[minmax(0,1fr)_8.5rem_6.5rem_7.5rem] max-[1180px]:grid-cols-[minmax(0,1fr)_6.5rem_7.5rem]";

function CertRow({ cert, selected, inUse, onSelect }: { cert: Certificate; selected: boolean; inUse: boolean; onSelect: () => void }) {
  const st = validity(cert);
  const days = daysLeft(cert.validTo);
  return (
    <div
      role="option"
      aria-selected={selected}
      tabIndex={selected ? 0 : -1}
      data-cert={cert.id}
      onClick={onSelect}
      onFocus={onSelect}
      className={cn(
        "grid cursor-pointer items-center gap-3 px-4 py-2.5 outline-none transition-colors focus-visible:ring-2 focus-visible:ring-focus focus-visible:ring-inset",
        cols,
        selected ? "bg-row-selected" : "hover:bg-row-hover",
      )}
    >
      <span className="min-w-0">
        <span className="flex items-center gap-1.5">
          <span className="truncate text-sm font-medium" title={certName(cert)}>
            {certName(cert)}
          </span>
          {inUse && (
            <span className="flex shrink-0 items-center gap-1 rounded-sm bg-accent-soft px-1.5 text-2xs font-medium text-accent-soft-foreground">
              <PenLine className="size-3" />
              Đang dùng để ký
            </span>
          )}
        </span>
        <span className="mt-0.5 flex min-w-0 items-center gap-1.5 text-xs text-muted">
          {cert.source === "store" ? <WindowsIcon size={11} /> : cert.source === "file" ? <FileKey className="size-3" /> : <Usb className="size-3" />}
          <span className="truncate">{[sourceLabel[cert.source], cert.fields.taxCode && `MST ${cert.fields.taxCode}`].filter(Boolean).join(" · ")}</span>
          {cert.needsPin && <Lock className="size-3 shrink-0" aria-label="Cần PIN" />}
        </span>
      </span>
      <span className="flex min-w-0 items-center gap-2 text-sm max-[1180px]:hidden">
        <BrandMark brand={caBrand(cert)} fallback={BadgeCheck} size="sm" />
        <span className="truncate">{cert.issuerName || "—"}</span>
      </span>
      <span className="text-sm tabular-nums">
        <span className={cn(st.tone === "fail" && "text-danger", st.tone === "warn" && "text-warning")}>{formatDate(cert.validTo)}</span>
        {st.tone === "warn" && days !== null && days >= 0 && <span className="block text-xs text-warning">còn {days} ngày</span>}
      </span>
      <span>
        <StatusChip tone={st.tone}>{st.text}</StatusChip>
      </span>
    </div>
  );
}

function CertInspector({ cert, inUse, onUse }: { cert: Certificate; inUse: boolean; onUse: () => void }) {
  const st = validity(cert);
  const days = daysLeft(cert.validTo);
  const rows: [string, ReactNode, boolean?][] = [
    ["Mã số thuế", cert.fields.taxCode],
    ["Tổ chức", cert.fields.organization],
    ["Đơn vị", cert.fields.unit],
    ["Email", cert.fields.email],
    ["Nhà cung cấp", cert.issuer],
    [
      "Hiệu lực",
      `${formatDate(cert.validFrom)} – ${formatDate(cert.validTo)}${days !== null && days >= 0 ? ` (còn ${days} ngày)` : ""}`,
    ],
    ["Nguồn", sourceLabel[cert.source]],
    ["Khi ký", pinNote(cert)],
  ];
  return (
    <aside aria-label="Chi tiết chứng thư" className="flex min-w-0 flex-col rounded-xl border border-border bg-surface">
      <div className="flex flex-col gap-3 border-b border-separator p-4">
        <div className="flex items-start gap-3">
          <BrandMark brand={caBrand(cert)} fallback={BadgeCheck} size="lg" />
          <div className="min-w-0 flex-1">
            <h3 className="text-sm leading-5 font-semibold break-words">{certName(cert)}</h3>
            <div className="mt-1 flex flex-wrap items-center gap-1.5">
              <StatusChip tone={st.tone}>{st.text}</StatusChip>
            </div>
          </div>
        </div>
        <Button size="sm" variant={inUse ? "secondary" : "primary"} isDisabled={inUse} onPress={onUse}>
          {inUse ? <Check className="size-4" /> : <PenLine className="size-4" />}
          {inUse ? "Đang dùng để ký" : "Dùng để ký"}
        </Button>
      </div>
      <dl className="flex flex-col gap-3 p-4 text-sm">
        {rows
          .filter(([, v]) => v)
          .map(([k, v]) => (
            <div key={k} className="min-w-0">
              <dt className="text-xs text-muted">{k}</dt>
              <dd className="selectable break-words">{v}</dd>
            </div>
          ))}
        <div className="min-w-0">
          <dt className="text-xs text-muted">Số sê-ri</dt>
          <dd className="flex items-start gap-1">
            <span className="selectable min-w-0 font-mono text-xs leading-5 break-all">{cert.id}</span>
            <IconButton label="Sao chép số sê-ri" className="-mt-1 size-7 min-w-7 shrink-0" onPress={() => copy(cert.id, "số sê-ri")}>
              <Copy className="size-3.5" />
            </IconButton>
          </dd>
        </div>
      </dl>
      <p className="mt-auto border-t border-separator px-4 py-3 text-xs text-muted">
        Trạng thái chỉ dựa trên ngày hiệu lực. Chưa kiểm tra chuỗi CA tin cậy và thu hồi (OCSP/CRL).
      </p>
    </aside>
  );
}

function CertificatesTab({ onImport }: { onImport: () => void }) {
  const certs = useCertificates();
  const certId = useApp((s) => s.certId);
  const setCert = useApp((s) => s.setCert);
  const [query, setQuery] = useState("");
  const [source, setSource] = useState<SourceFilter>("all");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const all = certs.data?.certificates ?? [];
  const signingId = all.some((c) => c.id === certId) ? certId : all[0]?.id;
  const count = (s: SourceFilter) => (s === "all" ? all.length : all.filter((c) => sourceGroup(c) === s).length);
  const list = useMemo(() => {
    const q = normalize(query.trim());
    return all.filter(
      (c) =>
        (source === "all" || sourceGroup(c) === source) &&
        (!q || normalize([certName(c), c.fields.taxCode, c.fields.organization, c.fields.email, c.issuerName, c.issuer, c.id].join(" ")).includes(q)),
    );
  }, [all, query, source]);
  const selected = list.find((c) => c.id === selectedId) ?? list[0];

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const i = list.findIndex((c) => c.id === selected?.id);
    const next = e.key === "ArrowDown" ? i + 1 : e.key === "ArrowUp" ? i - 1 : e.key === "Home" ? 0 : e.key === "End" ? list.length - 1 : null;
    if (next === null || !list.length) return;
    e.preventDefault();
    const c = list[Math.max(0, Math.min(list.length - 1, next))];
    setSelectedId(c.id);
    listRef.current?.querySelector<HTMLElement>(`[data-cert="${c.id}"]`)?.focus();
  };

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-3">
        <SearchInput label="Tìm chứng thư" value={query} onChange={setQuery} placeholder="Tìm theo tên, MST, nhà cung cấp, số sê-ri…" className="min-w-56 flex-1" />
        <Segmented
          label="Lọc theo nguồn"
          value={source}
          onChange={setSource}
          items={[
            { id: "all", label: `Tất cả ${count("all")}` },
            { id: "token", label: `USB token ${count("token")}` },
            { id: "store", label: `Kho Windows ${count("store")}` },
            { id: "file", label: `Tệp ${count("file")}` },
          ]}
        />
      </div>
      {certs.isLoading ? (
        <Panel>
          <LoadingState>Đang đọc chứng thư…</LoadingState>
        </Panel>
      ) : !all.length ? (
        <Panel>
          <EmptyState
            icon={BadgeCheck}
            title="Chưa có chứng thư nào"
            action={
              <Button size="sm" variant="secondary" onPress={onImport}>
                <Plus className="size-4" />
                Nhập P12/PFX
              </Button>
            }
          >
            Cắm USB token chữ ký số (DigiCore tự nhận), cài chứng thư vào kho Windows, hoặc nạp tệp P12/PFX cho phiên này.
          </EmptyState>
        </Panel>
      ) : (
        <div className="grid grid-cols-[minmax(0,1fr)_300px] items-start gap-4 max-[1100px]:grid-cols-[minmax(0,1fr)_260px]">
          <Panel>
            <div className={cn("grid gap-3 bg-surface-secondary px-4 py-2 text-xs font-medium text-muted", cols)} aria-hidden="true">
              <span>Chủ thể</span>
              <span className="max-[1180px]:hidden">Nhà cung cấp</span>
              <span>Hết hạn</span>
              <span>Trạng thái</span>
            </div>
            <div ref={listRef} role="listbox" aria-label="Danh sách chứng thư" onKeyDown={onKeyDown} className="divide-y divide-separator">
              {list.map((c) => (
                <CertRow key={c.id} cert={c} selected={c.id === selected?.id} inUse={c.id === signingId} onSelect={() => setSelectedId(c.id)} />
              ))}
            </div>
            {!list.length && (
              <EmptyState icon={SearchX} title="Không có chứng thư khớp">
                Thử bỏ bộ lọc nguồn hoặc từ khóa tìm kiếm.
              </EmptyState>
            )}
          </Panel>
          {selected && (
            <CertInspector
              cert={selected}
              inUse={selected.id === signingId}
              onUse={() => {
                setCert(selected.id);
                toast.ok("Đã chọn chứng thư để ký", certName(selected));
              }}
            />
          )}
        </div>
      )}
    </div>
  );
}

/* ---------------------------------------------------------------- USB tokens */

/** One plugged token, shown only as the steps it goes through before it can sign. */
function DeviceCard({ entry, scanning }: { entry: DeviceEntry; scanning: boolean }) {
  const steps = tokenProgress(entry, scanning);
  const failed = steps.some((s) => s.state === "failed");
  return (
    <Panel>
      <div className="flex items-center gap-3 px-4 py-3.5">
        <BrandMark brand={tokenBrand(entry.device, entry.reader?.name)} fallback={Usb} size="lg" />
        <h3 className="min-w-0 flex-1 truncate text-sm font-semibold">{entry.name}</h3>
      </div>
      <div className="px-4 py-4">
        <Stages label={`Tiến trình ${entry.name}`} stages={steps} />
        {failed && <p className="mt-3 text-xs text-muted">Rút token ra, cắm lại, rồi bấm Tìm lại.</p>}
      </div>
    </Panel>
  );
}

function DevicesTab() {
  const { entries, scanning, usbReady, middleware } = useDevices();
  if (!usbReady) return <LoadingState>Đang kiểm tra USB token…</LoadingState>;
  if (middleware.isError && !middleware.data) return (
    <Panel>
      <div className="p-4 text-sm text-danger">Không kiểm tra được bộ kết nối USB: {String(middleware.error)}. Hãy bấm Tìm lại.</div>
    </Panel>
  );
  if (!entries.length)
    return (
      <Panel>
        <EmptyState icon={Usb} title="Chưa cắm USB token">
          Cắm USB token chữ ký số vào máy. DigiCore tự nhận token và tự tìm bộ kết nối phù hợp; không cần nhập PIN ở bước này.
        </EmptyState>
      </Panel>
    );
  return (
    <div className="flex flex-col gap-4">
      {entries.map((e) => (
        <DeviceCard key={e.key} entry={e} scanning={scanning} />
      ))}
    </div>
  );
}

/* ---------------------------------------------------------------- page */

export function CertificatesView() {
  const certs = useCertificates();
  const middleware = useRescanMiddleware();
  const { entries, scanning } = useDevices();
  const qc = useQueryClient();
  const [tab, setTab] = useState<"certs" | "devices">("certs");
  const [importing, setImporting] = useState(false);
  const [path, setPath] = useState("");
  const [password, setPassword] = useState("");
  const [importError, setImportError] = useState<string | null>(null);
  const [importBusy, setImportBusy] = useState(false);
  const list = certs.data?.certificates ?? [];
  const notReady = entries.filter((e) => deviceSummary(deviceStages(e, scanning)).tone !== "ok").length;

  const rescan = () => {
    certs.rescan.mutate();
    qc.invalidateQueries({ queryKey: keys.providers });
    middleware.mutate();
  };

  const openImport = () => {
    setImportError(null);
    setImporting(true);
  };
  const submit = async () => {
    if (!path || importBusy) return;
    setImportBusy(true);
    setImportError(null);
    try {
      qc.setQueryData(keys.certs, await api.importCertificate(path, password));
      toast.ok("Đã nạp chứng thư", "Chỉ dùng trong phiên này");
      setImporting(false);
      setPath("");
    } catch (e) {
      setImportError(String(e));
    } finally {
      setPassword("");
      setImportBusy(false);
    }
  };
  const browse = async () => {
    if (!isTauri()) return;
    const p = await open({ multiple: false, filters: [{ name: "Chứng thư", extensions: ["p12", "pfx"] }] });
    if (typeof p === "string") setPath(p);
  };

  const subtitle = [
    certs.isLoading ? "Đang đọc chứng thư…" : `${list.length} chứng thư`,
    entries.length ? `${entries.length} USB token đã cắm${notReady && !scanning ? ` · ${notReady} chưa sẵn sàng` : ""}` : "Chưa cắm USB token",
    scanning && "Đang đọc token…",
  ]
    .filter(Boolean)
    .join(" · ");

  return (
    <Page
      title="Chứng thư số"
      subtitle={subtitle}
      width="wide"
      actions={
        <>
          <Button variant="secondary" size="sm" isDisabled={certs.rescan.isPending || middleware.isPending} onPress={rescan}>
            {certs.rescan.isPending || middleware.isPending ? <Spinner size="sm" color="current" /> : <RefreshCw className="size-4" />}
            {certs.rescan.isPending || middleware.isPending ? "Đang tìm…" : "Tìm lại"}
          </Button>
          <Button size="sm" onPress={openImport}>
            <Plus className="size-4" />
            Nhập P12/PFX
          </Button>
        </>
      }
    >
      <Tabs variant="secondary" selectedKey={tab} onSelectionChange={(k) => setTab(k as typeof tab)}>
        <Tabs.ListContainer>
          <Tabs.List aria-label="Chứng thư số">
            <Tabs.Tab id="certs">
              Chứng thư
              <span className="ml-1.5 text-xs text-muted tabular-nums">{list.length}</span>
              <Tabs.Indicator />
            </Tabs.Tab>
            <Tabs.Tab id="devices">
              USB token
              <span className={cn("ml-1.5 text-xs tabular-nums", notReady && !scanning ? "text-warning" : "text-muted")}>{entries.length}</span>
              <Tabs.Indicator />
            </Tabs.Tab>
          </Tabs.List>
        </Tabs.ListContainer>
        <Tabs.Panel id="certs" className="pt-5">
          <CertificatesTab onImport={openImport} />
        </Tabs.Panel>
        <Tabs.Panel id="devices" className="pt-5">
          <DevicesTab />
        </Tabs.Panel>
      </Tabs>

      <Dialog
        isOpen={importing}
        onClose={() => setImporting(false)}
        isDismissable={!importBusy}
        title="Nhập chứng thư từ tệp P12/PFX"
        description="Chứng thư và mật khẩu chỉ dùng trong phiên này; không được lưu lại."
        footer={
          <>
            <Button variant="tertiary" isDisabled={importBusy} onPress={() => setImporting(false)}>
              Hủy
            </Button>
            <Button isDisabled={!path || importBusy} onPress={submit}>
              {importBusy && <Spinner size="sm" color="current" />}
              Nạp chứng thư
            </Button>
          </>
        }
      >
        <form
          className="flex flex-col gap-4"
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          <div className="flex items-end gap-2">
            <TextInput className="flex-1" label="Tệp P12 / PFX" value={path} onChange={setPath} mono />
            <Button variant="secondary" onPress={browse}>
              <FileKey className="size-4" />
              Chọn…
            </Button>
          </div>
          <SecretInput label="Mật khẩu tệp" value={password} onChange={setPassword} showLabel="Hiện mật khẩu" hideLabel="Ẩn mật khẩu" />
          {importError && (
            <Alert status="danger">
              <Alert.Indicator />
              <Alert.Content>
                <Alert.Title>Không nạp được chứng thư</Alert.Title>
                <Alert.Description className="selectable break-words">{importError} · Kiểm tra mật khẩu và định dạng tệp.</Alert.Description>
              </Alert.Content>
            </Alert>
          )}
          <button type="submit" hidden />
        </form>
      </Dialog>
    </Page>
  );
}
