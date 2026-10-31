import { Alert, Button, cn, Spinner, Tabs } from "@heroui/react";
import { useQueryClient } from "@tanstack/react-query";
import { open } from "@tauri-apps/plugin-dialog";
import { BadgeCheck, Check, Copy, FileKey, Lock, PenLine, Plus, RefreshCw, SearchX, Stethoscope, Usb } from "lucide-react";
import { useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { api, isTauri, type Certificate } from "../../ipc/api";
import { caBrand, caBrands, supportLabel, tokenBrand, type Brand, type Support } from "../../lib/brands";
import { deviceStages, deviceSummary, middlewareSourceLabel, pinState, providerLabel, providers, type DeviceEntry } from "../../lib/devices";
import { useDevices } from "../../lib/useDevices";
import { keys, useCertificates } from "../../queries";
import { useApp } from "../../stores/app";
import { BrandMark, logo, WindowsIcon } from "../BrandMark";
import { SetupPackageList } from "../ui/SetupPackages";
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

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs text-muted">{label}</dt>
      <dd className="mt-0.5 flex flex-col gap-1 text-sm">{children}</dd>
    </div>
  );
}

function DeviceCard({ entry, scanning, onRescan }: { entry: DeviceEntry; scanning: boolean; onRescan: () => void }) {
  const setRoute = useApp((s) => s.setRoute);
  const { device, reader, assessment, middleware } = entry;
  const stages = deviceStages(entry, scanning);
  const summary = deviceSummary(stages);
  const maker = tokenBrand(device, reader?.name);
  const pin = device ? pinState(device) : null;
  const ca = device ? providers(device) : [];
  const via = middleware?.source
    ? middlewareSourceLabel[middleware.source] ?? middleware.sourceLabel
    : assessment?.selected
      ? providerLabel[assessment.selected]
      : null;
  const ready = stages[stages.length - 1].state === "done";
  return (
    <Panel>
      <div className="flex items-center gap-3 px-4 py-3.5">
        <BrandMark brand={maker} fallback={Usb} size="lg" />
        <div className="min-w-0 flex-1">
          <h3 className="truncate text-sm font-semibold">{entry.name}</h3>
          <div className="truncate text-xs text-muted">
            {[device?.label && device.label !== entry.name && device.label, device?.serial && `Số sê-ri ${device.serial}`, reader && `Đầu đọc ${reader.name}`]
              .filter(Boolean)
              .join(" · ") || "Chưa đọc được thông tin token"}
          </div>
        </div>
        <StatusChip tone={summary.tone}>{summary.text}</StatusChip>
      </div>
      <div className="px-4 py-4">
        <Stages label={`Trạng thái ${entry.name}`} stages={stages} />
      </div>
      <dl className="grid grid-cols-3 gap-4 px-4 py-3 max-[1100px]:grid-cols-2">
        <Fact label="Hãng sản xuất token">
          <span className="flex items-center gap-1.5">
            <BrandMark brand={maker} fallback={Usb} size="xs" />
            {[device?.manufacturer, device?.model].filter(Boolean).join(" ") || maker?.name || "—"}
          </span>
        </Fact>
        <Fact label="Nhà cung cấp chứng thư">
          {ca.length
            ? ca.map((p) => (
                <span key={p.label} className="flex items-center gap-1.5">
                  <BrandMark brand={p.brand} fallback={BadgeCheck} size="xs" />
                  {p.label}
                </span>
              ))
            : "—"}
        </Fact>
        <Fact label="Kết nối qua">
          <span>{via ?? "Chưa xác định"}</span>
          {middleware?.source === "usb_embedded" && <span className="text-xs text-muted">Nạp trong tiến trình riêng, tách khỏi ứng dụng</span>}
          {assessment?.fallbackUsed && !middleware?.source && <span className="text-xs text-muted">Chưa đọc trực tiếp được nên dùng phần mềm của hãng</span>}
        </Fact>
      </dl>
      {pin && (
        <div className="px-4 py-3">
          <Alert status={pin.tone === "fail" ? "danger" : "warning"}>
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Title>{pin.text}</Alert.Title>
              <Alert.Description>{pin.help}</Alert.Description>
            </Alert.Content>
          </Alert>
        </div>
      )}
      {device && device.certificates.length > 0 && (
        <ul aria-label={`Chứng thư trên ${entry.name}`} className="divide-y divide-separator">
          {device.certificates.map((c) => {
            const st = validity(c);
            return (
              <li key={c.id} className="flex items-center gap-3 px-4 py-2.5">
                <BrandMark brand={caBrand(c)} fallback={BadgeCheck} size="sm" />
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-sm">{certName(c)}</span>
                  <span className="block truncate text-xs text-muted">
                    {[c.issuerName, `đến ${formatDate(c.validTo)}`, c.source === "store" && "Có trong kho Windows"].filter(Boolean).join(" · ")}
                  </span>
                </span>
                <StatusChip tone={st.tone}>{st.text}</StatusChip>
              </li>
            );
          })}
        </ul>
      )}
      {!device && middleware?.readerless && middleware.certificates.length > 0 && (
        <ul aria-label={`Chứng thư trên ${entry.name}`} className="divide-y divide-separator">
          {middleware.certificates.map((c) => (
            <li key={c.fingerprintSha256} className="flex items-center gap-3 px-4 py-2.5">
              <BadgeCheck className="size-5 shrink-0 text-muted" aria-hidden />
              <span className="min-w-0 flex-1">
                <span className="block truncate text-sm">{c.subject.match(/CN=([^,]+)/)?.[1] ?? c.subject}</span>
                <span className="block truncate text-xs text-muted">Số sê-ri {c.serial}</span>
              </span>
            </li>
          ))}
        </ul>
      )}
      {middleware?.setup && middleware.setup.packages.length > 0 && (
        <div className="border-t border-separator">
          <h4 className="px-4 pt-3 text-xs font-medium text-muted">Gói cài đặt trên ổ {middleware.setup.drive.replace(/\\$/, "")}</h4>
          <SetupPackageList setup={middleware.setup} />
        </div>
      )}
      {middleware?.readerless && middleware.connected && (
        <p className="bg-surface-secondary px-4 py-3 text-xs text-muted">
          Token này không có đầu đọc thẻ: DigiCore đọc chứng thư bằng bộ cài trên ổ CD của chính token, không cần cài đặt vào máy. Ký bằng token này chưa được bật.
        </p>
      )}
      {!ready && !scanning && !(middleware?.readerless && middleware.connected) && (
        <div className="flex flex-wrap items-center gap-3 bg-surface-secondary px-4 py-3 text-sm">
          <span className="min-w-0 flex-1 basis-80 text-muted">
            {device
              ? "Token đã đọc được nhưng chưa có chứng thư dùng được để ký."
              : middleware?.readerless && middleware.setup?.packages.length
                ? "Token có gói cài đặt trên ổ CD, nhưng DigiCore chưa có bộ kết nối đã xác minh cho gói này nên chưa đọc được chứng thư. Gói cài đặt không được chạy tự động."
                : "Token đã cắm nhưng chưa đọc được chứng thư. Điều này chưa có nghĩa máy thiếu phần mềm của hãng: thử rút ra cắm lại, rồi bấm Tìm lại."}
          </span>
          <Button size="sm" variant="secondary" onPress={onRescan}>
            <RefreshCw className="size-4" />
            Tìm lại
          </Button>
          <Button size="sm" variant="ghost" onPress={() => setRoute("diagnostics")}>
            <Stethoscope className="size-4" />
            Chẩn đoán chi tiết
          </Button>
        </div>
      )}
    </Panel>
  );
}

function DevicesTab({ onRescan }: { onRescan: () => void }) {
  const { entries, scanning, usbReady } = useDevices();
  const setRoute = useApp((s) => s.setRoute);
  if (!usbReady) return <LoadingState>Đang kiểm tra USB token…</LoadingState>;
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
        <DeviceCard key={e.key} entry={e} scanning={scanning} onRescan={onRescan} />
      ))}
      <p className="text-xs text-muted">
        Cần thông tin kỹ thuật (PKCS#11, PC/SC, middleware, SHA-256)?{" "}
        <button type="button" className="font-medium text-accent-text hover:underline focus-visible:underline" onClick={() => setRoute("diagnostics")}>
          Mở Chẩn đoán thiết bị
        </button>
      </p>
    </div>
  );
}

/* ---------------------------------------------------------------- CA catalogue */

const supportOrder: Support[] = ["verified", "driver", "none"];
const supportTone = { verified: "ok", driver: "neutral", none: "neutral" } as const;
const supportHint: Record<Support, string> = {
  verified: "Đã đọc chứng thư trên USB token thật trên Windows. Ký bằng PIN trên token thật vẫn đang được kiểm chứng.",
  driver: "Đã có bộ kết nối của CA nhưng chưa thử trên USB token thật.",
  none: "Chưa có bộ kết nối USB của CA này. Chưa thử, không có nghĩa là không dùng được.",
};
const supportOf = (b: Brand) => b.support ?? "none";

function CaCard({ brand, inUse }: { brand: Brand; inUse: boolean }) {
  const s = supportOf(brand);
  const src = logo(brand.key);
  return (
    <li title={supportHint[s]} className="flex flex-col overflow-hidden rounded-xl border border-border bg-surface">
      {/* Logos are published on white, so the frame stays white in dark mode too. */}
      <div className="grid h-16 place-items-center bg-white px-5">
        {src ? <img src={src} alt="" draggable={false} className="max-h-10 max-w-full object-contain" /> : <BrandMark brand={brand} fallback={BadgeCheck} size="lg" />}
      </div>
      <div className="flex flex-col gap-1 border-t border-separator px-3 py-2.5">
        <span className="truncate text-sm font-medium">{brand.name}</span>
        <span className="flex flex-wrap items-center gap-1.5">
          <StatusChip tone={supportTone[s]} icon={s === "verified" ? <Check className="size-3" /> : undefined}>
            {supportLabel[s]}
          </StatusChip>
          {inUse && <StatusChip tone="info">Có trên máy này</StatusChip>}
        </span>
      </div>
    </li>
  );
}

function CaTab({ inUse }: { inUse: Set<string> }) {
  const [filter, setFilter] = useState<Support | "all" | "local">("all");
  const [query, setQuery] = useState("");
  const count = (s: Support) => caBrands.filter((b) => supportOf(b) === s).length;
  const q = normalize(query.trim());
  const list = supportOrder
    .flatMap((s) => caBrands.filter((b) => supportOf(b) === s))
    .filter((b) => (filter === "all" ? true : filter === "local" ? inUse.has(b.key) : supportOf(b) === filter))
    .filter((b) => !q || normalize(`${b.name} ${b.key}`).includes(q));
  return (
    <div className="flex flex-col gap-3">
      <p className="text-sm text-muted">{caBrands.length} nhà cung cấp chữ ký số công cộng được NEAC cấp phép và mức DigiCore đã kiểm chứng với USB token của từng nhà cung cấp.</p>
      <div className="flex flex-wrap items-center gap-3">
        <SearchInput label="Tìm nhà cung cấp" value={query} onChange={setQuery} placeholder="Tìm nhà cung cấp…" className="min-w-48 flex-1" />
        <Segmented
          label="Lọc theo mức kiểm chứng"
          value={filter}
          onChange={setFilter}
          items={[
            { id: "all", label: `Tất cả ${caBrands.length}` },
            { id: "local", label: `Có trên máy ${inUse.size}` },
            ...supportOrder.map((s) => ({ id: s, label: `${supportLabel[s]} ${count(s)}` })),
          ]}
        />
      </div>
      {list.length ? (
        <ul className="grid grid-cols-[repeat(auto-fill,minmax(11rem,1fr))] gap-3">
          {list.map((b) => (
            <CaCard key={b.key} brand={b} inUse={inUse.has(b.key)} />
          ))}
        </ul>
      ) : (
        <EmptyState icon={SearchX} title="Không có nhà cung cấp khớp" />
      )}
      <dl className="grid grid-cols-3 gap-4 rounded-xl bg-surface-secondary p-4 text-xs max-[1100px]:grid-cols-1">
        {supportOrder.map((s) => (
          <div key={s}>
            <dt className="font-semibold text-foreground">{supportLabel[s]}</dt>
            <dd className="mt-0.5 text-muted">{supportHint[s]}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

/* ---------------------------------------------------------------- page */

export function CertificatesView() {
  const certs = useCertificates();
  const { entries, scanning } = useDevices();
  const qc = useQueryClient();
  const [tab, setTab] = useState<"certs" | "devices" | "ca">("certs");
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
    qc.invalidateQueries({ queryKey: keys.middleware });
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

  const inUse = new Set([...list, ...entries.flatMap((e) => e.device?.certificates ?? [])].map((c) => caBrand(c)?.key ?? "").filter(Boolean));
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
          <Button variant="secondary" size="sm" isDisabled={certs.rescan.isPending} onPress={rescan}>
            {certs.rescan.isPending ? <Spinner size="sm" color="current" /> : <RefreshCw className="size-4" />}
            {certs.rescan.isPending ? "Đang tìm…" : "Tìm lại"}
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
            <Tabs.Tab id="ca">
              Nhà cung cấp CA
              <Tabs.Indicator />
            </Tabs.Tab>
          </Tabs.List>
        </Tabs.ListContainer>
        <Tabs.Panel id="certs" className="pt-5">
          <CertificatesTab onImport={openImport} />
        </Tabs.Panel>
        <Tabs.Panel id="devices" className="pt-5">
          <DevicesTab onRescan={rescan} />
        </Tabs.Panel>
        <Tabs.Panel id="ca" className="pt-5">
          <CaTab inUse={inUse} />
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
