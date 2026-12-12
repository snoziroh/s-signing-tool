import { Button, cn, Spinner, Tabs } from "@heroui/react";
import { useQueryClient } from "@tanstack/react-query";
import { BadgeCheck, Check, Copy, FileKey, Lock, PenLine, RefreshCw, SearchX, Trash2, Usb } from "lucide-react";
import { useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import type { Certificate, TokenRef } from "../../ipc/api";
import { caBrand, tokenBrand } from "../../lib/brands";
import { deviceStages, deviceSummary, tokenProgress, type DeviceEntry } from "../../lib/devices";
import { useDevices } from "../../lib/useDevices";
import { keys, useCertificates, useForgetCertificate, useRescanMiddleware } from "../../queries";
import { useScan } from "../../lib/scan";
import { useApp } from "../../stores/app";
import { BrandMark } from "../BrandMark";
import { certName, daysLeft, formatDate, formatDateTime, pinNote, sourceLabel, tokenName, validity } from "../CertCard";
import { Page } from "../Page";
import { toast } from "../Toasts";
import { normalize, SearchInput } from "../ui/Fields";
import { IconButton } from "../ui/IconButton";
import { Panel } from "../ui/Section";
import { Stages } from "../ui/Stages";
import { EmptyState, LoadingState } from "../ui/States";
import { StatusChip } from "../ui/StatusChip";

function copy(text: string, what: string) {
  navigator.clipboard.writeText(text).then(
    () => toast.ok(`Đã sao chép ${what}`),
    (e) => toast.error("Không sao chép được", e),
  );
}

/** One certificate in either tab: where it sits, and when it was last seen when it is not plugged in. */
interface Entry {
  key: string;
  cert: Certificate;
  token?: TokenRef | null;
  lastSeen?: string;
}

/* ---------------------------------------------------------------- certificate list + inspector */

const cols = "grid-cols-[minmax(0,1fr)_8.5rem_6.5rem_7.5rem] max-[1180px]:grid-cols-[minmax(0,1fr)_6.5rem_7.5rem]";

function CertRow({ entry, selected, inUse, onSelect }: { entry: Entry; selected: boolean; inUse: boolean; onSelect: () => void }) {
  const { cert } = entry;
  const st = validity(cert);
  const days = daysLeft(cert.validTo);
  const where = cert.source === "file" ? sourceLabel.file : tokenName(entry.token) || sourceLabel[cert.source];
  return (
    <div
      role="option"
      aria-selected={selected}
      tabIndex={selected ? 0 : -1}
      data-cert={entry.key}
      onClick={onSelect}
      onFocus={onSelect}
      className={cn(
        "grid cursor-pointer items-center gap-3 px-4 py-2.5 outline-none transition-colors focus-visible:ring-2 focus-visible:ring-focus focus-visible:ring-inset",
        cols,
        selected ? "bg-row-selected" : "hover:bg-row-hover",
      )}
    >
      <span className="min-w-0">
        <span className="flex min-w-0 flex-wrap items-center gap-1.5">
          <span className="min-w-0 flex-1 truncate text-sm font-medium" title={certName(cert)}>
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
          {cert.source === "file" ? <FileKey className="size-3" /> : <Usb className="size-3" />}
          <span className="truncate">{[where, cert.fields.taxCode && `MST ${cert.fields.taxCode}`].filter(Boolean).join(" · ")}</span>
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

function CertInspector({ entry, action, note }: { entry: Entry; action: ReactNode; note: string }) {
  const { cert, token } = entry;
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
    ["USB token", token && tokenDetail(token)],
    ["Số sê-ri token", token?.serial],
    ["Thấy lần cuối", entry.lastSeen && formatDateTime(entry.lastSeen)],
    ["Nguồn", sourceLabel[cert.source]],
    ["Khi ký", pinNote(cert)],
  ];
  return (
    <aside aria-label="Chi tiết chứng thư" className="flex min-w-0 flex-col rounded-xl border border-border bg-surface">
      <div className="flex flex-col gap-3 border-b border-separator p-4 max-[900px]:flex-row max-[900px]:items-center max-[900px]:justify-between">
        <div className="flex min-w-0 flex-1 items-start gap-3">
          <BrandMark brand={caBrand(cert)} fallback={BadgeCheck} size="lg" />
          <div className="min-w-0 flex-1">
            <h3 className="text-sm leading-5 font-semibold break-words">{certName(cert)}</h3>
            <div className="mt-1 flex flex-wrap items-center gap-1.5">
              <StatusChip tone={st.tone}>{st.text}</StatusChip>
            </div>
          </div>
        </div>
        {action}
      </div>
      <dl className="grid grid-cols-1 gap-3 p-4 text-sm max-[900px]:grid-cols-2 max-[500px]:grid-cols-1">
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
      <p className="mt-auto border-t border-separator px-4 py-3 text-xs text-muted">{note}</p>
    </aside>
  );
}

/** "CA2 NEXTWAVES · SecureMetric ST3Ace": the label, then the maker and model when they add something. */
function tokenDetail(token: TokenRef) {
  const device = [token.manufacturer, token.model].filter(Boolean).join(" ");
  return [tokenName(token), device].filter((part, i, all) => part && all.indexOf(part) === i).join(" · ");
}

const validityNote = "Trạng thái chỉ dựa trên ngày hiệu lực. Chưa kiểm tra chuỗi CA tin cậy và thu hồi (OCSP/CRL).";

/** Searchable list with the selected certificate's details beside it; both tabs use it. */
function CertBrowser({
  entries,
  renderAction,
  note,
  signingKey,
  emptyFilter,
}: {
  entries: Entry[];
  renderAction: (entry: Entry) => ReactNode;
  note: string;
  signingKey?: string;
  emptyFilter: string;
}) {
  const [query, setQuery] = useState("");
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const list = useMemo(() => {
    const q = normalize(query.trim());
    if (!q) return entries;
    return entries.filter(({ cert, token }) =>
      normalize(
        [certName(cert), cert.fields.taxCode, cert.fields.organization, cert.fields.email, cert.issuerName, cert.issuer, cert.id, token?.label, token?.model, token?.serial].join(" "),
      ).includes(q),
    );
  }, [entries, query]);
  const selected = list.find((e) => e.key === selectedKey) ?? list[0];

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const i = list.findIndex((c) => c.key === selected?.key);
    const next = e.key === "ArrowDown" ? i + 1 : e.key === "ArrowUp" ? i - 1 : e.key === "Home" ? 0 : e.key === "End" ? list.length - 1 : null;
    if (next === null || !list.length) return;
    e.preventDefault();
    const c = list[Math.max(0, Math.min(list.length - 1, next))];
    setSelectedKey(c.key);
    listRef.current?.querySelector<HTMLElement>(`[data-cert="${c.key}"]`)?.focus();
  };

  return (
    <div className="flex flex-col gap-3">
      <SearchInput label="Tìm chứng thư" value={query} onChange={setQuery} placeholder="Tìm theo tên, MST, nhà cung cấp, số sê-ri…" className="min-w-56" />
      <div className="grid grid-cols-[minmax(0,1fr)_300px] items-start gap-4 max-[1100px]:grid-cols-[minmax(0,1fr)_260px] max-[900px]:grid-cols-1">
        <Panel>
          <div className={cn("grid gap-3 bg-surface-secondary px-4 py-2 text-xs font-medium text-muted", cols)} aria-hidden="true">
            <span>Chủ thể</span>
            <span className="max-[1180px]:hidden">Nhà cung cấp</span>
            <span>Hết hạn</span>
            <span>Trạng thái</span>
          </div>
          <div ref={listRef} role="listbox" aria-label="Danh sách chứng thư" onKeyDown={onKeyDown} className="divide-y divide-separator">
            {list.map((entry) => (
              <CertRow key={entry.key} entry={entry} selected={entry.key === selected?.key} inUse={entry.key === signingKey} onSelect={() => setSelectedKey(entry.key)} />
            ))}
          </div>
          {!list.length && (
            <EmptyState icon={SearchX} title="Không có chứng thư khớp">
              {emptyFilter}
            </EmptyState>
          )}
        </Panel>
        {selected && <CertInspector entry={selected} action={renderAction(selected)} note={note} />}
      </div>
    </div>
  );
}

/* ---------------------------------------------------------------- USB tokens */

/** One plugged token whose certificates are not all readable yet, shown as the steps it goes through. */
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

/* ---------------------------------------------------------------- tabs */

function AvailableTab() {
  const certs = useCertificates();
  const { entries: devices, scanning, usbReady, middleware } = useDevices();
  const certId = useApp((s) => s.certId);
  const setCert = useApp((s) => s.setCert);
  const all = certs.data?.certificates ?? [];
  const signingId = all.some((c) => c.id === certId) ? certId : all[0]?.id;
  const entries = useMemo<Entry[]>(() => all.map((cert) => ({ key: cert.id, cert, token: cert.token })), [all]);
  // Plugged tokens that are not fully read yet: show how far each one got, so a slow or failed token is not silent.
  const pending = devices.filter((d) => deviceSummary(deviceStages(d, scanning)).tone !== "ok");
  const readError = middleware.isError && !middleware.data;

  if (certs.isLoading || !usbReady) {
    return (
      <Panel>
        <LoadingState>Đang đọc USB token…</LoadingState>
      </Panel>
    );
  }
  return (
    <div className="flex flex-col gap-4">
      {readError && (
        <Panel>
          <div className="p-4 text-sm text-danger">Không kiểm tra được bộ kết nối USB: {String(middleware.error)}. Hãy bấm Tìm lại.</div>
        </Panel>
      )}
      {pending.map((d) => (
        <DeviceCard key={d.key} entry={d} scanning={scanning} />
      ))}
      {entries.length ? (
        <CertBrowser
          entries={entries}
          signingKey={signingId ?? undefined}
          note={validityNote}
          emptyFilter="Thử bỏ từ khóa tìm kiếm."
          renderAction={({ cert }) => {
            const inUse = cert.id === signingId;
            return (
              <Button
                size="sm"
                variant={inUse ? "secondary" : "primary"}
                isDisabled={inUse}
                onPress={() => {
                  setCert(cert.id);
                  toast.ok("Đã chọn chứng thư để ký", certName(cert));
                }}
              >
                {inUse ? <Check className="size-4" /> : <PenLine className="size-4" />}
                {inUse ? "Đang dùng để ký" : "Dùng để ký"}
              </Button>
            );
          }}
        />
      ) : (
        !pending.length && (
          <Panel>
            <EmptyState icon={Usb} title={devices.length ? "Chưa đọc được CTS nào" : "Chưa cắm USB token"}>
              Cắm USB token chữ ký số vào máy. DigiCore tự nhận token và đọc các CTS trên đó; không cần nhập PIN ở bước này.
              CTS đã đọc trước đây nằm ở tab “CTS đã đọc”.
            </EmptyState>
          </Panel>
        )
      )}
    </div>
  );
}

function ReadTab() {
  const certs = useCertificates();
  const forget = useForgetCertificate();
  const scanning = useScan((s) => s.scanning);
  const saved = certs.data?.saved ?? [];
  const entries = useMemo<Entry[]>(() => saved.map((s) => ({ key: s.key, cert: s.certificate, token: s.token, lastSeen: s.lastSeen })), [saved]);
  // Until the first scan finishes, a certificate on a token that is plugged in would still look "read".
  if (certs.isLoading || (!certs.data?.scanned && scanning)) {
    return (
      <Panel>
        <LoadingState>Đang đọc USB token…</LoadingState>
      </Panel>
    );
  }
  if (!entries.length) {
    return (
      <Panel>
        <EmptyState icon={BadgeCheck} title="Chưa có CTS đã đọc">
          Mỗi CTS đọc được từ USB token được lưu lại ở đây. Khi token được rút ra, CTS nằm ở tab này; cắm token lại thì CTS chuyển về tab “CTS khả dụng”.
        </EmptyState>
      </Panel>
    );
  }
  return (
    <CertBrowser
      entries={entries}
      note="USB token chứa CTS này đang không cắm nên chưa ký được. Cắm token lại, CTS sẽ tự chuyển sang tab “CTS khả dụng”."
      emptyFilter="Thử bỏ từ khóa tìm kiếm."
      renderAction={(entry) => (
        <Button
          size="sm"
          variant="secondary"
          isDisabled={forget.isPending}
          onPress={() =>
            forget.mutate(entry.key, {
              onSuccess: () => toast.ok("Đã xóa khỏi danh sách CTS đã đọc", certName(entry.cert)),
              onError: (e) => toast.error("Không xóa được", String(e)),
            })
          }
        >
          <Trash2 className="size-4" />
          Xóa khỏi danh sách
        </Button>
      )}
    />
  );
}

/* ---------------------------------------------------------------- page */

type TabId = "available" | "read";

export function CertificatesView() {
  const certs = useCertificates();
  const middleware = useRescanMiddleware();
  const { entries, scanning } = useDevices();
  const qc = useQueryClient();
  const [tab, setTab] = useState<TabId>("available");
  const available = certs.data?.certificates.length ?? 0;
  const saved = certs.data?.saved.length ?? 0;
  const firstScanPending = certs.isLoading || (!certs.data?.scanned && scanning);
  const notReady = entries.filter((e) => deviceSummary(deviceStages(e, scanning)).tone !== "ok").length;

  const rescan = () => {
    certs.rescan.mutate();
    qc.invalidateQueries({ queryKey: keys.providers });
    middleware.mutate();
  };

  const subtitle = [
    certs.isLoading ? "Đang đọc chứng thư…" : `${available} CTS khả dụng · ${firstScanPending ? "…" : saved} CTS đã đọc`,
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
        <Button variant="secondary" size="sm" isDisabled={certs.rescan.isPending || middleware.isPending} onPress={rescan}>
            {certs.rescan.isPending || middleware.isPending ? <Spinner size="sm" color="current" /> : <RefreshCw className="size-4" />}
            {certs.rescan.isPending || middleware.isPending ? "Đang tìm…" : "Tìm lại"}
        </Button>
      }
    >
      <Tabs variant="secondary" selectedKey={tab} onSelectionChange={(k) => setTab(k as TabId)}>
        <Tabs.ListContainer>
          <Tabs.List aria-label="Chứng thư số">
            <Tabs.Tab id="available">
              CTS khả dụng
              <span className={cn("ml-1.5 text-xs tabular-nums", notReady && !scanning ? "text-warning" : "text-muted")}>{available}</span>
              <Tabs.Indicator />
            </Tabs.Tab>
            <Tabs.Tab id="read">
              CTS đã đọc
              <span className="ml-1.5 text-xs text-muted tabular-nums">{firstScanPending ? "…" : saved}</span>
              <Tabs.Indicator />
            </Tabs.Tab>
          </Tabs.List>
        </Tabs.ListContainer>
        <Tabs.Panel id="available" className="pt-5">
          <AvailableTab />
        </Tabs.Panel>
        <Tabs.Panel id="read" className="pt-5">
          <ReadTab />
        </Tabs.Panel>
      </Tabs>
    </Page>
  );
}
