import { Button, cn, Tabs } from "@heroui/react";
import { ChevronRight, Copy, History, RefreshCw, SearchX, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import type { ActivityEntry } from "../../ipc/api";
import { useActivity, useClearActivity } from "../../queries";
import { fileName } from "../../stores/app";
import { Page } from "../Page";
import { ServiceLogo, serviceBrands } from "../ServiceBrand";
import { toast } from "../Toasts";
import { Dialog } from "../ui/Dialog";
import { normalize, SearchInput } from "../ui/Fields";
import { IconButton } from "../ui/IconButton";
import { Panel } from "../ui/Section";
import { Segmented } from "../ui/Segmented";
import { EmptyState, ErrorState, LoadingState } from "../ui/States";
import { StatusChip } from "../ui/StatusChip";

/** Where the entry came from: the app itself, or a caller of ESIGN / CTSIGN. */
function Source({ channel }: { channel: ActivityEntry["channel"] }) {
  const name = channel === "app" ? "Ứng dụng" : serviceBrands[channel].name;
  return (
    <span className="flex min-w-0 items-center gap-2" title={channel === "app" ? "Ký trong DigiCore Signing Tool" : `Lệnh gọi tới ${name}`}>
      {channel === "app" ? (
        <img src="/logo.svg" alt="" className="h-3 w-6 shrink-0" draggable={false} />
      ) : (
        <ServiceLogo service={channel} className="size-4 shrink-0 object-contain" />
      )}
      <span className="truncate text-sm">{name}</span>
    </span>
  );
}

function formatTime(iso: string) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${pad(d.getDate())}/${pad(d.getMonth() + 1)}/${d.getFullYear()} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

const duration = (ms: number) => (ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${ms} ms`);

function copy(text: string, what: string) {
  navigator.clipboard.writeText(text).then(
    () => toast.ok(`Đã sao chép ${what}`),
    (e) => toast.error("Không sao chép được", e),
  );
}

function Details({ e }: { e: ActivityEntry }) {
  const rows: [string, string, boolean?][] = [
    ["Thời gian", formatTime(e.time)],
    ["Thao tác", e.action, e.channel !== "app"],
    ["Nguồn gọi", e.client || (e.channel === "app" ? "Ứng dụng DigiCore Signing Tool" : "")],
    ["Tài liệu / yêu cầu", e.target],
    ["Người ký", e.signer],
    ["Số sê-ri chứng thư", e.certificate, true],
    ["Mã trạng thái", e.status, true],
    ["Kết quả", e.message],
    ["Thời lượng", duration(e.durationMs)],
  ];
  return (
    <dl className="grid grid-cols-2 gap-x-8 gap-y-3 px-4 py-4 max-[1100px]:grid-cols-1">
      {rows
        .filter(([, v]) => v)
        .map(([k, v, mono]) => (
          <div key={k} className="min-w-0">
            <dt className="text-xs text-muted">{k}</dt>
            <dd className="flex items-start gap-1">
              <span className={cn("selectable min-w-0 text-sm break-all", mono && "font-mono text-xs leading-5")}>{v}</span>
              <IconButton label={`Sao chép ${k.toLowerCase()}`} className="-mt-1 size-7 min-w-7 shrink-0" onPress={() => copy(v, k.toLowerCase())}>
                <Copy className="size-3.5" />
              </IconButton>
            </dd>
          </div>
        ))}
    </dl>
  );
}

const grid = "grid-cols-[1.25rem_9.5rem_8.5rem_minmax(0,1fr)_6.5rem] max-[1100px]:grid-cols-[1.25rem_8rem_minmax(0,1fr)_6.5rem]";

function Row({ e, open, onToggle }: { e: ActivityEntry; open: boolean; onToggle: () => void }) {
  const title = e.channel === "app" || e.target.includes("\\") || e.target.includes("/") ? fileName(e.target) : e.target;
  const meta = [e.client, e.signer, e.certificate && `sê-ri …${e.certificate.slice(-8)}`, duration(e.durationMs)].filter(Boolean);
  return (
    <li className={cn(open && "bg-surface-secondary")}>
      <button
        type="button"
        aria-expanded={open}
        onClick={onToggle}
        className={cn(
          "grid w-full cursor-pointer items-center gap-3 px-4 py-2.5 text-left outline-none transition-colors hover:bg-row-hover focus-visible:ring-2 focus-visible:ring-focus focus-visible:ring-inset",
          grid,
        )}
      >
        <ChevronRight className={cn("size-4 text-muted transition-transform duration-150", open && "rotate-90")} />
        <time dateTime={e.time} className="text-xs text-muted tabular-nums">
          {formatTime(e.time)}
        </time>
        <span className="max-[1100px]:hidden">
          <Source channel={e.channel} />
        </span>
        <span className="min-w-0">
          <span className="block truncate text-sm font-medium">
            {e.action}
            {title && <span className="font-normal text-muted"> · {title}</span>}
          </span>
          <span className="block truncate text-xs text-muted">{meta.join(" · ")}</span>
        </span>
        <span title={e.message}>
          <StatusChip tone={e.ok ? "ok" : "fail"}>{e.ok ? "Thành công" : "Lỗi"}</StatusChip>
        </span>
      </button>
      {open && <Details e={e} />}
    </li>
  );
}

type Tab = "signing" | "calls";
type Outcome = "all" | "ok" | "fail";

export function HistoryView() {
  const activity = useActivity();
  const clear = useClearActivity();
  const [tab, setTab] = useState<Tab>("signing");
  const [outcome, setOutcome] = useState<Outcome>("all");
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState<number | null>(null);
  const [confirm, setConfirm] = useState(false);

  const all = activity.data ?? [];
  const list = useMemo(() => {
    const q = normalize(query.trim());
    return all.filter(
      (e) =>
        (tab === "signing" ? e.signing : e.channel !== "app") &&
        (outcome === "all" || e.ok === (outcome === "ok")) &&
        (!q || normalize([e.action, e.client, e.target, e.signer, e.certificate, e.message, e.status].join(" ")).includes(q)),
    );
  }, [all, tab, outcome, query]);
  const counts = {
    signing: all.filter((e) => e.signing).length,
    calls: all.filter((e) => e.channel !== "app").length,
  };
  const filtered = !!query.trim() || outcome !== "all";

  return (
    <Page
      title="Lịch sử"
      subtitle="Các lần ký và mọi lệnh gọi tới ESIGN (WebSocket) và CTSIGN (API). Không lưu nội dung tài liệu, mã băm hay PIN."
      width="wide"
      actions={
        <>
          <Button variant="secondary" size="sm" isDisabled={activity.isFetching} onPress={() => activity.refetch()}>
            <RefreshCw className={cn("size-4", activity.isFetching && "animate-spin")} />
            Làm mới
          </Button>
          <Button variant="danger-soft" size="sm" isDisabled={!all.length} onPress={() => setConfirm(true)}>
            <Trash2 className="size-4" />
            Xóa lịch sử…
          </Button>
        </>
      }
    >
      <Tabs
        variant="secondary"
        selectedKey={tab}
        onSelectionChange={(k) => {
          setTab(k as Tab);
          setOpen(null);
        }}
      >
        <Tabs.ListContainer>
          <Tabs.List aria-label="Loại lịch sử">
            <Tabs.Tab id="signing">
              Lần ký
              <span className="ml-1.5 text-xs text-muted tabular-nums">{counts.signing}</span>
              <Tabs.Indicator />
            </Tabs.Tab>
            <Tabs.Tab id="calls">
              Lệnh gọi API / WebSocket
              <span className="ml-1.5 text-xs text-muted tabular-nums">{counts.calls}</span>
              <Tabs.Indicator />
            </Tabs.Tab>
          </Tabs.List>
        </Tabs.ListContainer>
      </Tabs>
      <div className="-mt-2 flex flex-wrap items-center gap-3">
        <SearchInput label="Tìm trong lịch sử" value={query} onChange={setQuery} placeholder="Tìm theo tệp, nguồn gọi, sê-ri, lỗi…" className="min-w-56 flex-1" />
        <Segmented
          label="Kết quả"
          value={outcome}
          onChange={setOutcome}
          items={[
            { id: "all", label: "Tất cả" },
            { id: "ok", label: "Thành công" },
            { id: "fail", label: "Lỗi" },
          ]}
        />
      </div>

      <Panel>
        <div aria-hidden="true" className={cn("grid gap-3 bg-surface-secondary px-4 py-2 text-xs font-medium text-muted", grid)}>
          <span />
          <span>Thời gian</span>
          <span className="max-[1100px]:hidden">Nguồn</span>
          <span>Thao tác</span>
          <span>Kết quả</span>
        </div>
        <ul aria-label={tab === "signing" ? "Lịch sử ký" : "Lệnh gọi API và WebSocket"} className="divide-y divide-separator">
          {list.map((e) => (
            <Row key={e.id} e={e} open={open === e.id} onToggle={() => setOpen(open === e.id ? null : e.id)} />
          ))}
        </ul>
        {activity.isLoading && <LoadingState>Đang đọc lịch sử…</LoadingState>}
        {activity.isError && <ErrorState title="Không đọc được lịch sử" detail={activity.error} onRetry={() => activity.refetch()} />}
        {!activity.isLoading && !activity.isError && !list.length && (
          <EmptyState
            icon={filtered ? SearchX : History}
            title={filtered ? "Không có mục nào khớp bộ lọc" : tab === "signing" ? "Chưa có lần ký nào" : "Chưa có lệnh gọi nào"}
            action={
              filtered && (
                <Button
                  size="sm"
                  variant="secondary"
                  onPress={() => {
                    setQuery("");
                    setOutcome("all");
                  }}
                >
                  Bỏ bộ lọc
                </Button>
              )
            }
          >
            {!filtered &&
              (tab === "signing"
                ? "Mỗi lần ký tài liệu hoặc ký theo yêu cầu từ trang web sẽ được ghi ở đây."
                : "Khi trang web gọi tới ESIGN hoặc CTSIGN, lệnh gọi được ghi ở đây, kể cả kết nối bị từ chối.")}
          </EmptyState>
        )}
      </Panel>

      <Dialog
        isOpen={confirm}
        onClose={() => setConfirm(false)}
        title="Xóa toàn bộ lịch sử?"
        footer={
          <>
            <Button variant="tertiary" onPress={() => setConfirm(false)}>
              Hủy
            </Button>
            <Button
              variant="danger"
              isDisabled={clear.isPending}
              onPress={() =>
                clear.mutate(undefined, {
                  onSuccess: () => {
                    setConfirm(false);
                    toast.ok("Đã xóa lịch sử");
                  },
                  onError: (e) => toast.error("Không xóa được", e),
                })
              }
            >
              Xóa {all.length} mục
            </Button>
          </>
        }
      >
        Toàn bộ {all.length} mục lịch sử ký và lệnh gọi API trên máy này sẽ bị xóa và không khôi phục được. Tệp PDF đã ký không bị ảnh hưởng.
      </Dialog>
    </Page>
  );
}
