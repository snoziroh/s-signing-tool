import { cn, Dropdown, Kbd, Label, Spinner } from "@heroui/react";
import { Check, Copy, Minus, Monitor, Moon, RefreshCw, Search, Square, Sun, Usb, X } from "lucide-react";
import { useEffect, useState } from "react";
import { Button } from "react-aria-components";
import { isTauri } from "../../ipc/api";
import { useScan } from "../../lib/scan";
import { shortName, useUsb } from "../../lib/usb";
import { resolvedTheme, useApp, type Theme } from "../../stores/app";

/**
 * USB token presence, live from the PC/SC watcher. Presence is not readiness: the chip stays
 * neutral and says the token is plugged; certificate state lives on the certificates screen.
 */
function TokenChip() {
  const { readers, ready } = useUsb();
  const reading = useScan((s) => s.scanning);
  const setRoute = useApp((s) => s.setRoute);
  const present = readers.filter((r) => r.present);
  const label = !ready
    ? "Đang kiểm tra USB token…"
    : present.length === 0
      ? "Chưa cắm USB token"
      : reading
        ? "Đang đọc USB token…"
        : present.length === 1
          ? shortName(present[0].name)
          : `${present.length} USB token đã cắm`;
  return (
    <Button
      onPress={() => setRoute("certificates")}
      aria-label={`${label}. Mở Chứng thư số`}
      className={cn(
        "flex h-7 max-w-[16rem] cursor-pointer items-center gap-1.5 rounded-md border border-border bg-surface/70 px-2.5 text-xs text-foreground/85 outline-none transition-colors hover:bg-surface focus-visible:ring-2 focus-visible:ring-focus",
        !present.length && "text-muted",
      )}
    >
      {reading && present.length ? (
        <Spinner size="sm" color="current" className="size-3.5" />
      ) : (
        <Usb className={cn("size-3.5 shrink-0", present.length ? "text-accent-text" : "text-muted")} />
      )}
      <span className="truncate">{label}</span>
    </Button>
  );
}

/** Version being installed; src-tauri/src/updater.rs emits "app-update" a few seconds before it restarts. */
function useUpdatingVersion() {
  const [version, setVersion] = useState<string>();
  useEffect(() => {
    if (!isTauri()) return;
    let disposed = false;
    let unlisten: (() => void) | undefined;
    import("@tauri-apps/api/event").then(({ listen }) =>
      listen<{ version: string }>("app-update", (e) => setVersion(e.payload.version)).then((fn) =>
        disposed ? fn() : (unlisten = fn),
      ),
    );
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, []);
  return version;
}

function UpdateChip() {
  const version = useUpdatingVersion();
  if (!version) return null;
  return (
    <span
      role="status"
      title="Ứng dụng sẽ tự khởi động lại sau vài giây"
      className="flex h-7 shrink-0 items-center gap-1.5 rounded-md border border-accent/30 bg-accent-soft px-2.5 text-xs font-medium text-accent-soft-foreground"
    >
      <RefreshCw className="size-3.5 animate-spin" />
      Đang cập nhật v{version} · sẽ khởi động lại
    </span>
  );
}

const themeOptions: { id: Theme; label: string; icon: typeof Sun }[] = [
  { id: "light", label: "Sáng", icon: Sun },
  { id: "dark", label: "Tối", icon: Moon },
  { id: "system", label: "Theo hệ thống", icon: Monitor },
];

function ThemeMenu() {
  const { theme, setTheme } = useApp();
  const Icon = theme === "system" ? Monitor : resolvedTheme(theme) === "dark" ? Moon : Sun;
  return (
    <Dropdown>
      <Dropdown.Trigger
        aria-label={`Giao diện: ${themeOptions.find((o) => o.id === theme)?.label}`}
        className="grid size-8 cursor-pointer place-items-center rounded-md text-muted outline-none transition-colors hover:bg-foreground/[0.06] hover:text-foreground focus-visible:ring-2 focus-visible:ring-focus"
      >
        <Icon className="size-4" />
      </Dropdown.Trigger>
      <Dropdown.Popover placement="bottom end" className="min-w-44">
        <Dropdown.Menu aria-label="Giao diện" onAction={(k) => setTheme(k as Theme)}>
          {themeOptions.map((o) => (
            <Dropdown.Item key={o.id} id={o.id} textValue={o.label}>
              <o.icon className="size-4 text-muted" />
              <Label>{o.label}</Label>
              {theme === o.id && <Check className="ml-auto size-4 text-accent-text" aria-label="Đang dùng" />}
            </Dropdown.Item>
          ))}
        </Dropdown.Menu>
      </Dropdown.Popover>
    </Dropdown>
  );
}

/** Follows the native maximized state so the middle caption button shows Maximize or Restore. */
function useMaximized() {
  const [maximized, setMaximized] = useState(false);
  useEffect(() => {
    if (!isTauri()) return;
    let disposed = false;
    let unlisten: (() => void) | undefined;
    import("@tauri-apps/api/window").then(async ({ getCurrentWindow }) => {
      const w = getCurrentWindow();
      const sync = () => w.isMaximized().then((m) => !disposed && setMaximized(m));
      sync();
      const fn = await w.onResized(sync);
      if (disposed) fn();
      else unlisten = fn;
    });
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, []);
  return maximized;
}

/** Windows 11 caption buttons: 46×44, red close, outside the drag region. */
function WindowControls() {
  const maximized = useMaximized();
  if (!isTauri()) return null;
  const win = () => import("@tauri-apps/api/window").then((m) => m.getCurrentWindow());
  const cls =
    "grid h-11 w-[46px] place-items-center text-foreground/80 outline-none transition-colors duration-100 hover:bg-foreground/[0.07] active:bg-foreground/[0.1] focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-focus";
  const toggle = maximized ? "Khôi phục" : "Phóng to";
  return (
    <div className="flex self-stretch">
      <button type="button" aria-label="Thu nhỏ" title="Thu nhỏ" className={cls} onClick={() => win().then((w) => w.minimize())}>
        <Minus className="size-4" strokeWidth={1.5} />
      </button>
      <button type="button" aria-label={toggle} title={toggle} className={cls} onClick={() => win().then((w) => w.toggleMaximize())}>
        {maximized ? <Copy className="size-3.5 -scale-x-100" strokeWidth={1.5} /> : <Square className="size-3.5" strokeWidth={1.5} />}
      </button>
      <button
        type="button"
        aria-label="Đóng"
        title="Đóng"
        className={cn(cls, "hover:bg-[#c42b1c] hover:text-white active:bg-[#b0281a]")}
        onClick={() => win().then((w) => w.close())}
      >
        <X className="size-4" strokeWidth={1.5} />
      </button>
    </div>
  );
}

/** One title bar: it doubles as the frameless window's drag region (empty areas only). */
export function TitleBar({ rail }: { rail: boolean }) {
  const { setPaletteOpen, setRoute } = useApp();
  return (
    <header data-tauri-drag-region className="flex h-11 shrink-0 items-center gap-3 pl-3">
      <div data-tauri-drag-region className={cn("flex shrink-0 items-center", rail ? "w-9" : "w-[196px] pl-1")}>
        <button
          type="button"
          onClick={() => setRoute("sign")}
          className="flex cursor-pointer items-center gap-2 rounded-md outline-none focus-visible:ring-2 focus-visible:ring-focus"
          aria-label="DigiCore Signing Tool, về Ký tài liệu"
        >
          <img src="/logo.svg" alt="" className={rail ? "h-4 w-8" : "h-[18px] w-9"} draggable={false} />
          {!rail && (
            <span className="flex flex-col text-left leading-none">
              <span className="text-sm leading-4 font-bold tracking-[-0.01em]">DigiCore</span>
              <span className="text-2xs leading-3 text-muted">Signing Tool</span>
            </span>
          )}
        </button>
      </div>
      <Button
        aria-label="Tìm lệnh hoặc chức năng (Ctrl+K)"
        onPress={() => setPaletteOpen(true)}
        className="flex h-8 w-full max-w-[400px] min-w-0 cursor-pointer items-center gap-2 rounded-md border border-border bg-surface/70 px-2.5 text-sm text-muted outline-none transition-colors hover:bg-surface focus-visible:ring-2 focus-visible:ring-focus"
      >
        <Search className="size-4 shrink-0" />
        <span className="truncate">Tìm lệnh hoặc chức năng…</span>
        <Kbd className="ml-auto hidden sm:inline-flex">
          <Kbd.Content>Ctrl+K</Kbd.Content>
        </Kbd>
      </Button>
      <div data-tauri-drag-region className="h-full min-w-4 flex-1" />
      <UpdateChip />
      <TokenChip />
      <ThemeMenu />
      <WindowControls />
      {!isTauri() && <span className="w-1" />}
    </header>
  );
}
