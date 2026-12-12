import { cn, Dropdown, Label } from "@heroui/react";
import { ArrowLeft, BadgeCheck, Check, FileText, History, House, Minus, Monitor, Moon, MoreHorizontal, Plug, RefreshCw, Search, Settings2, Sun, X } from "lucide-react";
import { useEffect, useState } from "react";
import { Button } from "react-aria-components";
import { isTauri } from "../../ipc/api";
import { useDeveloperMode } from "../../queries";
import { fileName, resolvedTheme, useApp, type Theme } from "../../stores/app";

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

/** The fixed-size tool keeps only minimize and close outside the drag region. */
function WindowControls() {
  if (!isTauri()) return null;
  const win = () => import("@tauri-apps/api/window").then((m) => m.getCurrentWindow());
  const cls =
    "grid h-11 w-[46px] place-items-center text-foreground/80 outline-none transition-colors duration-100 hover:bg-foreground/[0.07] active:bg-foreground/[0.1] focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-focus";
  return (
    <div className="flex self-stretch">
      <button type="button" aria-label="Thu nhỏ" title="Thu nhỏ" className={cls} onClick={() => win().then((w) => w.minimize())}>
        <Minus className="size-4" strokeWidth={1.5} />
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
export function TitleBar() {
  const { route, workspaceRoute, recent, openFile, setPaletteOpen, setRoute } = useApp();
  const developer = useDeveloperMode();
  const chromeButton = "flex h-9 cursor-pointer items-center justify-center gap-2 rounded-lg px-2.5 text-sm text-foreground/85 outline-none transition-colors hover:bg-row-hover focus-visible:ring-2 focus-visible:ring-focus";
  return (
    <header data-tauri-drag-region className="flex h-16 shrink-0 items-center gap-2 bg-surface pl-4">
      {workspaceRoute !== "home" && <Button aria-label="Về Trợ lý ký số" className={chromeButton} onPress={() => setRoute("home")}><ArrowLeft className="size-4" /></Button>}
      <div data-tauri-drag-region className="flex shrink-0 items-center">
        <button
          type="button"
          onClick={() => setRoute("home")}
          className="flex cursor-pointer items-center gap-2 rounded-md outline-none focus-visible:ring-2 focus-visible:ring-focus"
          aria-label="DigiCore Signing Tool, về Trợ lý ký số"
        >
          <img src="/logo.svg" alt="" className="h-6 w-10" draggable={false} />
            <span className="flex flex-col text-left leading-none">
              <span className="text-sm leading-4 font-bold tracking-[-0.01em]">DigiCore</span>
              <span className="text-2xs leading-3 text-muted">Signing Tool</span>
            </span>
        </button>
      </div>
      <div data-tauri-drag-region className="h-full min-w-2 flex-1" />
      <UpdateChip />
      <Button aria-label="Mở chứng thư và USB token" onPress={() => setRoute("certificates")} className={cn(chromeButton, route === "certificates" && "bg-row-selected")}><BadgeCheck className="size-4" /><span className="max-[650px]:hidden">Chứng thư</span></Button>
      <Button aria-label="Cài đặt" onPress={() => setRoute("settings")} className={cn(chromeButton, route === "settings" && "bg-row-selected")}><Settings2 className="size-4" /></Button>
      <ThemeMenu />
      <Dropdown>
        <Dropdown.Trigger aria-label="Thêm công cụ" className={chromeButton}><MoreHorizontal className="size-4" /></Dropdown.Trigger>
        <Dropdown.Popover placement="bottom end" className="min-w-52">
          <Dropdown.Menu aria-label="Công cụ ký số" onAction={(key) => {
            if (key === "commands") setPaletteOpen(true);
            else if (String(key).startsWith("recent:")) openFile(String(key).slice(7));
            else if (key === "home" || key === "history" || key === "services") setRoute(key);
          }}>
            <Dropdown.Item id="home" textValue="Trợ lý ký số"><House className="size-4" /><Label>Trợ lý ký số</Label></Dropdown.Item>
            <Dropdown.Item id="history" textValue="Lịch sử hoạt động"><History className="size-4" /><Label>Lịch sử hoạt động</Label></Dropdown.Item>
            <Dropdown.Item id="commands" textValue="Tìm lệnh Ctrl+K"><Search className="size-4" /><Label>Tìm lệnh</Label><span className="ml-auto text-xs text-muted">Ctrl+K</span></Dropdown.Item>
            {recent.map((path) => <Dropdown.Item key={path} id={`recent:${path}`} textValue={`Mở lại ${fileName(path)}`}><FileText className="size-4" /><Label className="max-w-64 truncate">Mở lại {fileName(path)}</Label></Dropdown.Item>)}
            {developer && <Dropdown.Item id="services" textValue="Dịch vụ kết nối"><Plug className="size-4" /><Label>Dịch vụ kết nối</Label></Dropdown.Item>}
          </Dropdown.Menu>
        </Dropdown.Popover>
      </Dropdown>
      <WindowControls />
      {!isTauri() && <span className="w-1" />}
    </header>
  );
}
