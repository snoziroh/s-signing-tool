import { useEffect } from "react";
import { useQuery } from "@tanstack/react-query";
import { BrowserSignDialog } from "./components/BrowserSignDialog";
import { CommandPalette } from "./components/CommandPalette";
import { TitleBar } from "./components/shell/TitleBar";
import { UtilityPanel } from "./components/shell/UtilityPanel";
import { Toasts, toast } from "./components/Toasts";
import { AssistantView } from "./components/views/AssistantView";
import { SignView } from "./components/views/SignView";
import { VerifyView } from "./components/views/VerifyView";
import { api, isTauri } from "./ipc/api";
import { useUsbWatcher } from "./lib/usb";
import { resolvedTheme, useApp } from "./stores/app";

function useThemeClass() {
  const theme = useApp((s) => s.theme);
  useEffect(() => {
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const apply = () => {
      const t = resolvedTheme(theme);
      const root = document.documentElement;
      root.classList.toggle("dark", t === "dark");
      root.classList.toggle("light", t === "light");
      root.dataset.theme = t;
    };
    apply();
    media.addEventListener("change", apply);
    return () => media.removeEventListener("change", apply);
  }, [theme]);
}

/** PDFs dropped on the window, or passed on the command line, open for signing. */
function useFileInputs() {
  const openFile = useApp((s) => s.openFile);
  useEffect(() => {
    if (!isTauri()) return;
    api.takeInitialFile().then((f) => f && openFile(f));
    let unlisten: (() => void) | undefined;
    import("@tauri-apps/api/webview").then(({ getCurrentWebview }) =>
      getCurrentWebview()
        .onDragDropEvent((event) => {
          if (event.payload.type !== "drop") return;
          const pdf = event.payload.paths.find((p) => p.toLowerCase().endsWith(".pdf"));
          if (pdf) openFile(pdf);
          else toast.info("Chỉ hỗ trợ tệp PDF");
        })
        .then((fn) => (unlisten = fn)),
    );
    return () => unlisten?.();
  }, [openFile]);
}

const views = {
  home: AssistantView,
  sign: SignView,
  verify: VerifyView,
};

export default function App() {
  useThemeClass();
  useFileInputs();
  useUsbWatcher();
  const workspace = useApp((s) => s.workspaceRoute);
  const info = useQuery({ queryKey: ["app-info"], queryFn: api.appInfo, staleTime: Infinity });
  const View = views[workspace];
  return (
    <div className="flex h-full flex-col bg-background">
      <a
        href="#main"
        className="sr-only z-50 rounded-md bg-accent px-3 py-2 text-sm font-medium text-accent-foreground focus:not-sr-only focus:fixed focus:top-2 focus:left-2"
      >
        Bỏ qua đến nội dung chính
      </a>
      <TitleBar />
      {info.data?.fixtureMode && (
        <div role="status" className="border-y border-warning/30 bg-warning-soft px-4 py-1.5 text-center text-sm font-semibold text-warning-soft-foreground">
          TEST FIXTURES ONLY · Chứng thư tổng hợp · Không đọc token hoặc kho chứng thư cá nhân
        </div>
      )}
      <div className="flex min-h-0 flex-1">
        <main
          id="main"
          tabIndex={-1}
          className="min-w-0 flex-1 overflow-hidden border-t border-border bg-surface outline-none"
        >
          <View />
        </main>
      </div>
      <UtilityPanel />
      <CommandPalette />
      <BrowserSignDialog />
      <Toasts />
    </div>
  );
}
