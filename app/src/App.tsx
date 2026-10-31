import { useEffect } from "react";
import { useQuery } from "@tanstack/react-query";
import { BrowserSignDialog } from "./components/BrowserSignDialog";
import { CommandPalette } from "./components/CommandPalette";
import { Sidebar } from "./components/shell/Sidebar";
import { TitleBar } from "./components/shell/TitleBar";
import { useRail } from "./components/shell/useRail";
import { Toasts, toast } from "./components/Toasts";
import { CertificatesView } from "./components/views/CertificatesView";
import { DiagnosticsView } from "./components/views/DiagnosticsView";
import { HistoryView } from "./components/views/HistoryView";
import { ServicesView } from "./components/views/ServicesView";
import { SettingsView } from "./components/views/SettingsView";
import { SignView } from "./components/views/SignView";
import { TestsView } from "./components/views/TestsView";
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
  sign: SignView,
  certificates: CertificatesView,
  verify: VerifyView,
  history: HistoryView,
  services: ServicesView,
  settings: SettingsView,
  diagnostics: DiagnosticsView,
  tests: TestsView,
};

export default function App() {
  useThemeClass();
  useFileInputs();
  useUsbWatcher();
  const route = useApp((s) => s.route);
  const rail = useRail();
  const info = useQuery({ queryKey: ["app-info"], queryFn: api.appInfo, staleTime: Infinity });
  const View = views[route];
  return (
    <div className="flex h-full flex-col bg-background">
      <a
        href="#main"
        className="sr-only z-50 rounded-md bg-accent px-3 py-2 text-sm font-medium text-accent-foreground focus:not-sr-only focus:fixed focus:top-2 focus:left-2"
      >
        Bỏ qua đến nội dung chính
      </a>
      <TitleBar rail={rail} />
      {info.data?.fixtureMode && (
        <div role="status" className="border-y border-warning/30 bg-warning-soft px-4 py-1.5 text-center text-sm font-semibold text-warning-soft-foreground">
          TEST FIXTURES ONLY · Chứng thư tổng hợp · Không đọc token hoặc kho chứng thư cá nhân
        </div>
      )}
      <div className="flex min-h-0 flex-1">
        <Sidebar rail={rail} />
        {/* Windows 11 layering: the work surface sits on the shell, rounded only where it meets it. */}
        <main
          id="main"
          tabIndex={-1}
          className="min-w-0 flex-1 overflow-hidden rounded-tl-xl border-t border-l border-border bg-surface outline-none"
        >
          <View />
        </main>
      </div>
      <CommandPalette />
      <BrowserSignDialog />
      <Toasts />
    </div>
  );
}
