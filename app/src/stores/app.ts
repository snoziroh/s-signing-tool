import { create } from "zustand";
import { persist } from "zustand/middleware";

export type WorkspaceRoute = "home" | "sign" | "verify";
export type Route = WorkspaceRoute | "certificates" | "history" | "services" | "settings";
/** "system" follows the OS. */
export type Theme = "system" | "light" | "dark";

/** Where the stamp goes: page (1-based) and top-left corner as page fractions. */
export interface Placement {
  page: number;
  x: number;
  y: number;
}

interface AppState {
  route: Route;
  /** Auxiliary tools open above this workspace without discarding the document. */
  workspaceRoute: WorkspaceRoute;
  theme: Theme;
  file: string | null;
  recent: string[];
  zoom: number;
  placement: Placement | null;
  certId: string | null;
  mode: number;
  note: string;
  /** null follows the default template from preferences. */
  templateIndex: number | null;
  output: string;
  paletteOpen: boolean;
  /** Sidebar collapsed to the icon rail by the user (narrow windows always use the rail). */
  sidebarCollapsed: boolean;
  setRoute: (route: Route) => void;
  setTheme: (theme: Theme) => void;
  openFile: (path: string | null) => void;
  setZoom: (zoom: number) => void;
  setPlacement: (placement: Placement | null) => void;
  setCert: (id: string | null) => void;
  setMode: (mode: number) => void;
  setNote: (note: string) => void;
  setTemplateIndex: (index: number | null) => void;
  setOutput: (output: string) => void;
  setPaletteOpen: (open: boolean) => void;
  setSidebarCollapsed: (collapsed: boolean) => void;
}

export const useApp = create<AppState>()(
  persist(
    (set) => ({
      route: "home",
      workspaceRoute: "home",
      theme: "system",
      file: null,
      recent: [],
      zoom: 1,
      placement: null,
      certId: null,
      mode: 0,
      note: "",
      templateIndex: null,
      output: "",
      paletteOpen: false,
      sidebarCollapsed: false,
      setRoute: (route) => set((s) => ({
        route,
        workspaceRoute: route === "home" || route === "sign" || route === "verify" ? route : s.workspaceRoute,
      })),
      setTheme: (theme) => set({ theme }),
      openFile: (file) =>
        set((s) => ({
          file,
          placement: null,
          route: file ? "sign" : "home",
          workspaceRoute: file ? "sign" : "home",
          recent: file ? [file, ...s.recent.filter((r) => r !== file)].slice(0, 6) : s.recent,
        })),
      setZoom: (zoom) => set({ zoom: Math.min(3, Math.max(0.4, Math.round(zoom * 100) / 100)) }),
      setPlacement: (placement) => set({ placement }),
      setCert: (certId) => set({ certId }),
      setMode: (mode) => set({ mode }),
      setNote: (note) => set({ note }),
      setTemplateIndex: (templateIndex) => set({ templateIndex }),
      setOutput: (output) => set({ output }),
      setPaletteOpen: (paletteOpen) => set({ paletteOpen }),
      setSidebarCollapsed: (sidebarCollapsed) => set({ sidebarCollapsed }),
    }),
    {
      name: "digicore-signing-tool-ui",
      version: 4,
      // Only preferences survive restarts; the open document does not.
      partialize: (s) => ({
        theme: s.theme,
        recent: s.recent,
        zoom: s.zoom,
        mode: s.mode,
        certId: s.certId,
        sidebarCollapsed: s.sidebarCollapsed,
      }),
      // Version 2 stored Carbon theme names (white, g10, g90, g100); version 4 only adds keys.
      migrate: (state, version) => {
        const s = (state ?? {}) as { theme?: string };
        if (version >= 3) return s as AppState;
        const theme: Theme =
          version < 2 ? "system" : s.theme === "g90" || s.theme === "g100" ? "dark" : s.theme === "white" || s.theme === "g10" ? "light" : "system";
        return { ...s, theme } as AppState;
      },
    },
  ),
);

export function fileName(path: string) {
  return path.split(/[\\/]/).pop() ?? path;
}

export function resolvedTheme(theme: Theme): Exclude<Theme, "system"> {
  if (theme !== "system") return theme;
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

