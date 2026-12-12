import { cn, Kbd, Modal } from "@heroui/react";
import { useQueryClient } from "@tanstack/react-query";
import { CornerDownLeft, FolderOpen, Monitor, Moon, RefreshCw, Search, Sun, type LucideIcon } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useApp, type Route } from "../stores/app";
import { api } from "../ipc/api";
import { keys, scanCertificates, useDeveloperMode } from "../queries";
import { allNav } from "./shell/nav";
import { normalize } from "./ui/Fields";
import { pickPdf } from "./views/SignView";

interface Command {
  label: string;
  group: string;
  icon: LucideIcon;
  hint?: string;
  run: () => void;
}

export function CommandPalette() {
  const app = useApp();
  const qc = useQueryClient();
  const devMode = useDeveloperMode();
  const [query, setQuery] = useState("");
  const [index, setIndex] = useState(0);
  const go = (route: Route) => () => {
    if (route === "sign" && !useApp.getState().file) pickPdf().then((p) => p && app.openFile(p));
    else app.setRoute(route);
  };
  const commands: Command[] = useMemo(
    () => [
      { group: "Hành động", label: "Mở tệp PDF để ký", icon: FolderOpen, hint: "Ctrl+O", run: () => pickPdf().then((p) => p && app.openFile(p)) },
      {
        group: "Hành động",
        label: "Tìm lại chứng thư và USB token",
        icon: RefreshCw,
        run: () => {
          scanCertificates(true).then((d) => {
            qc.setQueryData(keys.certs, d);
            qc.invalidateQueries({ queryKey: keys.tokens });
            qc.invalidateQueries({ queryKey: keys.providers });
            api.rescanMiddleware().then((d) => qc.setQueryData(keys.middleware, d));
          });
        },
      },
      ...allNav.filter((n) => !n.devOnly || devMode).map((n) => ({
        group: "Đi tới",
        label: n.label,
        icon: n.icon,
        hint: n.route === "settings" ? "Ctrl+," : n.hint,
        run: go(n.route),
      })),
      { group: "Giao diện", label: "Giao diện sáng", icon: Sun, run: () => app.setTheme("light") },
      { group: "Giao diện", label: "Giao diện tối", icon: Moon, run: () => app.setTheme("dark") },
      { group: "Giao diện", label: "Giao diện theo hệ thống", icon: Monitor, run: () => app.setTheme("system") },
    ],
    [devMode], // eslint-disable-line react-hooks/exhaustive-deps
  );
  const filtered = commands.filter((c) => normalize(`${c.group} ${c.label} ${c.hint ?? ""}`).includes(normalize(query)));

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const mod = e.ctrlKey || e.metaKey;
      if (mod && e.key.toLowerCase() === "k") {
        e.preventDefault();
        app.setPaletteOpen(!useApp.getState().paletteOpen);
      } else if (mod && e.key.toLowerCase() === "o") {
        e.preventDefault();
        pickPdf().then((p) => p && app.openFile(p));
      } else if (mod && e.key === ",") {
        e.preventDefault();
        app.setRoute("settings");
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    setQuery("");
    setIndex(0);
  }, [app.paletteOpen]);

  const run = (c?: Command) => {
    if (!c) return;
    app.setPaletteOpen(false);
    c.run();
  };

  return (
    <>
      <Modal.Backdrop isOpen={app.paletteOpen} onOpenChange={app.setPaletteOpen} className="bg-black/30">
        <Modal.Container placement="top" size="lg" className="pt-[12vh]">
          <Modal.Dialog aria-label="Tìm lệnh" className="gap-0 overflow-hidden p-0 sm:max-w-[560px]">
            <div className="flex items-center gap-2.5 border-b border-separator px-4">
              <Search className="size-4 shrink-0 text-muted" />
              <input
                autoFocus
                role="combobox"
                aria-expanded="true"
                aria-controls="palette-list"
                aria-activedescendant={filtered[index] ? `cmd-${index}` : undefined}
                aria-label="Tìm lệnh"
                placeholder="Gõ lệnh hoặc tìm chức năng…"
                className="h-12 w-full bg-transparent text-sm outline-none placeholder:text-muted"
                value={query}
                onChange={(e) => {
                  setQuery(e.target.value);
                  setIndex(0);
                }}
                onKeyDown={(e) => {
                  if (e.key === "ArrowDown") (e.preventDefault(), setIndex((i) => Math.min(i + 1, filtered.length - 1)));
                  if (e.key === "ArrowUp") (e.preventDefault(), setIndex((i) => Math.max(i - 1, 0)));
                  if (e.key === "Enter") run(filtered[index]);
                }}
              />
            </div>
            <div id="palette-list" role="listbox" aria-label="Lệnh" className="max-h-[22rem] overflow-y-auto p-1.5">
              {filtered.map((c, i) => {
                const Ico = c.icon;
                const first = i === 0 || filtered[i - 1].group !== c.group;
                return (
                  <div key={c.label}>
                    {first && <div className="px-2.5 pt-2 pb-1 text-xs font-medium text-muted">{c.group}</div>}
                    <div
                      id={`cmd-${i}`}
                      role="option"
                      aria-selected={i === index}
                      ref={i === index ? (el) => el?.scrollIntoView({ block: "nearest" }) : undefined}
                      className={cn(
                        "flex h-9 cursor-pointer items-center gap-2.5 rounded-lg px-2.5 text-sm",
                        i === index ? "bg-row-selected text-foreground" : "text-foreground/85",
                      )}
                      onMouseMove={() => setIndex(i)}
                      onClick={() => run(c)}
                    >
                      <Ico className={cn("size-4 shrink-0", i === index ? "text-accent" : "text-muted")} />
                      <span className="truncate">{c.label}</span>
                      {c.hint && <span className="ml-auto shrink-0 pl-3 text-xs text-muted">{c.hint}</span>}
                    </div>
                  </div>
                );
              })}
              {filtered.length === 0 && <div className="px-3 py-8 text-center text-sm text-muted">Không có lệnh phù hợp</div>}
            </div>
            <div className="flex items-center gap-4 border-t border-separator bg-surface-secondary/60 px-4 py-2 text-xs text-muted">
              <span className="flex items-center gap-1.5">
                <Kbd>↑</Kbd>
                <Kbd>↓</Kbd>
                chọn
              </span>
              <span className="flex items-center gap-1.5">
                <Kbd>
                  <CornerDownLeft className="size-3" />
                </Kbd>
                mở
              </span>
              <span className="flex items-center gap-1.5">
                <Kbd>Esc</Kbd>
                đóng
              </span>
            </div>
          </Modal.Dialog>
        </Modal.Container>
      </Modal.Backdrop>
    </>
  );
}
