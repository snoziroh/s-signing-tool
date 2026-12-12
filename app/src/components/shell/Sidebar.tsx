import { cn, Tooltip } from "@heroui/react";
import { PanelLeftClose, PanelLeftOpen } from "lucide-react";
import { Button } from "react-aria-components";
import type { ServiceState } from "../../ipc/api";
import { useDeveloperMode, useServices } from "../../queries";
import { useApp } from "../../stores/app";
import { StatusDot, type Tone } from "../ui/StatusChip";
import { ServiceLogo, serviceBrands } from "../ServiceBrand";
import { navGroups, type NavGroup, type NavItem } from "./nav";
import { useNarrow } from "./useRail";

const focus = "outline-none focus-visible:ring-2 focus-visible:ring-focus focus-visible:ring-offset-1 focus-visible:ring-offset-background";

function RailTip({ label, rail, children }: { label: string; rail: boolean; children: React.ReactElement }) {
  if (!rail) return children;
  return (
    <Tooltip delay={200} closeDelay={0}>
      {children}
      <Tooltip.Content placement="right">{label}</Tooltip.Content>
    </Tooltip>
  );
}

function NavLink({ item, rail }: { item: NavItem; rail: boolean }) {
  const route = useApp((s) => s.route);
  const setRoute = useApp((s) => s.setRoute);
  const active = route === item.route;
  const Icon = item.icon;
  return (
    <RailTip label={item.label} rail={rail}>
      <Button
        aria-label={item.label}
        aria-current={active ? "page" : undefined}
        onPress={() => setRoute(item.route)}
        className={cn(
          "relative flex h-9 w-full cursor-pointer items-center gap-3 rounded-lg px-3 text-sm transition-colors duration-150",
          focus,
          rail && "justify-center px-0",
          active
            ? "bg-nav-selected font-semibold text-foreground shadow-[var(--card-shadow)]"
            : "text-foreground/75 hover:bg-foreground/[0.05] hover:text-foreground pressed:bg-foreground/[0.08]",
        )}
      >
        {/* Windows 11 navigation pill marks the current page. */}
        {active && <span aria-hidden="true" className="absolute top-1/2 left-0 h-4 w-[3px] -translate-y-1/2 rounded-full bg-accent" />}
        <Icon className={cn("size-4 shrink-0", active ? "text-accent-text" : "text-muted")} strokeWidth={active ? 2.2 : 1.9} />
        {!rail && <span className="truncate">{item.label}</span>}
      </Button>
    </RailTip>
  );
}

function Group({ group, rail, devMode }: { group: NavGroup; rail: boolean; devMode: boolean }) {
  const id = `nav-${group.label}`;
  const items = group.items.filter((item) => !item.devOnly || devMode);
  if (items.length === 0) return null;
  return (
    <div role="group" aria-labelledby={rail ? undefined : id} aria-label={rail ? group.label : undefined} className="flex flex-col gap-0.5">
      {rail ? (
        <div aria-hidden="true" className="mx-3 my-2 h-px bg-border" />
      ) : (
        <div id={id} className="mt-3 mb-1 px-3 text-xs font-medium text-muted">
          {group.label}
        </div>
      )}
      {items.map((item) => (
        <NavLink key={item.route} item={item} rail={rail} />
      ))}
    </div>
  );
}

function serviceTone(state?: ServiceState): { tone: Tone; text: string } {
  if (!state) return { tone: "neutral", text: "…" };
  if (state.available === false) return { tone: "neutral", text: "Chưa sẵn sàng" };
  if (state.running) return { tone: "ok", text: state.address?.split(":")[1] ?? "Đang chạy" };
  if (state.error) return { tone: "fail", text: "Lỗi" };
  return { tone: "neutral", text: "Tắt" };
}

function ServiceLine({ service, state, rail }: { service: keyof typeof serviceBrands; state?: ServiceState; rail: boolean }) {
  const { name } = serviceBrands[service];
  const { tone, text } = serviceTone(state);
  if (rail)
    return (
      <span className="relative grid size-6 place-items-center">
        <ServiceLogo service={service} className="size-5 object-contain" />
        <span className="absolute -right-0.5 -bottom-0.5 rounded-full ring-2 ring-background">
          <StatusDot tone={tone} />
        </span>
      </span>
    );
  return (
    <span className="flex items-center gap-2 text-xs">
      <ServiceLogo service={service} className="size-4 shrink-0 object-contain" />
      <span className="min-w-0 flex-1 truncate text-foreground/85">{name}</span>
      <StatusDot tone={tone} />
      <span className={cn("shrink-0 tabular-nums", tone === "ok" ? "font-mono text-foreground/85" : "text-muted", tone === "fail" && "text-danger")}>{text}</span>
    </span>
  );
}

export function Sidebar({ rail }: { rail: boolean }) {
  const devMode = useDeveloperMode();
  const services = useServices();
  const setRoute = useApp((s) => s.setRoute);
  const collapsed = useApp((s) => s.sidebarCollapsed);
  const setCollapsed = useApp((s) => s.setSidebarCollapsed);
  const wide = !useNarrow();
  const esign = serviceTone(services.data?.esign);
  const ctsign = serviceTone(services.data?.ctsign);
  const summary = `Dịch vụ kết nối: ${serviceBrands.esign.name} ${esign.text}, ${serviceBrands.ctsign.name} ${ctsign.text}`;
  return (
    <nav aria-label="Điều hướng chính" className={cn("flex shrink-0 flex-col pb-2", rail ? "w-14 px-2" : "w-[220px] px-2.5")}>
      <div className="flex min-h-0 flex-1 flex-col overflow-y-auto pb-2">
        {navGroups.map((g) => (
          <Group key={g.label} group={g} rail={rail} devMode={devMode} />
        ))}
      </div>
      <div className="flex flex-col gap-1 border-t border-border pt-2">
        {devMode && (
          <RailTip label={summary} rail={rail}>
            <Button
              aria-label={summary}
              onPress={() => setRoute("services")}
              className={cn(
                "flex cursor-pointer flex-col gap-1.5 rounded-lg text-left transition-colors hover:bg-foreground/[0.05]",
                focus,
                rail ? "items-center px-0 py-2" : "px-3 py-2",
              )}
            >
              <ServiceLine service="esign" state={services.data?.esign} rail={rail} />
              <ServiceLine service="ctsign" state={services.data?.ctsign} rail={rail} />
            </Button>
          </RailTip>
        )}
        {wide && (
          <RailTip label={collapsed ? "Mở rộng thanh bên" : "Thu gọn thanh bên"} rail={rail}>
            <Button
              aria-label={collapsed ? "Mở rộng thanh bên" : "Thu gọn thanh bên"}
              onPress={() => setCollapsed(!collapsed)}
              className={cn(
                "flex h-8 cursor-pointer items-center gap-3 rounded-lg px-3 text-xs text-muted transition-colors hover:bg-foreground/[0.05] hover:text-foreground",
                focus,
                rail && "justify-center px-0",
              )}
            >
              {collapsed ? <PanelLeftOpen className="size-4" /> : <PanelLeftClose className="size-4" />}
              {!rail && "Thu gọn"}
            </Button>
          </RailTip>
        )}
      </div>
    </nav>
  );
}
