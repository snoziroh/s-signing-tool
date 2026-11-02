import { cn, Spinner } from "@heroui/react";
import { Check, Minus, TriangleAlert, X } from "lucide-react";

export type StageState = "done" | "active" | "warn" | "failed" | "unknown";

export interface Stage {
  label: string;
  state: StageState;
  /** A reason under the label, e.g. "PIN đã khóa". Omitted when there is nothing to add. */
  detail?: string;
}

const stateText: Record<StageState, string> = {
  done: "Đạt",
  active: "Đang thực hiện",
  warn: "Cần chú ý",
  failed: "Không đạt",
  unknown: "Chưa xác định",
};

function Mark({ state }: { state: StageState }) {
  const base = "grid size-5 shrink-0 place-items-center rounded-full";
  if (state === "done") return <span className={cn(base, "bg-success text-success-foreground")}><Check className="size-3" strokeWidth={3} /></span>;
  if (state === "failed") return <span className={cn(base, "bg-danger text-danger-foreground")}><X className="size-3" strokeWidth={3} /></span>;
  if (state === "warn") return <span className={cn(base, "bg-warning-soft text-warning")}><TriangleAlert className="size-3" strokeWidth={2.5} /></span>;
  if (state === "active") return <span className={cn(base, "bg-accent-soft text-accent-text")}><Spinner size="sm" color="current" className="size-3" /></span>;
  return <span className={cn(base, "border border-dashed border-muted/60 text-muted")}><Minus className="size-3" /></span>;
}

/**
 * A row of separate steps. Each step shows its state in its icon and, for screen readers, in
 * its label; a detail is shown under the label only when it adds a reason.
 */
export function Stages({ stages, label, className }: { stages: Stage[]; label: string; className?: string }) {
  return (
    <ol aria-label={label} className={cn("grid gap-x-2 gap-y-3", className)} style={{ gridTemplateColumns: `repeat(${stages.length}, minmax(0, 1fr))` }}>
      {stages.map((s, i) => (
        <li key={s.label} className="relative flex min-w-0 flex-col gap-1.5">
          <div className="flex items-center gap-2">
            <Mark state={s.state} />
            {i < stages.length - 1 && (
              <span aria-hidden="true" className={cn("h-px flex-1", s.state === "done" ? "bg-success/50" : "bg-border")} />
            )}
          </div>
          <div className="min-w-0 pr-1">
            <div className="text-xs leading-4 font-medium text-foreground">
              <span className="sr-only">{stateText[s.state]}: </span>
              {s.label}
            </div>
            {s.detail && (
              <div className={cn("text-xs leading-4", s.state === "failed" ? "text-danger" : s.state === "warn" ? "text-warning" : "text-muted")}>
                {s.detail}
              </div>
            )}
          </div>
        </li>
      ))}
    </ol>
  );
}
