import { cn } from "@heroui/react";
import type { ComponentType, ReactNode } from "react";

/** A titled block on a page: heading and description on the left, actions on the right. */
export function Section({
  title,
  description,
  actions,
  children,
  className,
  id,
}: {
  title?: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  id?: string;
}) {
  return (
    <section className={cn("flex flex-col gap-3", className)} aria-labelledby={title && id ? id : undefined}>
      {(title || actions) && (
        <div className="flex flex-wrap items-end justify-between gap-x-4 gap-y-2">
          <div className="min-w-0 flex-1 basis-72">
            {title && (
              <h2 id={id} className="text-base font-semibold">
                {title}
              </h2>
            )}
            {description && <p className="text-sm text-muted">{description}</p>}
          </div>
          {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

/** Bordered surface that stacks rows with hairline dividers. */
export function Panel({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div className={cn("divide-y divide-separator overflow-hidden rounded-xl border border-border bg-surface shadow-[var(--card-shadow)]", className)}>
      {children}
    </div>
  );
}

/** One setting: icon, title and description on the left, the control on the right. */
export function SettingRow({
  icon: Icon,
  title,
  description,
  children,
  className,
}: {
  icon?: ComponentType<{ className?: string }>;
  title: ReactNode;
  description?: ReactNode;
  children?: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3.5", className)}>
      {Icon && (
        <span className="grid size-8 shrink-0 place-items-center rounded-lg bg-surface-secondary text-muted">
          <Icon className="size-4" />
        </span>
      )}
      <div className="min-w-0 flex-1 basis-60">
        <div className="text-sm font-medium">{title}</div>
        {description && <div className="text-sm text-muted">{description}</div>}
      </div>
      {children}
    </div>
  );
}

/** Muted single-line message inside a Panel (loading, empty list). */
export function PanelNote({ children }: { children: ReactNode }) {
  return <div className="flex items-center gap-2 px-4 py-6 text-sm text-muted">{children}</div>;
}

/** Small heading inside an inspector or panel: sentence case, quiet. */
export function Subhead({ children, aside, id }: { children: ReactNode; aside?: ReactNode; id?: string }) {
  return (
    <div className="flex min-h-6 items-center justify-between gap-2">
      <h3 id={id} className="text-xs font-semibold text-muted">
        {children}
      </h3>
      {aside}
    </div>
  );
}
