import { cn } from "@heroui/react";
import type { ReactNode } from "react";

const widths = { narrow: "max-w-3xl", default: "max-w-5xl", wide: "max-w-[1180px]" };

/** A scrolling page inside the work surface: title, optional subtitle and actions, then the body. */
export function Page({
  title,
  subtitle,
  actions,
  width = "default",
  children,
}: {
  title: string;
  subtitle?: ReactNode;
  actions?: ReactNode;
  width?: keyof typeof widths;
  children: ReactNode;
}) {
  return (
    <div className="h-full overflow-y-auto">
      <div className={cn("mx-auto flex flex-col gap-6 px-8 pt-6 pb-10 max-[1100px]:px-6", widths[width])}>
        {/* Actions stay top-right; a long subtitle wraps instead of pushing them below. */}
        <header className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
          <div className="min-w-0 flex-1 basis-80">
            <h1 className="text-xl font-semibold tracking-[-0.01em] text-balance">{title}</h1>
            {subtitle && <p className="mt-0.5 text-sm text-muted">{subtitle}</p>}
          </div>
          {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
        </header>
        {children}
      </div>
    </div>
  );
}
