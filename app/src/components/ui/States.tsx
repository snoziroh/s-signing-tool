import { Button, cn, Spinner } from "@heroui/react";
import { CircleAlert, RefreshCw } from "lucide-react";
import type { ComponentType, ReactNode } from "react";

/** Nothing to show yet: says what this place is for and how to fill it. */
export function EmptyState({
  icon: Icon,
  title,
  children,
  action,
  className,
}: {
  icon: ComponentType<{ className?: string }>;
  title: ReactNode;
  children?: ReactNode;
  action?: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("flex flex-col items-center gap-2 px-6 py-10 text-center", className)}>
      <span className="mb-1 grid size-10 place-items-center rounded-lg bg-surface-secondary text-muted">
        <Icon className="size-5" />
      </span>
      <div className="text-sm font-semibold">{title}</div>
      {children && <div className="max-w-md text-sm text-muted">{children}</div>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

/** Something failed: what happened, the raw detail, and a way to try again. */
export function ErrorState({ title, detail, onRetry, className }: { title: string; detail?: unknown; onRetry?: () => void; className?: string }) {
  return (
    <div role="alert" className={cn("flex flex-col items-center gap-2 px-6 py-10 text-center", className)}>
      <span className="mb-1 grid size-10 place-items-center rounded-lg bg-danger-soft text-danger">
        <CircleAlert className="size-5" />
      </span>
      <div className="text-sm font-semibold">{title}</div>
      {detail != null && <div className="selectable max-w-md text-sm break-words text-muted">{String(detail)}</div>}
      {onRetry && (
        <Button size="sm" variant="secondary" className="mt-2" onPress={onRetry}>
          <RefreshCw className="size-4" />
          Thử lại
        </Button>
      )}
    </div>
  );
}

/** Inline wait message for content that is on its way. */
export function LoadingState({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div role="status" className={cn("flex items-center gap-2 px-4 py-6 text-sm text-muted", className)}>
      <Spinner size="sm" /> {children}
    </div>
  );
}
