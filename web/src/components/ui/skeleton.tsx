import type { ComponentProps } from "react";
import { cn } from "../../lib/cn";

/** Loading placeholder with the size of the content it stands for: <Skeleton className="h-4 w-40" /> */
export function Skeleton({ className, ...props }: ComponentProps<"div">) {
  return <div className={cn("rounded-md bg-raised motion-safe:animate-pulse", className)} aria-hidden {...props} />;
}

/** Placeholder for a table or list while it loads. */
export function SkeletonRows({ rows = 5 }: { rows?: number }) {
  return (
    <div className="space-y-2 rounded-xl border border-line bg-surface p-3" role="status" aria-label="Loading">
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} className="h-8" />
      ))}
    </div>
  );
}
