import type { UseQueryResult } from "@tanstack/react-query";
import { CalendarClock, RotateCw, Timer } from "lucide-react";
import type { ReactNode } from "react";
import { ProblemAlert } from "../../../components/ProblemAlert";
import { Badge } from "../../../components/ui/badge";
import { Button } from "../../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../../components/ui/card";
import { Skeleton } from "../../../components/ui/skeleton";
import { Tooltip } from "../../../components/ui/tooltip";
import { cn } from "../../../lib/cn";
import { problemCode, toProblem } from "../../../lib/problem";
import { OUTSIDE_RETENTION, TIMEOUT } from "../api";

const sourceInfo: Record<string, { label: string; help: string }> = {
  raw: { label: "raw", help: "Counted from single stored requests." },
  daily: {
    label: "daily",
    help: "Counted from the daily summaries of whole UTC days. Paths, referrers, browsers, systems, devices and networks keep the 100 largest entries per day and domain, so their counts can be a little low.",
  },
  mixed: {
    label: "daily + raw",
    help: "Whole UTC days come from the daily summaries (paths, referrers, browsers, systems, devices and networks keep the 100 largest entries per day and domain), the rest from single stored requests.",
  },
};

/** Small label that says where the numbers of a card come from (raw, daily or mixed), with an explanation. */
export function SourceBadge({ source }: { source: string | undefined }) {
  const info = source ? sourceInfo[source] : undefined;
  if (!info) return null;
  return (
    <Tooltip content={info.help}>
      <span tabIndex={0} className="rounded-full">
        <Badge className="cursor-help font-normal">{info.label}</Badge>
      </span>
    </Tooltip>
  );
}

/** Error of an analytics query: the raw retention and timeout get their own wording, everything else the problem. */
export function QueryProblem({ query, compact }: { query: UseQueryResult<unknown>; compact?: boolean }) {
  const p = toProblem(query.error);
  const code = problemCode(query.error);
  const retry = (
    <Button variant="secondary" size="sm" onClick={() => query.refetch()} pending={query.isFetching}>
      <RotateCw aria-hidden />
      Try again
    </Button>
  );
  if (code === OUTSIDE_RETENTION || code === TIMEOUT) {
    const Icon = code === TIMEOUT ? Timer : CalendarClock;
    return (
      <div role="alert" className={cn("flex gap-3 rounded-lg bg-warn-soft/60 px-3.5 py-3 text-sm", compact && "py-2.5")}>
        <Icon className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
        <div className="min-w-0 space-y-1">
          <p className="font-medium">
            {code === TIMEOUT ? "This query took longer than 15 seconds." : "Single requests for this range are no longer stored."}
          </p>
          {p.hint && <p className={cn("text-[13px] text-muted", compact && "line-clamp-4")}>{p.hint}</p>}
          {code === TIMEOUT && <div className="pt-1">{retry}</div>}
        </div>
      </div>
    );
  }
  return (
    <div className="space-y-3">
      <ProblemAlert problem={p} />
      {retry}
    </div>
  );
}

/**
 * A card of the analytics page with the loading, error and empty states of its query. While a new range or filter
 * loads, the previous answer stays visible but dimmed (no skeleton flash).
 */
export function AnalyticsCard<T>({
  title,
  description,
  source,
  actions,
  query,
  isEmpty,
  empty,
  loading,
  className,
  children,
}: {
  title: ReactNode;
  description?: ReactNode;
  source?: string;
  actions?: ReactNode;
  query: UseQueryResult<T>;
  isEmpty?: (data: T) => boolean;
  empty?: ReactNode;
  loading?: ReactNode;
  className?: string;
  children: (data: T) => ReactNode;
}) {
  let body: ReactNode;
  if (query.isPending) {
    body = loading ?? (
      <div className="space-y-3" role="status" aria-label="Loading">
        {[0, 1, 2, 3, 4].map((i) => (
          <Skeleton key={i} className="h-8" />
        ))}
      </div>
    );
  } else if (query.isError) {
    body = <QueryProblem query={query} compact />;
  } else if (isEmpty?.(query.data) && empty) {
    body = <p className="py-6 text-center text-[13px] text-muted">{empty}</p>;
  } else {
    body = children(query.data);
  }
  const reloading = query.isPlaceholderData || (query.isFetching && !query.isPending && !query.isError);
  return (
    <Card className={cn("flex min-w-0 flex-col", className)}>
      <CardHeader
        title={
          <span className="flex items-center gap-2">
            {title}
            {!query.isError && <SourceBadge source={source} />}
          </span>
        }
        description={description}
        actions={actions}
        className="py-3.5"
      />
      <CardContent aria-busy={reloading || undefined} className={cn("flex-1 transition-opacity", reloading && "opacity-60")}>
        {body}
      </CardContent>
    </Card>
  );
}
