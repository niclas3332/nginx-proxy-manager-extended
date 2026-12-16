import type { UseQueryResult } from "@tanstack/react-query";
import { ArrowDownRight, ArrowUpRight } from "lucide-react";
import { Card } from "../../../components/ui/card";
import { Skeleton } from "../../../components/ui/skeleton";
import { Tooltip } from "../../../components/ui/tooltip";
import { cn } from "../../../lib/cn";
import { deltaPercent, formatBytes, formatNumber, formatPercent } from "../../../lib/format";
import type { Summary, Totals } from "../api";
import { fineMs, rangeNames } from "../labels";
import type { AnalyticsState } from "../state";
import { QueryProblem } from "./AnalyticsCard";

const compact = new Intl.NumberFormat("en-GB", { notation: "compact", maximumFractionDigits: 1 });
const oneDigit = new Intl.NumberFormat("en-GB", { maximumFractionDigits: 1 });

type Kpi = {
  label: string;
  value: (t: Totals) => number | null;
  format: (n: number) => string;
  exact?: (n: number) => string;
  /** true: a rise is bad; undefined: neither good nor bad. */
  upIsBad?: boolean;
  /** Rates change in percentage points, not percent. */
  points?: boolean;
  /** Only meaningful with requests: no change is shown when this range had none (an average of nothing is 0). */
  needsRequests?: boolean;
};

const kpis: Kpi[] = [
  { label: "Requests", value: (t) => t.requests, format: (n) => compact.format(n), exact: formatNumber },
  { label: "Unique visitors", value: (t) => t.visitors, format: (n) => compact.format(n), exact: formatNumber },
  { label: "Traffic sent", value: (t) => t.bytes_out, format: formatBytes, exact: (n) => `${formatNumber(n)} bytes` },
  { label: "Error rate (5xx)", value: (t) => t.error_rate, format: formatPercent, upIsBad: true, points: true, needsRequests: true },
  { label: "Avg. response time", value: (t) => t.avg_response_ms, format: fineMs, upIsBad: true, needsRequests: true },
];

const visitorsUnknown =
  "Not known for this range. With the country, status or bot filter, visitors are counted from single stored requests only, and this range starts before they are kept.";

function Delta({ kpi, cur, prev, period }: { kpi: Kpi; cur: number; prev: number; period: string }) {
  const d = kpi.points ? (cur - prev) * 100 : deltaPercent(cur, prev);
  if (d === null || Math.abs(d) < 0.05) {
    return <span className="text-muted">{d === null && cur > 0 ? "Up from 0" : "No change"}</span>;
  }
  const up = d > 0;
  const Icon = up ? ArrowUpRight : ArrowDownRight;
  const tone = kpi.upIsBad === undefined ? "text-ink" : up === kpi.upIsBad ? "text-danger" : "text-ok";
  const amount = kpi.points ? `${oneDigit.format(Math.abs(d))} points` : `${new Intl.NumberFormat("en-GB", { maximumFractionDigits: Math.abs(d) < 10 ? 1 : 0 }).format(Math.abs(d))}%`;
  return (
    <span className={cn("inline-flex items-center gap-0.5 font-medium", tone)} title={`vs. ${period}`}>
      <Icon className="size-3.5" aria-hidden />
      <span className="sr-only">{up ? "up" : "down"} </span>
      {amount}
    </span>
  );
}

function Tile({ kpi, summary, compare, period }: { kpi: Kpi; summary: Summary; compare: boolean; period: string }) {
  const v = kpi.value(summary);
  const prev = summary.previous ? kpi.value(summary.previous) : null;
  return (
    <div className="min-w-0 px-5 py-4">
      <dt className="text-[13px] text-muted">{kpi.label}</dt>
      <dd className="mt-1 text-2xl font-semibold tracking-tight">
        {v === null ? (
          <Tooltip content={visitorsUnknown}>
            <span tabIndex={0} className="cursor-help text-muted">
              —
            </span>
          </Tooltip>
        ) : (
          <span title={kpi.exact?.(v)}>{kpi.format(v)}</span>
        )}
      </dd>
      {compare && (
        <dd className="mt-1 flex flex-wrap items-baseline gap-x-2 text-xs">
          {!summary.previous ? (
            <Tooltip content="The period before starts before single requests are kept, so it cannot be counted with these filters.">
              <span tabIndex={0} className="cursor-help text-muted">
                Not known for the period before
              </span>
            </Tooltip>
          ) : summary.previous.requests === 0 ? null : prev === null || v === null ? (
            <span className="text-muted">Before: —</span>
          ) : kpi.needsRequests && summary.requests === 0 ? (
            <span className="text-muted tabular-nums" title={kpi.exact?.(prev)}>
              before {kpi.format(prev)}
            </span>
          ) : (
            <>
              <Delta kpi={kpi} cur={v} prev={prev} period={period} />
              <span className="text-muted tabular-nums" title={kpi.exact?.(prev)}>
                before {kpi.format(prev)}
              </span>
            </>
          )}
        </dd>
      )}
    </div>
  );
}

/** Totals of the range: requests, visitors, traffic, error rate, response time; with compare the previous period too. */
export function KpiTiles({ query, state }: { query: UseQueryResult<Summary>; state: AnalyticsState }) {
  const period = state.range === "custom" ? "the period before" : `the ${rangeNames[state.range]} before`;
  const grid = "grid grid-cols-2 py-1 sm:grid-cols-3 lg:grid-cols-5";
  let body;
  if (query.isPending) {
    body = (
      <div className={grid} role="status" aria-label="Loading">
        {kpis.map((k) => (
          <div key={k.label} className="space-y-2 px-5 py-4">
            <Skeleton className="h-4 w-24" />
            <Skeleton className="h-7 w-20" />
          </div>
        ))}
      </div>
    );
  } else if (query.isError) {
    body = (
      <div className="p-4">
        <QueryProblem query={query} />
      </div>
    );
  } else {
    const reloading = query.isPlaceholderData;
    body = (
      <dl className={cn(grid, "transition-opacity", reloading && "opacity-60")} aria-busy={reloading || undefined}>
        {kpis.map((k) => (
          <Tile key={k.label} kpi={k} summary={query.data} compare={state.compare} period={period} />
        ))}
      </dl>
    );
  }
  return (
    <Card aria-label="Totals" className="overflow-hidden">
      {body}
      {state.compare && query.data?.previous && (
        <p className="border-t border-line px-5 py-2 text-xs text-muted">
          {query.data.previous.requests === 0 ? `No requests in ${period}, so there is nothing to compare.` : `Changes compare with ${period}.`}
        </p>
      )}
    </Card>
  );
}
