import { CircleCheck } from "lucide-react";
import { useMemo } from "react";
import { Bar, BarChart, CartesianGrid, Tooltip, XAxis, YAxis, type TooltipContentProps } from "recharts";
import { QueryState } from "../../components/QueryState";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Skeleton } from "../../components/ui/skeleton";
import { cn } from "../../lib/cn";
import { formatNumber } from "../../lib/format";
import { OTHER, SLOTS } from "../analytics/components/TimeseriesChart";
import type { Selection } from "../fleet/lists";
import { useErrorTimeseries } from "./api";

const STEP_MS: Record<string, number> = { minute: 60_000, hour: 3_600_000, day: 86_400_000 };

const timeFmt = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" });
const dayTimeFmt = new Intl.DateTimeFormat("en-GB", { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
// Day buckets are UTC days: label them in UTC, else a bucket shows the day before for users west of UTC.
const utcDayFmt = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
const utcFullDayFmt = new Intl.DateTimeFormat("en-GB", { weekday: "short", day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
const shortDayTimeFmt = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

const tickSteps = [5, 10, 15, 30, 60, 180, 360, 720, 1440, 2880, 10080].map((m) => m * 60_000);

/** Bucket starts on round local times (UTC days for day buckets), at most about 8 of them. */
function roundTicks(rows: { t: number }[], step: string): number[] {
  if (rows.length === 0) return [];
  const span = rows[rows.length - 1].t - rows[0].t;
  const iv = Math.max(tickSteps.find((s) => span / s <= 8) ?? tickSteps[tickSteps.length - 1], STEP_MS[step] ?? 60_000);
  return rows.map((r) => r.t).filter((t) => (step === "day" ? t % iv === 0 : (t - new Date(t).getTimezoneOffset() * 60_000) % iv === 0));
}

type Line = { key: string; cause: string | null; name: string; color: string; total: number };
type Row = { t: number } & Record<string, number>;

function bucketLabel(t: number, step: string): string {
  if (step === "day") return `${utcFullDayFmt.format(t)} (UTC)`;
  return `${dayTimeFmt.format(t)} to ${timeFmt.format(t + (STEP_MS[step] ?? 60_000))}`;
}

function ChartTooltip({ active, payload, label, lines, step }: TooltipContentProps & { lines: Line[]; step: string }) {
  if (!active || !payload?.length) return null;
  const row = payload[0]?.payload as Row | undefined;
  if (!row) return null;
  const total = lines.reduce((s, l) => s + (row[l.key] ?? 0), 0);
  return (
    <div className="max-w-72 rounded-md border border-line bg-surface px-2.5 py-2 text-xs shadow-md">
      <p className="mb-1 text-muted">{bucketLabel(Number(label), step)}</p>
      <p className="mb-1 font-semibold tabular-nums">
        {formatNumber(total)} {total === 1 ? "error" : "errors"}
      </p>
      <ul className="space-y-0.5">
        {[...lines].reverse().map((l) =>
          row[l.key] ? (
            <li key={l.key} className="flex items-center gap-2">
              <span className="size-2.5 shrink-0 rounded-[2px]" style={{ background: l.color }} aria-hidden />
              <span className="font-medium tabular-nums">{formatNumber(row[l.key])}</span>
              <span className="min-w-0 truncate text-muted">{l.name}</span>
            </li>
          ) : null,
        )}
      </ul>
    </div>
  );
}

/**
 * Errors over time as bars stacked per cause (the 7 largest causes and "Other"), with a legend; a click on a cause
 * in the legend filters by it (a second click removes the filter).
 */
export function ErrorsChart({
  params,
  cause,
  onCause,
  selection,
}: {
  params: Record<string, string>;
  cause: string | undefined;
  onCause: (cause: string | undefined) => void;
  /** A host filter narrows the page's selection to the host's instance. */
  selection?: Selection;
}) {
  const { query } = useErrorTimeseries(params, true, selection);
  const from = Number(params.from);
  const to = Number(params.to);

  const chart = useMemo(() => {
    const d = query.data;
    if (!d) return null;
    const step = STEP_MS[d.step] ?? 60_000;
    const series = d.series ?? [];
    const named = series.length > SLOTS.length ? series.slice(0, SLOTS.length - 1) : series;
    const rest = series.slice(named.length);
    const lines: Line[] = named.map((s, i) => ({ key: `s${i}`, cause: s.cause, name: s.cause_name || s.cause, color: SLOTS[i], total: 0 }));
    if (rest.length > 0) lines.push({ key: "other", cause: null, name: "Other causes", color: OTHER, total: 0 });

    // Every bucket of the range, also the empty ones (the API leaves them out).
    const rows = new Map<number, Row>();
    for (let t = Math.floor(from / step) * step; t < to; t += step) rows.set(t, { t } as Row);
    const add = (key: string, t: number, n: number) => {
      const row = rows.get(t) ?? ({ t } as Row);
      row[key] = (row[key] ?? 0) + n;
      rows.set(t, row);
    };
    named.forEach((s, i) => {
      for (const p of s.points ?? []) {
        add(`s${i}`, p.t, p.count);
        lines[i].total += p.count;
      }
    });
    for (const s of rest) {
      for (const p of s.points ?? []) {
        add("other", p.t, p.count);
        lines[lines.length - 1].total += p.count;
      }
    }
    const total = lines.reduce((a, l) => a + l.total, 0);
    const sorted = [...rows.values()].sort((a, b) => a.t - b.t);
    return { step: d.step, lines, rows: sorted, ticks: roundTicks(sorted, d.step), total };
  }, [query.data, from, to]);

  const tick = (t: number) => {
    if (!chart) return "";
    if (chart.step === "day") return utcDayFmt.format(t);
    return to - from > 86_400_000 ? shortDayTimeFmt.format(t) : timeFmt.format(t);
  };

  return (
    <Card>
      <CardHeader
        title="Errors over time"
        description={chart ? (chart.step === "day" ? "Per UTC day, stacked by cause." : `Per ${chart.step} in your local time, stacked by cause.`) : undefined}
      />
      <CardContent>
        <QueryState query={query} loading={<Skeleton className="h-60 w-full" />}>
          {() =>
            !chart ? null : chart.total === 0 ? (
              <p className="flex h-40 items-center justify-center gap-2 rounded-lg bg-raised/50 px-3 text-center text-[13px] text-muted">
                <CircleCheck className="size-4 text-ok" aria-hidden />
                No errors in this range.
              </p>
            ) : (
              <div>
                <div role="img" aria-label={`${formatNumber(chart.total)} errors in this range, stacked by cause.`}>
                  <BarChart
                    data={chart.rows}
                    responsive
                    style={{ width: "100%", height: 240 }}
                    margin={{ top: 8, right: 8, bottom: 0, left: 0 }}
                    accessibilityLayer={false}
                  >
                    <CartesianGrid vertical={false} stroke="var(--color-line)" strokeWidth={1} />
                    <XAxis
                      dataKey="t"
                      ticks={chart.ticks}
                      interval={0}
                      tickFormatter={tick}
                      tick={{ fill: "var(--color-muted)", fontSize: 11 }}
                      tickLine={false}
                      axisLine={{ stroke: "var(--color-line)" }}
                      minTickGap={24}
                    />
                    <YAxis width={44} allowDecimals={false} tick={{ fill: "var(--color-muted)", fontSize: 11 }} tickLine={false} axisLine={false} />
                    <Tooltip
                      content={(p: TooltipContentProps) => <ChartTooltip {...p} lines={chart.lines} step={chart.step} />}
                      cursor={{ fill: "var(--color-raised)", fillOpacity: 0.6 }}
                      isAnimationActive={false}
                    />
                    {chart.lines.map((l) => (
                      <Bar key={l.key} dataKey={l.key} name={l.name} stackId="a" fill={l.color} isAnimationActive={false} maxBarSize={28} />
                    ))}
                  </BarChart>
                </div>
                <ul className="mt-3 flex flex-wrap gap-1 text-[13px]" aria-label="Causes and their totals">
                  {chart.lines.map((l) => {
                    const inner = (
                      <>
                        <span className="size-2.5 shrink-0 rounded-[2px]" style={{ background: l.color }} aria-hidden />
                        <span className="max-w-56 truncate">{l.name}</span>
                        <span className="text-muted tabular-nums">{formatNumber(l.total)}</span>
                      </>
                    );
                    const active = l.cause !== null && l.cause === cause;
                    return (
                      <li key={l.key}>
                        {l.cause !== null ? (
                          <button
                            type="button"
                            aria-pressed={active}
                            title={active ? "Remove this filter" : "Show only this cause"}
                            onClick={() => onCause(active ? undefined : (l.cause ?? undefined))}
                            className={cn("flex items-center gap-1.5 rounded-md px-2 py-1 hover:bg-raised", active && "bg-accent-soft/70")}
                          >
                            {inner}
                          </button>
                        ) : (
                          <span className="flex items-center gap-1.5 px-2 py-1">{inner}</span>
                        )}
                      </li>
                    );
                  })}
                </ul>
              </div>
            )
          }
        </QueryState>
      </CardContent>
    </Card>
  );
}
