import { useMemo, useState, type CSSProperties } from "react";
import { Area, AreaChart, CartesianGrid, Line, LineChart, ReferenceArea, Tooltip, XAxis, YAxis, type TooltipContentProps } from "recharts";
import { Table, TBody, TD, TH, THead, TR } from "../../../components/ui/table";
import { Select } from "../../../components/ui/select";
import { cn } from "../../../lib/cn";
import { formatBytes, formatNumber } from "../../../lib/format";
import { useHostName, useTimeseries, type Point, type Series } from "../api";
import { countryName } from "../isoNumeric";
import { domainLabel, fineMs } from "../labels";
import type { CondField } from "../conds";
import { DAY_MS, type AnalyticsState, type GroupBy, type Metric } from "../state";
import { AnalyticsCard } from "./AnalyticsCard";
import { condAction, hostAction } from "./TopTable";

// Categorical series colors (dataviz reference palette, validated on this app's surfaces: light #ffffff,
// dark #172024). Slots are given in this fixed order; a series keeps its slot while it stays on screen.
export const SLOTS = [
  "light-dark(#257de0, #338ced)",
  "light-dark(#f47230, #e76624)",
  "light-dark(#00b894, #00a888)",
  "light-dark(#f2a600, #d28e05)",
  "light-dark(#ee7fac, #e24d8b)",
  "light-dark(#008a17, #0aac23)",
  "light-dark(#6a4ce2, #9887ef)",
  "light-dark(#ec4647, #eb6263)",
];
export const OTHER = "light-dark(#a7b1b5, #4f5d63)";
/** At most 8 named series; the rest is folded into "other". */
const MAX_NAMED = SLOTS.length;

// Status classes keep fixed colors: 2xx blue, 3xx aqua, 4xx yellow, 5xx red, 1xx violet.
const STATUS_SLOT: Record<string, number> = { "2xx": 0, "3xx": 2, "4xx": 3, "5xx": 7, "1xx": 6 };

/** "<group>:<key>" → color slot, kept while the page is open so a series keeps its color across filters. */
const slotMemory = new Map<string, number>();

const slotVars = Object.fromEntries([...SLOTS.map((c, i) => [`--series-${i}`, c]), ["--series-other", OTHER]]) as CSSProperties;

const metricOptions: { value: Metric; label: string }[] = [
  { value: "requests", label: "Requests" },
  { value: "bytes_out", label: "Traffic sent" },
  { value: "errors", label: "5xx errors" },
  { value: "avg_response_ms", label: "Avg. response time" },
];

const groupOptions: { value: GroupBy; label: string }[] = [
  { value: "none", label: "Not stacked" },
  { value: "domain", label: "Domain" },
  { value: "host", label: "Host" },
  { value: "country", label: "Country" },
  { value: "status_class", label: "Status class" },
];

const STEP_MS: Record<string, number> = { minute: 60_000, hour: 3_600_000, day: DAY_MS };

type SeriesLine = { key: string; name: string; color: string; total: number; filter: { key: CondField | "host"; value: string } | null };
type Row = { t: number } & Record<string, number | null>;

/** Folds series into one: sums, and the average response time weighted by the timed requests. */
function fold(list: Series[]): Point[] {
  const base = list[0]?.points ?? [];
  return base.map((p, i) => {
    let requests = 0;
    let bytes = 0;
    let errors = 0;
    let time = 0;
    let timed = 0;
    for (const s of list) {
      const q = s.points?.[i];
      if (!q) continue;
      requests += q.requests;
      bytes += q.bytes_out;
      errors += q.errors;
      time += q.avg_response_ms * q.timed_requests;
      timed += q.timed_requests;
    }
    return { t: p.t, requests, bytes_out: bytes, errors, avg_response_ms: timed > 0 ? time / timed : 0, timed_requests: timed };
  });
}

function seriesName(group: GroupBy, key: string, hostName: (id: string) => string): string {
  if (key === "other") return "Other";
  switch (group) {
    case "domain":
      return domainLabel(key);
    case "host":
      return hostName(key);
    case "country":
      return key === "unknown" ? "Unknown country" : countryName(key);
    default:
      return key === "all" ? "All requests" : key;
  }
}

function seriesFilter(group: GroupBy, key: string): { key: CondField | "host"; value: string } | null {
  if (key === "other") return null;
  switch (group) {
    case "domain":
      return { key: "domain", value: key };
    case "host":
      return { key: "host", value: key };
    case "country":
      return /^[A-Z]{2}$/.test(key) ? { key: "country", value: key } : null;
    case "status_class": {
      const m = /^([1-5])xx$/.exec(key);
      return m ? { key: "status_class", value: m[1] } : null;
    }
    default:
      return null;
  }
}

const valueFormat: Record<Metric, (n: number) => string> = {
  requests: formatNumber,
  bytes_out: formatBytes,
  errors: formatNumber,
  avg_response_ms: fineMs,
};
const compact = new Intl.NumberFormat("en-GB", { notation: "compact", maximumFractionDigits: 1 });
const axisFormat: Record<Metric, (n: number) => string> = {
  requests: (n) => compact.format(n),
  bytes_out: formatBytes,
  errors: (n) => compact.format(n),
  avg_response_ms: fineMs,
};

const timeFmt = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" });
const dayFmt = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short" });
const dayTimeFmt = new Intl.DateTimeFormat("en-GB", { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
// Day buckets are UTC days: label them in UTC, else a bucket shows the day before for users west of UTC.
const utcDayFmt = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
const utcFullDayFmt = new Intl.DateTimeFormat("en-GB", { weekday: "short", day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

/** Time range of one bucket, as the tooltip and the table show it. */
function bucketLabel(t: number, step: string): string {
  if (step === "day") return `${utcFullDayFmt.format(t)} (UTC)`;
  return `${dayTimeFmt.format(t)} to ${timeFmt.format(t + (STEP_MS[step] ?? 60_000))}`;
}

const tickSteps = [5, 15, 30, 60, 180, 360, 720, 1440, 2880, 10080, 43200, 129600, 525600].map((m) => m * 60_000);

/** Up to about 6 ticks on round local times (UTC days for day buckets). */
function timeTicks(from: number, to: number, utc: boolean): { ticks: number[]; days: boolean } {
  const span = to - from;
  const iv = Math.max(tickSteps.find((s) => span / s <= 6) ?? tickSteps[tickSteps.length - 1], utc ? DAY_MS : 0);
  const tz = utc ? 0 : new Date(from).getTimezoneOffset() * 60_000;
  const ticks: number[] = [];
  for (let t = Math.ceil((from - tz) / iv) * iv + tz; t <= to; t += iv) ticks.push(t);
  return { ticks, days: iv >= DAY_MS };
}

function ChartTooltip({
  active,
  payload,
  label,
  lines,
  metric,
  step,
  stacked,
  partialFrom,
}: TooltipContentProps & { lines: SeriesLine[]; metric: Metric; step: string; stacked: boolean; partialFrom: number | null }) {
  if (!active || !payload?.length || typeof label !== "number") return null;
  const row = payload[0]?.payload as Row | undefined;
  if (!row) return null;
  const when = bucketLabel(label, step) + (label === partialFrom ? ", in progress" : "");
  const fmt = valueFormat[metric];
  const shown = lines.length > 1 ? [...lines].reverse() : lines;
  const total = stacked && lines.length > 1 ? lines.reduce((s, l) => s + (row[l.key] ?? 0), 0) : null;
  return (
    <div className="max-w-72 rounded-md border border-line bg-surface px-2.5 py-2 text-xs shadow-md">
      <p className="mb-1 text-muted">{when}</p>
      {total !== null && (
        <p className="mb-1 flex justify-between gap-4 font-semibold tabular-nums">
          <span>{fmt(total)}</span>
          <span className="font-normal text-muted">in total</span>
        </p>
      )}
      <ul className="space-y-0.5">
        {shown.map((l) => {
          const v = row[l.key];
          return (
            <li key={l.key} className="flex items-center gap-2">
              <span className="h-0.5 w-3 shrink-0 rounded-full" style={{ background: l.color }} aria-hidden />
              <span className="font-medium tabular-nums">{v === null || v === undefined ? "—" : fmt(v)}</span>
              <span className="min-w-0 truncate text-muted">{l.name}</span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

/**
 * Requests (or traffic, errors, response time) over time; optionally one stacked area per domain, host, country
 * or status class. The average response time is never stacked: one line per series.
 */
export function TimeseriesChart({ state, now, onChange }: { state: AnalyticsState; now: number; onChange: (next: AnalyticsState) => void }) {
  const query = useTimeseries(state, now);
  const hostName = useHostName();
  const metric = state.metric;
  const group = (query.data?.group_by as GroupBy | undefined) ?? state.group;

  const chart = useMemo(() => {
    const d = query.data;
    if (!d) return null;
    const all = d.series ?? [];
    const named = all.filter((s) => s.key !== "other");
    const head = named.slice(0, MAX_NAMED);
    const rest = [...named.slice(MAX_NAMED), ...all.filter((s) => s.key === "other")];
    const list: { key: string; points: Point[] }[] = head.map((s) => ({ key: s.key, points: s.points ?? [] }));
    if (rest.length > 0) list.push({ key: "other", points: rest.length === 1 ? (rest[0].points ?? []) : fold(rest) });

    // Colors follow the series, not its rank: keep the slot a key had before when it is still free.
    const used = new Set<number>();
    const slotOf = new Map<string, number>();
    for (const s of list) {
      if (s.key === "other") continue;
      const fixed = group === "status_class" ? STATUS_SLOT[s.key] : undefined;
      const prev = fixed ?? slotMemory.get(`${group}:${s.key}`);
      if (prev !== undefined && !used.has(prev)) {
        used.add(prev);
        slotOf.set(s.key, prev);
      }
    }
    for (const s of list) {
      if (s.key === "other" || slotOf.has(s.key)) continue;
      const free = SLOTS.findIndex((_, i) => !used.has(i));
      used.add(free);
      slotOf.set(s.key, free);
    }
    for (const [k, v] of slotOf) slotMemory.set(`${group}:${k}`, v);

    const single = list.length === 1 && group === "none";
    const lines: SeriesLine[] = list.map((s, i) => {
      const timed = s.points.reduce((a, p) => a + p.timed_requests, 0);
      const total =
        metric === "avg_response_ms"
          ? timed > 0
            ? s.points.reduce((a, p) => a + p.avg_response_ms * p.timed_requests, 0) / timed
            : 0
          : s.points.reduce((a, p) => a + p[metric], 0);
      return {
        key: `s${i}`,
        name: seriesName(group, s.key, hostName),
        color: single ? "var(--color-accent)" : s.key === "other" ? "var(--series-other)" : `var(--series-${slotOf.get(s.key)})`,
        total,
        filter: seriesFilter(group, s.key),
      };
    });
    const len = list[0]?.points.length ?? 0;
    const rows: Row[] = new Array(len);
    for (let i = 0; i < len; i++) {
      const row: Row = { t: list[0].points[i].t };
      for (let j = 0; j < list.length; j++) {
        const p = list[j].points[i];
        // Buckets without timed requests have no response time: a gap, not a drop to 0 ms.
        row[`s${j}`] = !p ? null : metric === "avg_response_ms" ? (p.timed_requests > 0 ? p.avg_response_ms : null) : p[metric];
      }
      rows[i] = row;
    }
    const requests = list.reduce((a, s) => a + s.points.reduce((b, p) => b + p.requests, 0), 0);
    // The last bucket is still running when the range ends inside it (hour and day buckets of a relative range) or
    // when it ends after the answer was loaded (the current minute of a relative range).
    const last = rows[rows.length - 1]?.t;
    const lastEnd = last === undefined ? 0 : last + (STEP_MS[d.step] ?? 60_000);
    const partialFrom = last !== undefined && (lastEnd > d.to || lastEnd > query.dataUpdatedAt) ? last : null;
    return { lines, rows, requests, single, step: d.step, from: d.from, to: d.to, partialFrom };
  }, [query.data, query.dataUpdatedAt, group, metric, hostName]);

  const header = (
    <div className="flex flex-wrap items-center gap-2">
      <Select
        aria-labelledby="ts-metric"
        value={metric}
        onValueChange={(v) => onChange({ ...state, metric: v as Metric })}
        options={metricOptions}
        className="h-8 w-44"
      />
      <span id="ts-metric" className="sr-only">
        Measure
      </span>
      <span id="ts-group" className="text-[13px] text-muted">
        Stack by
      </span>
      <Select aria-labelledby="ts-group" value={state.group} onValueChange={(v) => onChange({ ...state, group: v as GroupBy })} options={groupOptions} className="h-8 w-36" />
    </div>
  );

  return (
    <AnalyticsCard
      title="Over time"
      description={chart ? (chart.step === "day" ? "Per UTC day." : `Per ${chart.step}, in your local time.`) : undefined}
      actions={header}
      query={query}
      loading={<div className="h-[19rem] animate-pulse rounded-md bg-raised" role="status" aria-label="Loading" />}
    >
      {() =>
        chart && chart.requests === 0 ? (
          <p className="grid h-[19rem] place-items-center rounded-lg bg-raised/50 px-3 text-center text-[13px] text-muted">No requests in this range.</p>
        ) : chart ? (
          <ChartBody chart={chart} metric={metric} stacked={metric !== "avg_response_ms"} state={state} onChange={onChange} />
        ) : null
      }
    </AnalyticsCard>
  );
}

type ChartData = { lines: SeriesLine[]; rows: Row[]; single: boolean; step: string; from: number; to: number; partialFrom: number | null };

function ChartBody({ chart, metric, stacked, state, onChange }: { chart: ChartData; metric: Metric; stacked: boolean; state: AnalyticsState; onChange: (next: AnalyticsState) => void }) {
  const utc = chart.step === "day";
  const { ticks, days } = useMemo(() => timeTicks(chart.from, chart.to, utc), [chart.from, chart.to, utc]);
  const tickFmt = (t: number) => (utc ? utcDayFmt.format(t) : days ? dayFmt.format(t) : timeFmt.format(t));
  const many = chart.rows.length > 400;
  const common = {
    data: chart.rows,
    margin: { top: 8, right: 8, bottom: 0, left: 0 },
    // Keyboard: focus the chart, then arrow keys move the tooltip from bucket to bucket.
    accessibilityLayer: true,
    responsive: true,
    style: { width: "100%", height: 280 },
  };
  const axes = (
    <>
      <CartesianGrid vertical={false} stroke="var(--color-line)" strokeWidth={1} />
      <XAxis
        dataKey="t"
        type="number"
        scale="time"
        domain={[chart.from, chart.to]}
        ticks={ticks}
        tickFormatter={tickFmt}
        tick={{ fill: "var(--color-muted)", fontSize: 11 }}
        tickLine={false}
        axisLine={{ stroke: "var(--color-line)" }}
        minTickGap={16}
      />
      <YAxis
        width={60}
        tickFormatter={axisFormat[metric]}
        tick={{ fill: "var(--color-muted)", fontSize: 11 }}
        tickLine={false}
        axisLine={false}
        allowDecimals={metric !== "requests" && metric !== "errors"}
      />
      <Tooltip
        content={(p: TooltipContentProps) => (
          <ChartTooltip {...p} lines={chart.lines} metric={metric} step={chart.step} stacked={stacked} partialFrom={chart.partialFrom} />
        )}
        cursor={{ stroke: "var(--color-muted)", strokeOpacity: 0.5 }}
        isAnimationActive={false}
      />
      {chart.partialFrom !== null && (
        // The running bucket: a light wash with a dashed edge, so a low last value does not read as a drop.
        <ReferenceArea
          x1={chart.partialFrom}
          x2={chart.to}
          fill="var(--color-surface)"
          fillOpacity={0.45}
          stroke="var(--color-muted)"
          strokeDasharray="3 3"
          strokeOpacity={0.6}
          ifOverflow="hidden"
          label={{ value: "in progress", position: "insideTopRight", fill: "var(--color-muted)", fontSize: 10 }}
        />
      )}
    </>
  );
  const title = `${metricOptions.find((m) => m.value === metric)?.label} over time`;
  return (
    <div style={slotVars}>
      <div aria-label={title} role="group">
        {stacked ? (
          <AreaChart {...common}>
            {axes}
            {chart.lines.map((l) => (
              <Area
                key={l.key}
                dataKey={l.key}
                name={l.name}
                stackId={chart.single ? undefined : "a"}
                type={chart.single && !many ? "monotone" : "linear"}
                stroke={chart.single ? l.color : "var(--color-surface)"}
                strokeWidth={chart.single ? 2 : 1}
                fill={l.color}
                fillOpacity={chart.single ? 0.14 : 0.9}
                isAnimationActive={false}
                activeDot={chart.single ? { r: 3.5, fill: l.color, stroke: "var(--color-surface)", strokeWidth: 2 } : false}
                dot={false}
              />
            ))}
          </AreaChart>
        ) : (
          <LineChart {...common}>
            {axes}
            {chart.lines.map((l) => (
              <Line
                key={l.key}
                dataKey={l.key}
                name={l.name}
                type="linear"
                stroke={l.color}
                strokeWidth={chart.lines.length > 4 ? 1.5 : 2}
                isAnimationActive={false}
                dot={false}
                activeDot={{ r: 3.5, fill: l.color, stroke: "var(--color-surface)", strokeWidth: 2 }}
                connectNulls={false}
              />
            ))}
          </LineChart>
        )}
      </div>
      {!chart.single && <Legend lines={chart.lines} metric={metric} state={state} onChange={onChange} />}
      <DataTable chart={chart} metric={metric} />
    </div>
  );
}

/** The chart as a table (time × series), opened on demand: the accessible and exact form of the chart. */
function DataTable({ chart, metric }: { chart: ChartData; metric: Metric }) {
  const [open, setOpen] = useState(false);
  const fmt = valueFormat[metric];
  return (
    <div className="mt-2">
      <button type="button" aria-expanded={open} onClick={() => setOpen(!open)} className="text-[13px] font-medium text-accent hover:underline">
        {open ? "Hide table" : "Show as table"}
      </button>
      {open && (
        <div className="mt-2 max-h-80 overflow-y-auto">
          <Table>
            <THead>
              <TR>
                <TH className="sticky top-0 bg-surface">{chart.step === "day" ? "UTC day" : "Time"}</TH>
                {chart.lines.map((l) => (
                  <TH key={l.key} className="sticky top-0 bg-surface text-right">
                    {l.name}
                  </TH>
                ))}
              </TR>
            </THead>
            <TBody>
              {chart.rows.map((r) => (
                <TR key={r.t}>
                  <TD className="py-1.5 whitespace-nowrap text-muted">
                    {bucketLabel(r.t, chart.step)}
                    {r.t === chart.partialFrom && " (in progress)"}
                  </TD>
                  {chart.lines.map((l) => (
                    <TD key={l.key} className="py-1.5 text-right tabular-nums">
                      {r[l.key] === null || r[l.key] === undefined ? "—" : fmt(r[l.key]!)}
                    </TD>
                  ))}
                </TR>
              ))}
            </TBody>
          </Table>
        </div>
      )}
    </div>
  );
}

/** Series names with their totals (the table view of the chart); a click filters by that series. */
function Legend({ lines, metric, state, onChange }: { lines: SeriesLine[]; metric: Metric; state: AnalyticsState; onChange: (next: AnalyticsState) => void }) {
  const fmt = valueFormat[metric];
  return (
    <ul className="mt-3 flex flex-wrap gap-x-1 gap-y-1 text-[13px]" aria-label={metric === "avg_response_ms" ? "Series and their average" : "Series and their totals"}>
      {lines.map((l) => {
        const action = l.filter ? (l.filter.key === "host" ? hostAction(state, l.filter.value) : condAction(state, l.filter.key, l.filter.value)) : null;
        const inner = (
          <>
            <span className={cn("size-2.5 shrink-0", metric === "avg_response_ms" ? "h-0.5 w-3 rounded-full" : "rounded-[2px]")} style={{ background: l.color }} aria-hidden />
            <span className="max-w-48 truncate">{l.name}</span>
            <span className="text-muted tabular-nums">{fmt(l.total)}</span>
          </>
        );
        return (
          <li key={l.key}>
            {action ? (
              <button
                type="button"
                aria-pressed={action.active}
                title={action.active ? "Remove this filter" : "Show only this"}
                className={cn("flex items-center gap-1.5 rounded-md px-2 py-1 hover:bg-raised", action.active && "bg-accent-soft/70")}
                onClick={() => onChange(action.apply(state))}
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
  );
}
