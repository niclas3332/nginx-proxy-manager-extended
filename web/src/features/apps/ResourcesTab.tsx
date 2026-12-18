import { useMemo, useState } from "react";
import { Area, CartesianGrid, ComposedChart, Line, LineChart, ReferenceLine, Tooltip, XAxis, YAxis, type TooltipContentProps } from "recharts";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { cn } from "../../lib/cn";
import { formatNumber } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useAppResources, type App, type AppResources, type ResourceRange } from "./api";
import { ContainerMemory } from "./AppsCard";
import { formatBytes } from "./model";

const ranges: { value: ResourceRange; label: string; stepMs: number; what: string }[] = [
  { value: "1h", label: "1 h", stepMs: 60_000, what: "per minute" },
  { value: "24h", label: "24 h", stepMs: 300_000, what: "per 5 minutes" },
  { value: "7d", label: "7 d", stepMs: 3_600_000, what: "per hour" },
];

const mib = 1024 * 1024;

const timeFmt = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" });
const dayFmt = new Intl.DateTimeFormat("en-GB", { weekday: "short", hour: "2-digit", minute: "2-digit" });
const fullFmt = new Intl.DateTimeFormat("en-GB", { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" });

/** One point of the charts; null values draw a gap (the app did not run). live = a 5 s sample after the last stored bucket. */
type Row = { t: number; avg: number | null; max: number | null; cpu: number | null; live: boolean };

/**
 * Chart rows: the stored buckets of the range, a gap where buckets are missing, then the last samples (every 5 s)
 * that are newer than the last bucket, so the chart moves with every refetch.
 */
function chartRows(r: AppResources, stepMs: number): Row[] {
  const rows: Row[] = [];
  const push = (row: Row) => {
    const prev = rows[rows.length - 1];
    // A missing bucket (or a longer pause between samples) is a gap, not a straight line.
    if (prev && row.t - prev.t > (prev.live ? 15_000 : stepMs * 1.5)) rows.push({ t: prev.t + 1, avg: null, max: null, cpu: null, live: false });
    rows.push(row);
  };
  for (const p of r.points ?? []) {
    push({ t: Date.parse(p.time), avg: p.rss_avg, max: p.rss_max, cpu: p.cpu_ratio * 100, live: false });
  }
  const last = rows.length > 0 ? rows[rows.length - 1].t + stepMs : 0;
  for (const s of r.recent ?? []) {
    const t = Date.parse(s.time);
    if (t >= last) push({ t, avg: s.rss, max: s.rss, cpu: s.cpu_ratio * 100, live: true });
  }
  return rows;
}

const percent = (v: number) => `${formatNumber(Math.round(v))}%`;

function ChartTooltip({ active, payload, kind }: TooltipContentProps & { kind: "memory" | "cpu" }) {
  if (!active || !payload?.length) return null;
  const row = payload[0]?.payload as Row | undefined;
  if (!row || row.avg === null) return null;
  return (
    <div className="rounded-md border border-line bg-surface px-2.5 py-2 text-xs shadow-md">
      <p className="mb-1 text-muted">
        {fullFmt.format(row.t)}
        {row.live && " (live sample)"}
      </p>
      {kind === "memory" ? (
        <ul className="space-y-0.5 tabular-nums">
          <li>Average {formatBytes(row.avg)}</li>
          {!row.live && row.max !== null && <li>Highest {formatBytes(row.max)}</li>}
        </ul>
      ) : (
        <p className="tabular-nums">{row.cpu === null ? "–" : `${percent(row.cpu)} of a core`}</p>
      )}
    </div>
  );
}

const axisTick = { fill: "var(--color-muted)", fontSize: 11 };

function Stat({ label, value, sub, tone }: { label: string; value: string; sub?: string; tone?: string }) {
  return (
    <div className="min-w-0">
      <dt className="text-[13px] text-muted">{label}</dt>
      <dd className={cn("text-xl font-semibold tracking-tight tabular-nums", tone)}>{value}</dd>
      {sub && <dd className="text-xs text-muted">{sub}</dd>}
    </div>
  );
}

/** The last measurement of every preview instance; each preview runs as its own user and counts toward the app. */
function PreviewsCard({ app, previews }: { app: App; previews: NonNullable<AppResources["previews"]> }) {
  const limit = (app.config.preview_memory_mb || app.config.memory_limit_mb) * mib;
  return (
    <Card>
      <CardHeader
        title="Previews"
        description={`The last measurement of every preview (its own user). The charts below include them.${limit > 0 ? ` A preview restarts above ${formatBytes(limit)}.` : ""}`}
      />
      <CardContent>
        <ul className="divide-y divide-line text-sm">
          {previews.map((p) => (
            <li key={p.slug} className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 py-2">
              <span className="min-w-0 truncate font-mono text-[13px]">{p.slug}</span>
              <span className="flex gap-4 text-[13px] text-muted tabular-nums">
                <span className={cn(limit > 0 && p.rss >= limit && "text-danger")}>{p.processes > 0 ? formatBytes(p.rss) : "not running"}</span>
                {p.processes > 0 && <span>{percent(p.cpu_ratio * 100)} CPU</span>}
                {p.processes > 0 && <span>{formatNumber(p.processes)} processes</span>}
              </span>
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  );
}

/**
 * Resources tab: memory (average and highest RSS of all processes of the app user) and CPU over 1 h, 24 h or 7 days,
 * with the warning and restart limits of the app as lines; refetched every 10 s, the last 5 s samples are added live.
 */
export function ResourcesTab({ app }: { app: App }) {
  const [range, setRange] = useState<ResourceRange>("1h");
  const res = useAppResources(app.id, range);
  const meta = ranges.find((r) => r.value === range) ?? ranges[0];
  const rows = useMemo(() => (res.data ? chartRows(res.data, meta.stepMs) : []), [res.data, meta.stepMs]);
  // A warning or restart line far above the use would squash the chart to a flat line: it is drawn only within 2× the
  // peak (the "Now" card names the values anyway).
  const peak = rows.reduce((m, r) => Math.max(m, r.max ?? 0), 0);
  const overflow = (y: number) => (y <= peak * 2 ? "extendDomain" : "discard");
  const hasData = rows.some((r) => r.avg !== null);
  const warn = app.config.memory_warn_mb * mib;
  const limit = app.config.memory_limit_mb * mib;
  // The last measurement while a process runs.
  const now = app.resources && app.resources.processes > 0 ? app.resources : null;
  const tick = (t: number) => (range === "1h" ? timeFmt.format(t) : dayFmt.format(t));
  const xAxis = (
    <XAxis
      dataKey="t"
      type="number"
      scale="time"
      domain={["dataMin", "dataMax"]}
      tickFormatter={tick}
      tick={axisTick}
      tickLine={false}
      axisLine={{ stroke: "var(--color-line)" }}
      minTickGap={32}
    />
  );

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader title="Now" description="The last measurement (every 5 seconds) of all processes of the app user." />
        <CardContent className="space-y-5">
          <dl className="grid grid-cols-2 gap-x-6 gap-y-4 sm:grid-cols-4">
            <Stat
              label="Memory"
              value={now ? formatBytes(now.rss) : "–"}
              tone={now && limit > 0 && now.rss >= limit ? "text-danger" : now && warn > 0 && now.rss >= warn ? "text-warn" : undefined}
              sub={limit > 0 ? `Restart above ${formatBytes(limit)}` : warn > 0 ? `Warning above ${formatBytes(warn)}` : "No memory limit set"}
            />
            <Stat label="CPU" value={now ? percent(now.cpu_ratio * 100) : "–"} sub="of one core" />
            <Stat label="Processes" value={now ? formatNumber(now.processes) : "0"} sub={`at most ${formatNumber(app.config.limits.processes)}`} />
            <Stat label="Disk" value={formatBytes(app.disk_bytes)} sub="versions and data" />
          </dl>
          {res.data && (
            <div className="border-t border-line pt-4">
              <ContainerMemory c={res.data.container} />
            </div>
          )}
        </CardContent>
      </Card>

      {(res.data?.previews ?? []).length > 0 && <PreviewsCard app={app} previews={res.data?.previews ?? []} />}

      <Card>
        <CardHeader
          title="Memory and CPU"
          description={`Average and highest memory ${meta.what}, in your local time. Live samples are added every 10 seconds.`}
          actions={
            <Tabs value={range} onValueChange={(v) => setRange(v as ResourceRange)}>
              <TabsList aria-label="Range">
                {ranges.map((r) => (
                  <TabsTrigger key={r.value} value={r.value}>
                    {r.label}
                  </TabsTrigger>
                ))}
              </TabsList>
            </Tabs>
          }
        />
        <CardContent className="space-y-6">
          {res.isPending ? (
            <div className="h-60 animate-pulse rounded-md bg-raised" role="status" aria-label="Loading" />
          ) : res.isError ? (
            <ProblemAlert problem={toProblem(res.error)} />
          ) : !hasData ? (
            <p className="grid h-60 place-items-center rounded-lg bg-raised/50 px-3 text-center text-[13px] text-muted">
              No measurements in this range: the app did not run.
            </p>
          ) : (
            <>
              <div role="group" aria-label={`Memory, ${meta.label}`}>
                <h3 className="mb-2 text-sm font-medium">Memory</h3>
                <ComposedChart data={rows} margin={{ top: 12, right: 8, bottom: 0, left: 0 }} accessibilityLayer responsive style={{ width: "100%", height: 220 }}>
                  <CartesianGrid vertical={false} stroke="var(--color-line)" strokeWidth={1} />
                  {xAxis}
                  <YAxis width={76} tickFormatter={(v: number) => formatBytes(v)} tick={axisTick} tickLine={false} axisLine={false} />
                  <Tooltip
                    content={(p: TooltipContentProps) => <ChartTooltip {...p} kind="memory" />}
                    cursor={{ stroke: "var(--color-muted)", strokeOpacity: 0.5 }}
                    isAnimationActive={false}
                  />
                  {warn > 0 && (
                    <ReferenceLine
                      y={warn}
                      ifOverflow={overflow(warn)}
                      stroke="var(--color-warn)"
                      strokeDasharray="4 3"
                      label={{ value: `Warning ${formatBytes(warn)}`, position: "insideTopLeft", fill: "var(--color-warn)", fontSize: 11 }}
                    />
                  )}
                  {limit > 0 && (
                    <ReferenceLine
                      y={limit}
                      ifOverflow={overflow(limit)}
                      stroke="var(--color-danger)"
                      strokeDasharray="4 3"
                      label={{ value: `Restart ${formatBytes(limit)}`, position: "insideTopLeft", fill: "var(--color-danger)", fontSize: 11 }}
                    />
                  )}
                  <Area
                    dataKey="avg"
                    name="Average"
                    type="linear"
                    stroke="var(--color-accent)"
                    strokeWidth={2}
                    fill="var(--color-accent)"
                    fillOpacity={0.14}
                    isAnimationActive={false}
                    connectNulls={false}
                    activeDot={{ r: 3.5, fill: "var(--color-accent)", stroke: "var(--color-surface)", strokeWidth: 2 }}
                  />
                  <Line
                    dataKey="max"
                    name="Highest"
                    type="linear"
                    stroke="var(--color-accent)"
                    strokeOpacity={0.55}
                    strokeWidth={1}
                    strokeDasharray="3 3"
                    dot={false}
                    activeDot={false}
                    isAnimationActive={false}
                    connectNulls={false}
                  />
                </ComposedChart>
                <p className="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
                  <span className="flex items-center gap-1.5">
                    <span className="h-0.5 w-4 bg-accent" aria-hidden />
                    Average
                  </span>
                  <span className="flex items-center gap-1.5">
                    <span className="w-4 border-t border-dashed border-accent opacity-60" aria-hidden />
                    Highest
                  </span>
                </p>
              </div>
              <div role="group" aria-label={`CPU, ${meta.label}`}>
                <h3 className="mb-2 text-sm font-medium">CPU (100% = one core)</h3>
                <LineChart data={rows} margin={{ top: 8, right: 8, bottom: 0, left: 0 }} accessibilityLayer responsive style={{ width: "100%", height: 160 }}>
                  <CartesianGrid vertical={false} stroke="var(--color-line)" strokeWidth={1} />
                  {xAxis}
                  <YAxis width={76} tickFormatter={percent} allowDecimals={false} tick={axisTick} tickLine={false} axisLine={false} />
                  <Tooltip
                    content={(p: TooltipContentProps) => <ChartTooltip {...p} kind="cpu" />}
                    cursor={{ stroke: "var(--color-muted)", strokeOpacity: 0.5 }}
                    isAnimationActive={false}
                  />
                  <Line
                    dataKey="cpu"
                    name="CPU"
                    type="linear"
                    stroke="var(--color-accent)"
                    strokeWidth={2}
                    dot={false}
                    activeDot={{ r: 3.5, fill: "var(--color-accent)", stroke: "var(--color-surface)", strokeWidth: 2 }}
                    isAnimationActive={false}
                    connectNulls={false}
                  />
                </LineChart>
              </div>
            </>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
