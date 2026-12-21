import { ArrowDownRight, ArrowUpRight, Bell, RotateCw } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router";
import { Area, AreaChart, Tooltip, XAxis, YAxis, type TooltipContentProps } from "recharts";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Skeleton } from "../../components/ui/skeleton";
import { cn } from "../../lib/cn";
import { deltaPercent, formatNumber } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { useFleetInstances, useSelection } from "../fleet/lists";
import { useSegmentSplit, type FleetSegment, type Split } from "../analytics/segments/api";
import { alertText, segmentRangeNames, segmentSelection, type SegmentRange } from "../analytics/segments/model";
import { MINUTE_MS, SEGMENT_PARAM } from "../analytics/state";

const compact = new Intl.NumberFormat("en-GB", { notation: "compact", maximumFractionDigits: 1 });
const pointFmt = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

/** The current minute; moves forward every minute, so the card's range ends at the next minute boundary. */
function useMinute(): number {
  const [now, setNow] = useState(() => Math.floor(Date.now() / MINUTE_MS) * MINUTE_MS);
  useEffect(() => {
    const t = window.setInterval(() => setNow(Math.floor(Date.now() / MINUTE_MS) * MINUTE_MS), 15_000);
    return () => window.clearInterval(t);
  }, []);
  return now;
}

function Delta({ cur, prev }: { cur: number; prev: number }) {
  const d = deltaPercent(cur, prev);
  if (d === null || Math.abs(d) < 0.05) return <span className="text-muted">{d === null && cur > 0 ? "Up from 0" : "No change"}</span>;
  const Icon = d > 0 ? ArrowUpRight : ArrowDownRight;
  const n = new Intl.NumberFormat("en-GB", { maximumFractionDigits: Math.abs(d) < 10 ? 1 : 0 }).format(Math.abs(d));
  return (
    <span className="inline-flex items-center gap-0.5 text-muted">
      <Icon className="size-3.5" aria-hidden />
      <span className="sr-only">{d > 0 ? "up" : "down"} </span>
      {n}% <span className="font-normal">vs. the period before</span>
    </span>
  );
}

function Figure({ label, value, prev }: { label: string; value: number | null; prev?: number | null }) {
  return (
    <div className="min-w-0">
      <dt className="text-[13px] text-muted">{label}</dt>
      <dd className="mt-0.5 text-xl font-semibold tracking-tight tabular-nums" title={value === null ? "Not known for this range" : formatNumber(value)}>
        {value === null ? <span className="text-muted">–</span> : compact.format(value)}
      </dd>
      {prev !== undefined && <dd className="mt-0.5 text-xs">{value !== null && prev !== null ? <Delta cur={value} prev={prev} /> : " "}</dd>}
    </div>
  );
}

type Part = { key: string; label: string; value: number; cls: string };

/** The status split as one bar: 2xx, 3xx, 4xx (403 and 404 called out), 5xx; widths are shares of the requests. */
function SplitBar({ split }: { split: Split }) {
  const s = split.status;
  const other4 = s.s4xx - (s.s403 ?? 0) - (s.s404 ?? 0);
  const parts: Part[] = [
    { key: "2", label: "2xx", value: s.s2xx, cls: "bg-ok" },
    { key: "3", label: "3xx", value: s.s3xx, cls: "bg-accent" },
    ...(s.s403 !== null && s.s404 !== null
      ? [
          { key: "403", label: "403", value: s.s403, cls: "bg-warn/70" },
          { key: "404", label: "404", value: s.s404, cls: "bg-warn/45" },
          { key: "4", label: "other 4xx", value: Math.max(0, other4), cls: "bg-warn" },
        ]
      : [{ key: "4", label: "4xx", value: s.s4xx, cls: "bg-warn" }]),
    { key: "5", label: "5xx", value: s.s5xx, cls: "bg-danger" },
  ];
  const total = parts.reduce((n, p) => n + p.value, 0);
  const pct = (v: number) => (total > 0 ? (v / total) * 100 : 0);
  const fmt = (v: number) => `${new Intl.NumberFormat("en-GB", { maximumFractionDigits: pct(v) < 10 ? 1 : 0 }).format(pct(v))} %`;
  return (
    <div>
      <div className="flex h-2 overflow-hidden rounded-full bg-raised" role="img" aria-label={parts.map((p) => `${p.label} ${fmt(p.value)}`).join(", ")}>
        {parts.map((p) => (p.value > 0 ? <span key={p.key} className={cn("h-full", p.cls)} style={{ width: `${pct(p.value)}%` }} /> : null))}
      </div>
      <ul className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-xs" aria-hidden>
        {parts.map((p) => (
          <li key={p.key} className="flex items-center gap-1.5" title={`${formatNumber(p.value)} requests`}>
            <span className={cn("size-2 rounded-full", p.cls)} />
            <span className="text-muted">{p.label}</span>
            <span className="tabular-nums">{fmt(p.value)}</span>
          </li>
        ))}
      </ul>
      {(s.s403 === null || s.s404 === null) && <p className="mt-1 text-[11px] text-muted">403 and 404 need single stored requests, which are not kept for the whole range.</p>}
    </div>
  );
}

type ChartPoint = { i: number; t: number; requests: number; previous?: number };

function ChartTooltip({ active, payload }: TooltipContentProps) {
  const p = active ? (payload?.[0]?.payload as ChartPoint | undefined) : undefined;
  if (!p) return null;
  return (
    <div className="rounded-md border border-line bg-surface px-2.5 py-1.5 text-xs shadow-md">
      <p className="text-muted">{pointFmt.format(p.t)}</p>
      <p className="mt-0.5 font-medium tabular-nums">{formatNumber(p.requests)} requests</p>
      {p.previous !== undefined && <p className="text-muted tabular-nums">{formatNumber(p.previous)} the period before</p>}
    </div>
  );
}

/** Requests per bucket; with compare the period before as a dashed line on the same buckets. */
function SmallChart({ split }: { split: Split }) {
  const data = useMemo<ChartPoint[]>(() => {
    const prev = split.previous?.points ?? [];
    return (split.points ?? []).map((p, i) => ({ i, t: p.t, requests: p.requests, ...(split.previous ? { previous: prev[i]?.requests ?? 0 } : {}) }));
  }, [split]);
  if (data.length === 0) return null;
  return (
    <div role="img" aria-label={`Requests over time: ${formatNumber(split.requests)} in total`} className="text-accent">
      <AreaChart responsive data={data} style={{ width: "100%", height: 56 }} margin={{ top: 4, right: 2, bottom: 0, left: 2 }} accessibilityLayer={false}>
        <XAxis dataKey="i" hide />
        <YAxis hide domain={[0, "dataMax"]} />
        <Tooltip content={ChartTooltip} cursor={{ stroke: "currentColor", strokeOpacity: 0.35 }} isAnimationActive={false} />
        {split.previous && <Area type="monotone" dataKey="previous" stroke="var(--color-muted)" strokeWidth={1.5} strokeDasharray="4 3" fill="none" isAnimationActive={false} />}
        <Area type="monotone" dataKey="requests" stroke="currentColor" strokeWidth={2} fill="currentColor" fillOpacity={0.12} isAnimationActive={false} />
      </AreaChart>
    </div>
  );
}

/**
 * The dashboard card of a pinned saved filter: requests, visitors, the status split and a small chart over its range,
 * compared with the period before when the filter says so. A fleet saved filter follows the selector (All adds up
 * every instance), a local one shows the instance that stores it (named under All). Clicking opens the request list
 * with the saved filter on that selection.
 */
export function SegmentCard({ segment }: { segment: FleetSegment }) {
  const now = useMinute();
  const fleet = useFleetInstances();
  const sel = useSelection();
  const split = useSegmentSplit(segment, now);
  // The request list applies the saved filter on the instance it shows here (the selector stays in the link).
  const on = segmentSelection(segment, fleet.isController) ?? sel.value;
  const to = `/analytics/requests?${on === "all" ? "" : `instance=${encodeURIComponent(on)}&`}${SEGMENT_PARAM}=${encodeURIComponent(segment.id)}`;
  const named = fleet.isController && sel.value === "all" && !segment.fleet;
  const d = split.data;
  return (
    <Card>
      <CardHeader
        title={
          <span className="flex items-center gap-2">
            <span className="truncate">{segment.name}</span>
            {segment.fleet && (
              <Badge tone="accent" className="px-1.5 py-0 text-[11px]">
                Fleet
              </Badge>
            )}
            {named && <span className="truncate text-xs font-normal text-muted">{segment._instanceName}</span>}
          </span>
        }
        description={
          <>
            {segmentRangeNames[segment.range as SegmentRange] ?? segment.range}
            {segment.compare && ", compared with the period before"}
            {segment.alert?.enabled && (
              <span className="mt-0.5 flex items-center gap-1">
                <Bell className="size-3.5" aria-hidden />
                Alert: {alertText(segment.alert)}
              </span>
            )}
          </>
        }
        actions={
          <Link to={to} className="text-[13px] font-medium text-accent hover:underline">
            Show requests
          </Link>
        }
      />
      <CardContent className="space-y-4">
        <InstanceBanners instances={split.instances} what="analytics" />
        {split.isPending ? (
          <div className="space-y-3" role="status" aria-label="Loading">
            <Skeleton className="h-12 w-2/3" />
            <Skeleton className="h-2 w-full" />
            <Skeleton className="h-14 w-full" />
          </div>
        ) : split.isError || !d ? (
          <div className="space-y-3">
            <ProblemAlert problem={toProblem(split.error)} />
            <Button variant="secondary" size="sm" onClick={() => split.refetch()} pending={split.isFetching}>
              <RotateCw aria-hidden />
              Try again
            </Button>
          </div>
        ) : (
          <Link to={to} className="-m-2 block space-y-4 rounded-lg p-2 hover:bg-raised/50" aria-label={`Show the requests of ${segment.name}`}>
            <dl className="grid grid-cols-2 gap-x-6">
              <Figure label="Requests" value={d.requests} prev={d.previous ? d.previous.requests : undefined} />
              <Figure label="Unique visitors" value={d.visitors} prev={d.previous ? d.previous.visitors : undefined} />
            </dl>
            <SplitBar split={d} />
            <SmallChart split={d} />
          </Link>
        )}
      </CardContent>
    </Card>
  );
}
