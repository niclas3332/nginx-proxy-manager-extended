import { useMemo } from "react";
import { Link } from "react-router";
import { Bar, BarChart, CartesianGrid, Tooltip, XAxis, YAxis, type TooltipContentProps } from "recharts";
import { formatNumber } from "../../lib/format";
import { SLOTS } from "../analytics/components/TimeseriesChart";
import { rejectionHelp, rejectionLabel } from "./labels";
import type { ThreatSeries } from "./merge";

const hourFmt = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", timeZone: "UTC" });
const dayFmt = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });

/** UTC bucket label of a step. */
export function bucketFormat(step: "hour" | "day"): Intl.DateTimeFormat {
  return step === "day" ? dayFmt : hourFmt;
}

/**
 * Refused requests per bucket, stacked by block class (UTC buckets). The legend lists every class with its total; a
 * total opens the request list filtered on the class (href).
 */
export function RejectionsChart({ series, step, href }: { series: ThreatSeries[]; step: "hour" | "day"; href: (cls: string) => string }) {
  const classes = series.map((s) => s.class);
  const rows = useMemo(() => {
    const byT = new Map<number, Record<string, number>>();
    for (const s of series) for (const p of s.points ?? []) byT.set(p.t, { ...byT.get(p.t), t: p.t, [s.class]: p.count });
    return [...byT.values()].sort((a, b) => a.t - b.t);
  }, [series]);
  const fmt = bucketFormat(step);
  if (rows.length === 0 || classes.length === 0) return <p className="py-8 text-center text-[13px] text-muted">npme refused no request in this range.</p>;
  return (
    <div>
      <div className="h-60 w-full" role="img" aria-label="Refused requests over time by reason">
        <BarChart responsive style={{ width: "100%", height: 240 }} data={rows} margin={{ top: 8, right: 8, bottom: 0, left: 0 }}>
          <CartesianGrid vertical={false} stroke="var(--color-line)" />
          <XAxis dataKey="t" tickFormatter={(t: number) => fmt.format(t)} tick={{ fontSize: 11 }} minTickGap={32} />
          <YAxis width={44} allowDecimals={false} tick={{ fontSize: 11 }} tickFormatter={(n: number) => formatNumber(n)} />
          <Tooltip content={(p: TooltipContentProps) => <Hover p={p} fmt={fmt} />} />
          {classes.map((c, i) => (
            <Bar key={c} dataKey={c} stackId="refused" fill={SLOTS[i % SLOTS.length]} isAnimationActive={false} />
          ))}
        </BarChart>
      </div>
      <ul className="mt-3 flex flex-wrap gap-x-4 gap-y-1.5 text-[13px]" aria-label="Refused requests by reason">
        {series.map((s, i) => (
          <li key={s.class} className="flex items-center gap-1.5">
            <span className="size-2.5 shrink-0 rounded-sm" style={{ background: SLOTS[i % SLOTS.length] }} aria-hidden />
            <span title={rejectionHelp(s.class)}>{rejectionLabel(s.class)}</span>
            <Link to={href(s.class)} className="font-medium tabular-nums text-accent hover:underline" title={`Show the requests refused by ${rejectionLabel(s.class)}`}>
              {formatNumber(s.total)}
            </Link>
          </li>
        ))}
      </ul>
    </div>
  );
}

function Hover({ p, fmt }: { p: TooltipContentProps; fmt: Intl.DateTimeFormat }) {
  if (!p.active || !p.payload?.length) return null;
  const t = p.payload[0].payload.t as number;
  return (
    <div className="rounded-md border border-line bg-surface px-2.5 py-1.5 text-xs shadow-md">
      <p className="mb-1 text-muted">{fmt.format(t)} UTC</p>
      {p.payload.map((e) => (
        <p key={String(e.dataKey)} className="tabular-nums">
          {rejectionLabel(String(e.dataKey))}: {formatNumber(Number(e.value))}
        </p>
      ))}
    </div>
  );
}
