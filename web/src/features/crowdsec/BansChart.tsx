import { useMemo } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Tooltip,
  XAxis,
  YAxis,
  type TooltipContentProps,
} from "recharts";
import { formatNumber } from "../../lib/format";
import { SLOTS } from "../analytics/components/TimeseriesChart";
import { originLabel, type MergedAnalytics } from "./merge";

const hour = new Intl.DateTimeFormat("en-GB", {
  day: "numeric",
  month: "short",
  hour: "2-digit",
  minute: "2-digit",
  timeZone: "UTC",
});
const day = new Intl.DateTimeFormat("en-GB", {
  day: "numeric",
  month: "short",
  timeZone: "UTC",
});

/** New bans per bucket, stacked by origin class (UTC buckets). */
export function BansChart({ data }: { data: MergedAnalytics }) {
  const classes = data.bansOverTime.map((s) => s.origin_class);
  const rows = useMemo(() => {
    const byT = new Map<number, Record<string, number>>();
    for (const s of data.bansOverTime) {
      for (const p of s.points)
        byT.set(p.t, { ...byT.get(p.t), t: p.t, [s.origin_class]: p.count });
    }
    return [...byT.values()].sort((a, b) => a.t - b.t);
  }, [data]);
  const fmt = data.step === "day" ? day : hour;
  if (rows.length === 0 || classes.length === 0)
    return (
      <p className="py-8 text-center text-[13px] text-muted">
        No new bans in this range.
      </p>
    );
  return (
    <div>
      <div
        className="h-56 w-full"
        role="img"
        aria-label="New bans over time by origin"
      >
        <BarChart
          responsive
          style={{ width: "100%", height: 224 }}
          data={rows}
          margin={{ top: 8, right: 8, bottom: 0, left: 0 }}
        >
          <CartesianGrid vertical={false} stroke="var(--color-line)" />
          <XAxis
            dataKey="t"
            tickFormatter={(t: number) => fmt.format(t)}
            tick={{ fontSize: 11 }}
            minTickGap={32}
          />
          <YAxis
            width={40}
            allowDecimals={false}
            tick={{ fontSize: 11 }}
            tickFormatter={(n: number) => formatNumber(n)}
          />
          <Tooltip
            content={(p: TooltipContentProps) => (
              <Hover p={p} fmt={fmt} />
            )}
          />
          {classes.map((c, i) => (
            <Bar
              key={c}
              dataKey={c}
              stackId="bans"
              fill={SLOTS[i % SLOTS.length]}
              isAnimationActive={false}
            />
          ))}
        </BarChart>
      </div>
      <ul className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[12px] text-muted">
        {classes.map((c, i) => (
          <li key={c} className="flex items-center gap-1.5">
            <span
              className="size-2.5 rounded-sm"
              style={{ background: SLOTS[i % SLOTS.length] }}
              aria-hidden
            />
            {originLabel(c)}
          </li>
        ))}
      </ul>
    </div>
  );
}

function Hover({
  p,
  fmt,
}: {
  p: TooltipContentProps;
  fmt: Intl.DateTimeFormat;
}) {
  if (!p.active || !p.payload?.length) return null;
  const t = p.payload[0].payload.t as number;
  return (
    <div className="rounded-md border border-line bg-surface px-2.5 py-1.5 text-xs shadow-md">
      <p className="mb-1 text-muted">{fmt.format(t)} UTC</p>
      {p.payload.map((e) => (
        <p key={String(e.dataKey)} className="tabular-nums">
          {originLabel(String(e.dataKey))}: {formatNumber(Number(e.value))}
        </p>
      ))}
    </div>
  );
}
