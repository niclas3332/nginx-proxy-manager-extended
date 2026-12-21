import { ArrowLeft, Gauge } from "lucide-react";
import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { CartesianGrid, Line, LineChart, Tooltip, XAxis, YAxis, type TooltipContentProps } from "recharts";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Select } from "../../components/ui/select";
import { cn } from "../../lib/cn";
import { formatNumber } from "../../lib/format";
import { InstanceProvider } from "../fleet/instance";
import { useFleetInstances, useSelection } from "../fleet/lists";
import { useInstance } from "../fleet/context";
import { useSystemHistory, useSystemStatus, type SystemRange, type SystemSample, type SystemStatus } from "./api";
import { FleetSystemTable } from "./FleetSystemTable";
import { bytesOrDash, formatPct, formatUptime, levelBar, levelOf, levelText, percentOf, ramPercent, formatBytes } from "./format";

/**
 * System page: the whole fleet under "All" on a controller, else one instance (this one, or the one in the path).
 * Under All, ?view=local shows this controller on its own (its row in the fleet table; the selection stays All).
 */
export function SystemPage() {
  const instance = useInstance();
  const fleet = useFleetInstances();
  const sel = useSelection();
  const [params] = useSearchParams();
  if (instance === null) {
    if (sel.pending) return null;
    if (fleet.isController && sel.value === "all" && params.get("view") === "local") {
      return (
        <>
          <Link to="/system" className="mb-3 inline-flex items-center gap-1.5 rounded text-sm text-muted hover:text-ink">
            <ArrowLeft className="size-4" aria-hidden />
            All instances
          </Link>
          <OneInstance />
        </>
      );
    }
    if (fleet.isController && sel.value === "all") {
      return (
        <>
          <PageHeader title="System" description="CPU, memory, disk and nginx of every instance." />
          <FleetSystemTable />
        </>
      );
    }
    if (sel.value !== "all" && sel.value !== "local") {
      return (
        <InstanceProvider value={sel.value}>
          <OneInstance />
        </InstanceProvider>
      );
    }
  }
  return <OneInstance />;
}

function Tile({ label, value, percent, children }: { label: string; value?: string; percent?: number | null; children?: React.ReactNode }) {
  const level = levelOf(percent ?? null);
  return (
    <Card className="p-4">
      <p className="text-xs font-medium text-muted">{label}</p>
      {value !== undefined && <p className={cn("mt-1 text-2xl font-semibold tabular-nums", levelText[level])}>{value}</p>}
      {percent !== undefined && percent !== null && (
        <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-raised" role="presentation">
          <div className={cn("h-full rounded-full", levelBar[level])} style={{ width: `${percent}%` }} />
        </div>
      )}
      <div className="mt-2 space-y-0.5 text-xs text-muted">{children}</div>
    </Card>
  );
}

function nginxValue(n: number, unit = ""): string {
  return n < 0 ? "—" : `${formatNumber(n)}${unit}`;
}

function Tiles({ s, nginxOk }: { s: SystemStatus; nginxOk: boolean }) {
  const c = s.current;
  const ram = ramPercent(c.mem_working_set, c.mem_limit, c.host_mem_total);
  const diskTotal = c.disk_used + c.disk_free;
  const disk = percentOf(c.disk_used, diskTotal);
  const sizes = s.sizes;
  const sizeRows: [string, number][] = [
    ["Analytics DB", sizes.analytics_db],
    ["Sites", sizes.sites],
    ["Apps", sizes.apps],
    ["Backups", sizes.backups],
    ["Certificates", sizes.certs],
  ];
  const queues = Object.entries(c.queues ?? {});
  const dropped = Object.entries(c.dropped ?? {});
  return (
    <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
      <Tile label="CPU" value={formatPct(c.cpu_percent)} percent={c.cpu_percent}>
        <p>
          Load {c.load1.toFixed(2)} / {c.load5.toFixed(2)} / {c.load15.toFixed(2)} (1 / 5 / 15 min)
        </p>
      </Tile>
      <Tile label="RAM" value={formatPct(ram)} percent={ram}>
        <p>
          {formatBytes(c.mem_working_set)} of {c.mem_limit > 0 ? `${formatBytes(c.mem_limit)} limit` : "no container limit"}
        </p>
        <p>
          Host: {formatBytes(c.host_mem_available)} free of {formatBytes(c.host_mem_total)}
        </p>
      </Tile>
      <Tile label="Disk (data volume)" value={formatPct(disk)} percent={disk}>
        <p>
          {bytesOrDash(c.disk_used)} used, {bytesOrDash(c.disk_free)} free
        </p>
        {sizes.at > 0 && (
          <table className="mt-1 w-full">
            <tbody>
              {sizeRows.map(([k, v]) => (
                <tr key={k}>
                  <td>{k}</td>
                  <td className="text-right tabular-nums">{formatBytes(v)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Tile>
      <Tile label="nginx" value={nginxOk ? nginxValue(c.nginx_active) : "—"}>
        {nginxOk ? (
          <>
            <p>Active connections</p>
            <p>
              {nginxValue(c.nginx_req_per_sec)} requests/s, {nginxValue(c.nginx_workers)} workers
            </p>
          </>
        ) : (
          <p>Not available in this nginx build</p>
        )}
      </Tile>
      <Tile label="npme" value={s.version}>
        <p>Up {formatUptime(s.uptime_seconds)}</p>
        <p>
          {formatNumber(c.goroutines)} goroutines, {c.open_fds < 0 ? "—" : formatNumber(c.open_fds)} open files
        </p>
      </Tile>
      <Tile label="Queues and drops">
        {queues.map(([name, q]) => {
          const p = percentOf(q.len, q.cap);
          return (
            <div key={name}>
              <div className="flex justify-between">
                <span>{name}</span>
                <span className="tabular-nums">
                  {formatNumber(q.len)} / {formatNumber(q.cap)}
                </span>
              </div>
              <div className="mt-0.5 h-1.5 overflow-hidden rounded-full bg-raised" role="presentation">
                <div className={cn("h-full rounded-full", levelBar[levelOf(p)])} style={{ width: `${p ?? 0}%` }} />
              </div>
            </div>
          );
        })}
        <p className="pt-1">
          Dropped per minute:{" "}
          {dropped.length === 0 ? "none" : dropped.map(([k, v]) => `${k} ${formatNumber(v)}`).join(", ")}
        </p>
      </Tile>
    </div>
  );
}

const rangeOptions = [
  { value: "1h", label: "Last hour" },
  { value: "24h", label: "Last 24 hours" },
  { value: "7d", label: "Last 7 days" },
];

type Row = { t: number; cpu: number; ram: number | null; disk: number | null; req: number | null };

function toRows(samples: SystemSample[]): Row[] {
  return samples.map((x) => ({
    t: x.ts,
    cpu: x.cpu_percent,
    ram: ramPercent(x.mem_working_set, x.mem_limit, x.host_mem_total),
    disk: percentOf(x.disk_used, x.disk_used + x.disk_free),
    req: x.nginx_req_per_sec < 0 ? null : x.nginx_req_per_sec,
  }));
}

const axisTick = { fill: "var(--color-muted)", fontSize: 11 };
const timeFmt = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" });
const dayFmt = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

function MiniChart({ title, rows, field, percent, range }: { title: string; rows: Row[]; field: "cpu" | "ram" | "disk" | "req"; percent: boolean; range: SystemRange }) {
  const fmt = range === "1h" ? timeFmt : dayFmt;
  const value = (n: number) => (percent ? `${n.toFixed(1)}%` : `${formatNumber(Math.round(n * 10) / 10)}/s`);
  return (
    <div role="group" aria-label={title}>
      <h3 className="mb-2 text-sm font-medium">{title}</h3>
      <LineChart data={rows} margin={{ top: 8, right: 8, bottom: 0, left: 0 }} accessibilityLayer responsive style={{ width: "100%", height: 160 }}>
        <CartesianGrid vertical={false} stroke="var(--color-line)" strokeWidth={1} />
        <XAxis dataKey="t" type="number" scale="time" domain={["dataMin", "dataMax"]} tickFormatter={(t: number) => fmt.format(t)} tick={axisTick} tickLine={false} axisLine={false} minTickGap={40} />
        <YAxis width={52} domain={percent ? [0, 100] : [0, "auto"]} tickFormatter={(n: number) => (percent ? `${n}%` : String(n))} tick={axisTick} tickLine={false} axisLine={false} />
        <Tooltip
          content={(p: TooltipContentProps) => {
            const row = p.payload?.[0]?.payload as Row | undefined;
            const v = row?.[field];
            if (!p.active || !row || v === null || v === undefined) return null;
            return (
              <div className="rounded-md border border-line bg-surface px-2.5 py-2 text-xs shadow-md">
                <p className="text-muted">{dayFmt.format(row.t)}</p>
                <p className="font-medium tabular-nums">{value(v)}</p>
              </div>
            );
          }}
          cursor={{ stroke: "var(--color-muted)", strokeOpacity: 0.5 }}
          isAnimationActive={false}
        />
        <Line dataKey={field} type="linear" stroke="var(--color-accent)" strokeWidth={2} dot={false} isAnimationActive={false} connectNulls={false} />
      </LineChart>
    </div>
  );
}

function Charts({ historyAvailable, nginxOk }: { historyAvailable: boolean; nginxOk: boolean }) {
  const [range, setRange] = useState<SystemRange>("1h");
  const history = useSystemHistory(range, historyAvailable);
  return (
    <Card className="mt-4">
      <CardHeader
        title="History"
        actions={
          <Select aria-label="Range" value={range} onValueChange={(v) => setRange(v as SystemRange)} options={rangeOptions} />
        }
      />
      <CardContent>
        {!historyAvailable ? (
          <p className="text-sm text-muted">History needs analytics storage.</p>
        ) : (
          <QueryState query={history} isEmpty={(h) => !h.samples?.length} empty={<p className="text-sm text-muted">No samples yet.</p>}>
            {(h) => {
              const rows = toRows(h.samples ?? []);
              return (
                <div className="grid gap-6 md:grid-cols-2">
                  <MiniChart title="CPU" rows={rows} field="cpu" percent range={range} />
                  <MiniChart title="RAM" rows={rows} field="ram" percent range={range} />
                  <MiniChart title="Disk" rows={rows} field="disk" percent range={range} />
                  {nginxOk && <MiniChart title="nginx requests per second" rows={rows} field="req" percent={false} range={range} />}
                </div>
              );
            }}
          </QueryState>
        )}
      </CardContent>
    </Card>
  );
}

function OneInstance() {
  const status = useSystemStatus();
  const fleet = useFleetInstances();
  const instance = useInstance();
  const name = fleet.nameOf(instance);
  return (
    <>
      <PageHeader
        title="System"
        description={
          <>
            <Gauge className="mr-1 inline size-3.5" aria-hidden />
            Resource use of {fleet.isController ? name : "this instance"}.
          </>
        }
      />
      <QueryState query={status}>
        {(s) => (
          <>
            <Tiles s={s} nginxOk={s.nginx_status_available} />
            <Charts historyAvailable={s.history_available} nginxOk={s.nginx_status_available} />
          </>
        )}
      </QueryState>
    </>
  );
}
