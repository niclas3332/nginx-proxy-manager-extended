import { ArrowLeft, Pause, Pencil, Play, RefreshCw, SearchX, Trash2 } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { Area, AreaChart, CartesianGrid, Tooltip, XAxis, YAxis, type TooltipContentProps } from "recharts";
import { Link, useNavigate, useParams } from "react-router";
import { ApiError } from "../../api/client";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Skeleton, SkeletonRows } from "../../components/ui/skeleton";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { toast } from "../../components/ui/toast";
import { formatDateTime, formatMs, formatNumber, formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { useInstance, useInstancePath, useListPath } from "../fleet/instance";
import {
  useCheckMonitor,
  invalidateAfterMonitorDeleted,
  useDeleteMonitor,
  useHistory,
  useHostNames,
  useMonitor,
  useResults,
  useSetMonitorEnabled,
  useUptimeSettings,
  type HistoryPoint,
  type HistoryRange,
  type UptimeResult,
} from "./api";
import { IncidentList } from "./IncidentsTab";
import { LocationsCard } from "./LocationsCard";
import { formatUptime, targetOf, typeLabels, type Monitor } from "./model";
import { IcmpBanner } from "./MonitorsTab";
import { StateBadge, stateLabel } from "./StateBadge";

const hourMs = 3600_000;

function BackLink() {
  const listPath = useListPath();
  return (
    <Link to={listPath("/uptime")} className="mb-3 inline-flex items-center gap-1.5 rounded text-sm text-muted hover:text-ink">
      <ArrowLeft className="size-4" aria-hidden />
      Uptime
    </Link>
  );
}

/** Scope check for one monitor: through its host, or on all resources for a monitor without host. */
function useCanMonitor() {
  const can = useCan();
  return (scope: string, m: Monitor) => (m.host_id ? can(scope, "host", m.host_id) : can(scope, "*"));
}

function Tile({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0 px-5 py-4">
      <dt className="text-[13px] text-muted">{label}</dt>
      <dd className="mt-1 text-2xl font-semibold tracking-tight tabular-nums">{children}</dd>
    </div>
  );
}

/** Uptime of the last 365 days, summed from the daily history. */
function YearUptime({ id }: { id: string }) {
  const history = useHistory(id, "365d");
  if (history.isPending) return <Skeleton className="h-8 w-20" />;
  if (history.isError) return <span className="text-muted">—</span>;
  let checks = 0;
  let down = 0;
  for (const p of history.data.points ?? []) {
    checks += p.checks;
    down += p.down;
  }
  return <>{formatUptime(checks === 0 ? null : ((checks - down) * 100) / checks)}</>;
}

function UptimeTiles({ m }: { m: Monitor }) {
  return (
    <Card aria-label="Uptime" className="overflow-hidden">
      <dl className="grid grid-cols-2 py-1 sm:grid-cols-4">
        <Tile label="Uptime 24 hours">{formatUptime(m.uptime.h24)}</Tile>
        <Tile label="7 days">{formatUptime(m.uptime.d7)}</Tile>
        <Tile label="30 days">{formatUptime(m.uptime.d30)}</Tile>
        <Tile label="365 days">
          <YearUptime id={m.id} />
        </Tile>
      </dl>
    </Card>
  );
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[7.5rem_minmax(0,1fr)] gap-3 py-2.5">
      <dt className="text-[13px] text-muted">{label}</dt>
      <dd className="min-w-0 text-sm break-words">{children}</dd>
    </div>
  );
}

function intervalText(seconds: number): string {
  if (seconds % 3600 === 0) return `${seconds / 3600} h`;
  if (seconds % 60 === 0) return `${seconds / 60} min`;
  return `${seconds} s`;
}

function DetailsCard({ m, hostName }: { m: Monitor; hostName: string | null }) {
  const instancePath = useInstancePath();
  return (
    <Card>
      <CardHeader title="Details" />
      <CardContent className="py-1">
        <dl className="divide-y divide-line">
          <Row label="Type">{typeLabels[m.type]}</Row>
          <Row label="Target">
            <span className={m.type === "passive" || m.type === "traffic" ? undefined : "font-mono text-[13px]"}>{targetOf(m)}</span>
          </Row>
          {m.host_id && (
            <Row label="Host">
              {hostName !== null ? (
                <Link to={instancePath(`/hosts/${m.host_id}`)} className="text-accent underline-offset-2 hover:underline">
                  {hostName}
                </Link>
              ) : (
                <span className="font-mono text-[13px] text-muted">{m.host_id}</span>
              )}
            </Row>
          )}
          {m.type === "passive" && m.passive ? (
            <Row label="Traffic">
              {m.passive_window
                ? `Last ${m.passive.window_minutes} min: ${formatNumber(m.passive_window.requests)} ${m.passive_window.requests === 1 ? "request" : "requests"}, ${formatNumber(m.passive_window.errors)} ${m.passive_window.errors === 1 ? "error" : "errors"}`
                : "No traffic data yet"}
            </Row>
          ) : m.type === "traffic" && m.traffic ? (
            <Row label="Rule">
              Down below {m.traffic.min_percent} % of the usual traffic, judged from {formatNumber(m.traffic.min_baseline ?? 100)} usual
              requests per hour
            </Row>
          ) : (
            <Row label="Last response">{m.last_ms >= 0 ? formatMs(m.last_ms) : <span className="text-muted">–</span>}</Row>
          )}
          {m.http && ((m.http.headers ?? []).length > 0 || m.http.basic_auth_user) && (
            <Row label="Sends">
              {[
                ...(m.http.headers ?? []).map((h) => (h.secret ? `${h.name} (secret)` : h.name)),
                ...(m.http.basic_auth_user ? [`basic auth as ${m.http.basic_auth_user}`] : []),
              ].join(", ")}
            </Row>
          )}
          <Row label="Last check">
            {m.last_check_at ? (
              <span title={formatDateTime(m.last_check_at)}>{formatRelative(m.last_check_at)}</span>
            ) : (
              <span className="text-muted">Not yet</span>
            )}
          </Row>
          {m.last_error && <Row label="Last error">{m.last_error}</Row>}
          {m.cert_not_after && <Row label="Certificate expires">{formatDateTime(m.cert_not_after)}</Row>}
          <Row label="Schedule">
            Every {intervalText(m.interval_seconds)}
            {m.type !== "passive" && m.type !== "traffic" && `, timeout ${m.timeout_seconds} s`}; down after {m.failure_threshold} failed{" "}
            {m.failure_threshold === 1 ? "check" : "checks"} in a row
          </Row>
          <Row label="Notification">{m.severity === "critical" ? "Critical: sent at once, also during quiet hours" : "Warning"}</Row>
        </dl>
      </CardContent>
    </Card>
  );
}

type ChartRow = { t: number; avg: number | null; max: number | null; uptime: number | null; checks: number };

const chartRanges: { value: HistoryRange; label: string; hours: number }[] = [
  { value: "24h", label: "24h", hours: 24 },
  { value: "7d", label: "7d", hours: 24 * 7 },
  { value: "30d", label: "30d", hours: 24 * 30 },
  { value: "90d", label: "90d", hours: 0 },
];

/** Hourly ranges get one row per UTC hour (hours without checks are gaps); daily ranges keep the points as they are. */
function chartRows(points: HistoryPoint[], bucket: "hour" | "day", hours: number, now: number): ChartRow[] {
  const row = (t: number, p: HistoryPoint | undefined): ChartRow => ({
    t,
    avg: p?.avg_ms ?? null,
    max: p?.max_ms ?? null,
    uptime: p?.uptime ?? null,
    checks: p?.checks ?? 0,
  });
  if (bucket === "day" || hours === 0) return points.map((p) => row(Date.parse(p.start), p));
  const byStart = new Map(points.map((p) => [Date.parse(p.start), p]));
  const last = Math.floor(now / hourMs) * hourMs;
  return Array.from({ length: hours }, (_, i) => {
    const t = last - (hours - 1 - i) * hourMs;
    return row(t, byStart.get(t));
  });
}

const timeFmt = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" });
const dayFmt = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short" });
const dayTimeFmt = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

function ChartTooltip({ active, payload, bucket }: TooltipContentProps & { bucket: "hour" | "day" }) {
  if (!active || !payload?.length) return null;
  const r = payload[0]?.payload as ChartRow | undefined;
  if (!r) return null;
  return (
    <div className="rounded-md border border-line bg-surface px-2.5 py-2 text-xs shadow-md">
      <p className="mb-1 text-muted">{bucket === "day" ? dayFmt.format(r.t) : dayTimeFmt.format(r.t)}</p>
      {r.checks === 0 ? (
        <p>No checks</p>
      ) : (
        <ul className="space-y-0.5 tabular-nums">
          <li>Average {r.avg === null ? "—" : formatMs(r.avg)}</li>
          <li>Slowest {r.max === null ? "—" : formatMs(r.max)}</li>
          <li>Uptime {formatUptime(r.uptime)}</li>
          <li>
            {formatNumber(r.checks)} {r.checks === 1 ? "check" : "checks"}
          </li>
        </ul>
      )}
    </div>
  );
}

function ResponseChart({ m }: { m: Monitor }) {
  const [range, setRange] = useState<HistoryRange>("24h");
  const history = useHistory(m.id, range);
  const hours = chartRanges.find((r) => r.value === range)?.hours ?? 0;
  const bucket = history.data?.bucket ?? "hour";
  const rows = useMemo(
    () => (history.data ? chartRows(history.data.points ?? [], history.data.bucket, hours, history.dataUpdatedAt) : []),
    [history.data, history.dataUpdatedAt, hours],
  );
  const hasData = rows.some((r) => r.avg !== null);
  const title = m.type === "passive" ? "Upstream response time" : "Response time";
  return (
    <Card>
      <CardHeader
        title={title}
        description={bucket === "day" ? "Average per day." : "Average per hour, in your local time."}
        actions={
          <Tabs value={range} onValueChange={(v) => setRange(v as HistoryRange)}>
            <TabsList aria-label="Range">
              {chartRanges.map((r) => (
                <TabsTrigger key={r.value} value={r.value}>
                  {r.label}
                </TabsTrigger>
              ))}
            </TabsList>
          </Tabs>
        }
      />
      <CardContent>
        {history.isPending ? (
          <div className="h-60 animate-pulse rounded-md bg-raised" role="status" aria-label="Loading" />
        ) : history.isError ? (
          <ProblemAlert problem={toProblem(history.error)} />
        ) : !hasData ? (
          <p className="grid h-60 place-items-center rounded-lg bg-raised/50 px-3 text-center text-[13px] text-muted">
            No response times in this range.
          </p>
        ) : (
          <div role="group" aria-label={`${title}, ${range}`}>
            <AreaChart
              data={rows}
              margin={{ top: 8, right: 8, bottom: 0, left: 0 }}
              accessibilityLayer
              responsive
              style={{ width: "100%", height: 240 }}
            >
              <CartesianGrid vertical={false} stroke="var(--color-line)" strokeWidth={1} />
              <XAxis
                dataKey="t"
                type="number"
                scale="time"
                domain={["dataMin", "dataMax"]}
                tickFormatter={(t: number) => (bucket === "day" || hours > 24 ? dayFmt.format(t) : timeFmt.format(t))}
                tick={{ fill: "var(--color-muted)", fontSize: 11 }}
                tickLine={false}
                axisLine={{ stroke: "var(--color-line)" }}
                minTickGap={24}
              />
              <YAxis
                width={60}
                tickFormatter={(v: number) => formatMs(v)}
                tick={{ fill: "var(--color-muted)", fontSize: 11 }}
                tickLine={false}
                axisLine={false}
              />
              <Tooltip
                content={(p: TooltipContentProps) => <ChartTooltip {...p} bucket={bucket} />}
                cursor={{ stroke: "var(--color-muted)", strokeOpacity: 0.5 }}
                isAnimationActive={false}
              />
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
                // A value between two gaps draws no line: show it as a dot.
                dot={(p: { cx?: number; cy?: number; index?: number }) => {
                  const i = p.index ?? -1;
                  const lone = rows[i]?.avg != null && rows[i - 1]?.avg == null && rows[i + 1]?.avg == null;
                  return lone ? <circle key={i} cx={p.cx} cy={p.cy} r={2.5} fill="var(--color-accent)" /> : <g key={i} />;
                }}
                activeDot={{ r: 3.5, fill: "var(--color-accent)", stroke: "var(--color-surface)", strokeWidth: 2 }}
              />
            </AreaChart>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function ResultsTable({ results }: { results: UptimeResult[] }) {
  return (
    <Table>
      <THead>
        <tr>
          <TH>Time</TH>
          <TH>Result</TH>
          <TH className="hidden sm:table-cell">State after</TH>
          <TH>Response</TH>
          <TH className="hidden md:table-cell">Status</TH>
          <TH>Error</TH>
        </tr>
      </THead>
      <TBody>
        {results.map((r) => (
          <TR key={r.time}>
            <TD className="text-[13px] whitespace-nowrap">{formatDateTime(r.time)}</TD>
            <TD>
              <Badge tone={r.ok ? "ok" : "danger"} dot>
                {r.ok ? "Passed" : "Failed"}
              </Badge>
            </TD>
            <TD className="hidden text-[13px] sm:table-cell">{stateLabel(r.state)}</TD>
            <TD className="text-[13px] whitespace-nowrap tabular-nums">{r.ms >= 0 ? formatMs(r.ms) : <span className="text-muted">–</span>}</TD>
            <TD className="hidden text-[13px] tabular-nums md:table-cell">{r.status_code || <span className="text-muted">–</span>}</TD>
            <TD className="max-w-48 text-[13px] sm:max-w-sm">
              <span className="block break-words">{r.error || <span className="text-muted">–</span>}</span>
            </TD>
          </TR>
        ))}
      </TBody>
    </Table>
  );
}

function RecentResults({ id }: { id: string }) {
  const results = useResults(id);
  return (
    <section className="space-y-3">
      <h2 className="text-[15px] font-semibold">Recent checks</h2>
      <QueryState
        query={results}
        loading={<SkeletonRows rows={4} />}
        empty={<p className="rounded-xl border border-dashed border-line px-4 py-6 text-center text-sm text-muted">No stored checks in the last 24 hours.</p>}
      >
        {(list) => <ResultsTable results={list} />}
      </QueryState>
    </section>
  );
}

function stateSince(m: Monitor): string {
  if (m.state === "paused" && m.paused_reason === "host_disabled") return "Paused while its host is disabled";
  return `Since ${formatRelative(m.state_since)}`;
}

function Details({ m }: { m: Monitor }) {
  const navigate = useNavigate();
  const inst = useInstance();
  const instancePath = useInstancePath();
  const listPath = useListPath();
  const canMonitor = useCanMonitor();
  const can = useCan();
  const hostNames = useHostNames();
  const settings = useUptimeSettings(can("uptime:read", "*"));
  const check = useCheckMonitor();
  const toggle = useSetMonitorEnabled();
  const del = useDeleteMonitor();
  const write = canMonitor("uptime:write", m);
  const hostName = m.host_id ? (hostNames?.get(m.host_id) ?? null) : null;
  const paused = !m.enabled;

  const runCheck = () =>
    check.mutate(m.id, {
      onSuccess: (r) => {
        if (!r) return;
        const ms = r.ms >= 0 ? ` · ${formatMs(r.ms)}` : "";
        if (r.ok) {
          toast({
            title: `${stateLabel(r.state)}${ms}`,
            description: r.state === "paused" ? "Monitor is paused; nothing was checked" : m.name,
          });
        } else {
          toast({
            tone: "danger",
            title: r.error || "The check failed",
            description: r.state === "paused" ? "Monitor is paused; nothing was checked" : `${m.name} · ${stateLabel(r.state)}`,
          });
        }
      },
      onError: (e) => {
        const p = toProblem(e);
        toast({ tone: "danger", title: p.detail ?? "The check could not run", description: p.hint });
      },
    });

  const setEnabled = (enabled: boolean) =>
    toggle.mutate(
      { id: m.id, enabled },
      {
        onSuccess: () => toast({ title: enabled ? "Monitor resumed" : "Monitor paused", description: m.name }),
        onError: (e) => {
          const p = toProblem(e);
          toast({ tone: "danger", title: p.detail ?? `Could not ${enabled ? "resume" : "pause"} the monitor`, description: p.hint });
        },
      },
    );

  return (
    <div className="space-y-6">
      <PageHeader
        title={m.name}
        description={
          <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <StateBadge state={m.state} lastError={m.last_error} />
            <span>{stateSince(m)}</span>
            {m.state !== "down" && m.failures > 0 && (
              <span className="text-warn">
                {m.failures} of {m.failure_threshold} failed checks in a row
              </span>
            )}
            {m.managed && <Badge tone="accent">Default check</Badge>}
          </span>
        }
        actions={
          write && (
            <>
              <Button variant="secondary" onClick={runCheck} pending={check.isPending}>
                <RefreshCw aria-hidden />
                Check now
              </Button>
              <Button variant="secondary" onClick={() => setEnabled(paused)} pending={toggle.isPending}>
                {paused ? <Play aria-hidden /> : <Pause aria-hidden />}
                {paused ? "Resume" : "Pause"}
              </Button>
              <Button asChild variant="secondary">
                <Link to={instancePath(`/uptime/monitors/${m.id}/edit`)}>
                  <Pencil aria-hidden />
                  Edit
                </Link>
              </Button>
              {!m.managed && canMonitor("uptime:delete", m) && (
                <ConfirmDialog
                  trigger={
                    <Button variant="destructive">
                      <Trash2 aria-hidden />
                      Delete
                    </Button>
                  }
                  title={`Delete monitor "${m.name}"?`}
                  description="Its stored checks, history and incidents are deleted too. This cannot be undone."
                  confirmLabel="Delete monitor"
                  destructive
                  pending={del.isPending}
                  problem={del.error ? toProblem(del.error) : null}
                  onOpenChange={(o) => !o && del.reset()}
                  onConfirm={async () => {
                    await del.mutateAsync(m.id);
                    toast({ title: "Monitor deleted", description: m.name });
                    // replace: Back must not open the deleted monitor. Navigate first, then refresh the lists.
                    navigate(listPath("/uptime"), { replace: true });
                    void invalidateAfterMonitorDeleted(m.id, inst);
                  }}
                />
              )}
            </>
          )
        }
      />
      {m.managed && (
        <p className="rounded-lg border border-line bg-raised/50 px-3.5 py-2.5 text-[13px] text-muted">
          This is the default check of {hostName ?? "its host"}. Pause it to opt out.
        </p>
      )}
      {m.type === "ping" && settings.data?.icmp_available === false && <IcmpBanner />}
      <UptimeTiles m={m} />
      <div className="grid gap-6 lg:grid-cols-[3fr_2fr]">
        <ResponseChart m={m} />
        <DetailsCard m={m} hostName={hostName} />
      </div>
      <LocationsCard m={m} />
      <RecentResults id={m.id} />
      <section className="space-y-3">
        <h2 className="text-[15px] font-semibold">Incidents</h2>
        <IncidentList monitorId={m.id} />
      </section>
    </div>
  );
}

/** /uptime/monitors/:id: state, uptime, response times, recent checks and incidents; refetched every 30 s. */
export function MonitorDetailPage() {
  const { id = "" } = useParams();
  const listPath = useListPath();
  const monitor = useMonitor(id);
  if (monitor.error instanceof ApiError && monitor.error.status === 404) {
    return (
      <>
        <BackLink />
        <EmptyState
          icon={<SearchX />}
          title="Monitor not found"
          description="It may have been deleted, or its host was deleted. The uptime page shows all monitors."
          action={
            <Button asChild variant="secondary">
              <Link to={listPath("/uptime")}>Back to uptime</Link>
            </Button>
          }
        />
      </>
    );
  }
  return (
    <>
      <BackLink />
      <QueryState query={monitor}>{(m) => <Details m={m} />}</QueryState>
    </>
  );
}
