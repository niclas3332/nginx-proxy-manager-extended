import type { UseQueryResult } from "@tanstack/react-query";
import {
  ArrowDownRight,
  ArrowUpRight,
  CircleAlert,
  CircleCheck,
  Clock,
  RotateCw,
  ShieldAlert,
  ShieldX,
  TriangleAlert,
} from "lucide-react";
import { useMemo } from "react";
import { Link } from "react-router";
import { Area, AreaChart, Tooltip, XAxis, YAxis, type TooltipContentProps } from "recharts";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Skeleton } from "../../components/ui/skeleton";
import { toast } from "../../components/ui/toast";
import { Tooltip as Hint } from "../../components/ui/tooltip";
import { certState, type Certificate } from "../../lib/certs";
import { cn } from "../../lib/cn";
import { deltaPercent, formatBytes, formatDateTime, formatNumber, formatPercent, formatRelative } from "../../lib/format";
import { problemCode, toProblem } from "../../lib/problem";
import { domainLabel, fineMs } from "../analytics/labels";
import { AppsCard } from "../apps/AppsCard";
import { useCan } from "../auth/useMe";
import { analyticsOff, bodies, useAnalyticsLive } from "../analytics/api";
import { useSegments } from "../analytics/segments/api";
import { certificatesQuery, useRenewCertificate } from "../certificates/api";
import { openErrorIncidentsQuery } from "../errors/api";
import { formatRate, hostKey, type ErrorIncident } from "../errors/model";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, instancePath, listPath } from "../fleet/instance";
import { rowKey, useFleetInstances, useLiveFleet, useMergedList, useSelection, type Tagged } from "../fleet/lists";
import { sumSeries, sumSummary, sumTop } from "../fleet/merge";
import { healthProblems, stateLabel, stateTone } from "../fleet/model";
import { hostsQuery, type Host } from "../hosts/api";
import { kindMeta } from "../hosts/kinds";
import { kinds } from "../hosts/model";
import { NewOnInstanceButton } from "../fleet/RunsOn";
import { ProxySuggestions } from "../proxy-profiles/ProxySuggestions";
import { SecurityCard } from "../security/SecurityCard";
import { AnalyticsOff } from "../settings/AnalyticsSettingsForm";
import { isNginxNotManaged, NginxNotManaged, useNginxStatus } from "../settings/NginxStatusCard";
import { UptimeCard } from "../uptime/UptimeCard";
import { brokenItems, type BrokenEndpoint } from "./attention/broken";
import { domainItems, expiringDomains, type DomainList } from "./attention/domains";
import type { Attention, Tone } from "./attention/types";
import { SegmentCard } from "./SegmentCard";

type Summary = components["schemas"]["AnalyticsSummaryBody"];
type Totals = components["schemas"]["AnalyticsTotalsBody"];
type Point = components["schemas"]["AnalyticsPointBody"];
type TopItem = components["schemas"]["AnalyticsTopItemBody"];

const offCode = "analytics_unavailable";
const hourMs = 3600_000;

// ---- Analytics queries: the last 24 h (the API default range), refreshed every minute ----

// Refetch every minute; with analytics off (503) the polling stops.
const live = {
  refetchInterval: (q: { state: { error: Error | null } }) => (problemCode(q.state.error) === offCode ? false : 60_000),
};

function useSummary() {
  const query = { compare: "previous" };
  return useAnalyticsLive("get-analytics-summary", qk.analyticsQuery("summary", query), query, undefined, bodies<Summary>, (items) => (items.length === 1 ? items[0] : sumSummary(items)) as Summary, live);
}

function useRequestsOverTime() {
  return useAnalyticsLive(
    "get-analytics-timeseries",
    qk.analyticsQuery("timeseries", {}),
    {},
    undefined,
    bodies<components["schemas"]["AnalyticsTimeseriesBody"]>,
    (items, remote): Point[] => (remote ? sumSeries(items.map((b) => ({ ref: b._instance, name: b._instanceName, body: b }))) : items[0]).series?.[0]?.points ?? [],
    live,
  );
}

function useTopDomains() {
  const query = { limit: "5" };
  return useAnalyticsLive(
    "get-analytics-top",
    qk.analyticsQuery("top/domains", query),
    { ...query, dimension: "domains" },
    undefined,
    bodies<components["schemas"]["AnalyticsTopBody"]>,
    (items): TopItem[] => (items.length === 1 ? (items[0].items ?? []) : sumTop(items.map((b) => b.items)).slice(0, 5)),
    live,
  );
}

// ---- Formatting ----

const compact = new Intl.NumberFormat("en-GB", { notation: "compact", maximumFractionDigits: 1 });
const hourFmt = new Intl.DateTimeFormat("en-GB", { weekday: "short", hour: "2-digit", minute: "2-digit" });
const timeFmt = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" });

// ---- KPI tiles ----

type Kpi = {
  label: string;
  value: (t: Totals) => number | null | undefined;
  format: (n: number) => string;
  /** Exact value for the title attribute when format rounds. */
  exact?: (n: number) => string;
  /** true: a rise is bad (errors, slowness); undefined: a rise is neither good nor bad. */
  upIsBad?: boolean;
  /** The value is a ratio: the delta is the difference in percentage points, not a relative change. */
  ratio?: boolean;
  /** Only meaningful with requests: no delta when either range had none (an average of nothing is 0). */
  needsRequests?: boolean;
};

const kpis: Kpi[] = [
  { label: "Requests", value: (t) => t.requests, format: (n) => compact.format(n), exact: formatNumber },
  { label: "Unique visitors", value: (t) => t.visitors, format: (n) => compact.format(n), exact: formatNumber },
  { label: "Traffic sent", value: (t) => t.bytes_out, format: formatBytes, exact: (n) => `${formatNumber(n)} bytes` },
  { label: "Error rate (5xx)", value: (t) => t.error_rate, format: formatPercent, upIsBad: true, ratio: true, needsRequests: true },
  { label: "Avg. response time", value: (t) => t.avg_response_ms, format: fineMs, upIsBad: true, needsRequests: true },
];

/**
 * Change against the previous 24 h: arrow + percent (ratios: percentage points); red/green only where a rise is
 * clearly bad.
 */
function Delta({ cur, prev, upIsBad, ratio }: { cur: number; prev: number; upIsBad?: boolean; ratio?: boolean }) {
  const d = ratio ? (cur - prev) * 100 : deltaPercent(cur, prev);
  if (d === null || Math.abs(d) < 0.05) {
    const text = d === null && cur > 0 ? "Up from 0" : "No change";
    return <span className="text-muted">{text}</span>;
  }
  const up = d > 0;
  const Icon = up ? ArrowUpRight : ArrowDownRight;
  const tone = upIsBad === undefined ? "text-muted" : up === upIsBad ? "text-danger" : "text-ok";
  const n = new Intl.NumberFormat("en-GB", { maximumFractionDigits: Math.abs(d) < 10 ? 1 : 0 }).format(Math.abs(d));
  const amount = ratio ? `${n} ${n === "1" ? "point" : "points"}` : `${n}%`;
  return (
    <span className={cn("inline-flex items-center gap-0.5 font-medium", tone)}>
      <Icon className="size-3.5" aria-hidden />
      <span className="sr-only">{up ? "up" : "down"} </span>
      {amount}
      <span className="font-normal text-muted"> vs. 24 h before</span>
    </span>
  );
}

function KpiTile({ kpi, summary }: { kpi: Kpi; summary: Summary }) {
  const v = kpi.value(summary);
  const prevTotals = summary.previous;
  const comparable = prevTotals && (!kpi.needsRequests || (summary.requests > 0 && prevTotals.requests > 0));
  const prev = comparable ? kpi.value(prevTotals) : undefined;
  return (
    <div className="min-w-0">
      <dt className="text-[13px] text-muted">{kpi.label}</dt>
      <dd className="mt-1 text-2xl font-semibold tracking-tight tabular-nums">
        {v === null || v === undefined ? (
          <Hint content="Not known for this range">
            <span tabIndex={0} className="text-muted">
              –
            </span>
          </Hint>
        ) : (
          <span title={kpi.exact?.(v)}>{kpi.format(v)}</span>
        )}
      </dd>
      <dd className="mt-1 text-xs">{typeof v === "number" && typeof prev === "number" ? <Delta cur={v} prev={prev} upIsBad={kpi.upIsBad} ratio={kpi.ratio} /> : " "}</dd>
    </div>
  );
}

function KpiTiles({ summary }: { summary: UseQueryResult<Summary> }) {
  if (summary.isPending) {
    return (
      <div className="grid grid-cols-2 gap-x-6 gap-y-5 sm:grid-cols-3 lg:grid-cols-5" role="status" aria-label="Loading">
        {kpis.map((k) => (
          <div key={k.label} className="space-y-2">
            <Skeleton className="h-4 w-24" />
            <Skeleton className="h-7 w-20" />
            <Skeleton className="h-3 w-28" />
          </div>
        ))}
      </div>
    );
  }
  if (summary.isError) return <InlineError query={summary} />;
  return (
    <dl className="grid grid-cols-2 gap-x-6 gap-y-5 sm:grid-cols-3 lg:grid-cols-5">
      {kpis.map((k) => (
        <KpiTile key={k.label} kpi={k} summary={summary.data} />
      ))}
    </dl>
  );
}

// ---- Requests sparkline ----

/** complete: requests of finished hours; partial: the current hour (and the hour before, so the lines join). */
type HourBucket = { t: number; requests: number; errors: number; complete?: number | null; partial?: number | null; current?: boolean };

/** Sums the minute (or hour) buckets into hours, so the line reads as a day at a glance. */
function byHour(points: Point[]): HourBucket[] {
  const out: HourBucket[] = [];
  for (const p of points) {
    const t = Math.floor(p.t / hourMs) * hourMs;
    const last = out[out.length - 1];
    if (last && last.t === t) {
      last.requests += p.requests;
      last.errors += p.errors;
    } else {
      out.push({ t, requests: p.requests, errors: p.errors });
    }
  }
  const n = out.length;
  out.forEach((b, i) => {
    b.complete = i < n - 1 ? b.requests : null;
    b.partial = i >= n - 2 ? b.requests : null;
    // The range ends now, so the last bucket is the hour that is not over yet.
    b.current = i === n - 1;
  });
  return out;
}

function SparkTooltip({ active, payload }: TooltipContentProps) {
  const b = active ? (payload?.[0]?.payload as HourBucket | undefined) : undefined;
  if (!b) return null;
  return (
    <div className="rounded-md border border-line bg-surface px-2.5 py-1.5 text-xs shadow-md">
      <p className="text-muted">
        {hourFmt.format(b.t)} to {b.current ? "now (hour not over yet)" : timeFmt.format(b.t + hourMs)}
      </p>
      <p className="mt-0.5 font-medium tabular-nums">{formatNumber(b.requests)} requests</p>
      {b.errors > 0 && <p className="text-danger tabular-nums">{formatNumber(b.errors)} with a 5xx error</p>}
    </div>
  );
}

function Sparkline({ points }: { points: UseQueryResult<Point[]> }) {
  const hours = useMemo(() => byHour(points.data ?? []), [points.data]);
  if (points.isPending) return <Skeleton className="h-16 w-full" />;
  if (points.isError) return <InlineError query={points} />;
  const total = hours.reduce((s, h) => s + h.requests, 0);
  if (total === 0) {
    return (
      <p className="rounded-lg bg-raised/50 px-3 py-4 text-center text-[13px] text-muted">
        No requests in the last 24 hours. They show up here once nginx serves your hosts.
      </p>
    );
  }
  const peak = hours.reduce((a, b) => (b.requests > a.requests ? b : a));
  const label = `Requests per hour in the last 24 hours: ${formatNumber(total)} in total, most at ${hourFmt.format(peak.t)} with ${formatNumber(peak.requests)}.`;
  return (
    <div>
      <div className="mb-1 flex items-baseline justify-between gap-3 text-xs text-muted">
        <span>Requests per hour</span>
        <span>
          Peak {formatNumber(peak.requests)} at {timeFmt.format(peak.t)}
        </span>
      </div>
      <div role="img" aria-label={label} className="text-accent">
        <AreaChart responsive data={hours} style={{ width: "100%", height: 64 }} margin={{ top: 4, right: 4, bottom: 0, left: 4 }} accessibilityLayer={false}>
          <XAxis dataKey="t" hide />
          <YAxis hide domain={[0, "dataMax"]} />
          <Tooltip content={SparkTooltip} cursor={{ stroke: "currentColor", strokeOpacity: 0.35 }} isAnimationActive={false} />
          <Area
            type="monotone"
            dataKey="complete"
            stroke="currentColor"
            strokeWidth={2}
            fill="currentColor"
            fillOpacity={0.12}
            isAnimationActive={false}
            activeDot={{ r: 4, fill: "currentColor", stroke: "var(--color-surface)", strokeWidth: 2 }}
          />
          {/* The current hour is not over: dashed, so a low last value does not read as a drop. */}
          <Area
            type="monotone"
            dataKey="partial"
            stroke="currentColor"
            strokeWidth={2}
            strokeDasharray="4 3"
            fill="currentColor"
            fillOpacity={0.05}
            isAnimationActive={false}
            activeDot={{ r: 4, fill: "currentColor", stroke: "var(--color-surface)", strokeWidth: 2 }}
          />
        </AreaChart>
      </div>
      <div className="mt-1 flex justify-between text-[11px] text-muted" aria-hidden>
        <span>24 h ago</span>
        <span>now (dashed: this hour so far)</span>
      </div>
    </div>
  );
}

function TrafficCard() {
  const sel = useSelection();
  const summary = useSummary();
  const series = useRequestsOverTime();
  if (analyticsOff(summary.error, summary.instances)) {
    return (
      <Card>
        <CardContent>
          <AnalyticsOff hint={toProblem(summary.error).hint} />
        </CardContent>
      </Card>
    );
  }
  return (
    <Card>
      <CardHeader
        title="Last 24 hours"
        description="All hosts, compared with the 24 hours before."
        actions={
          <Button asChild variant="secondary" size="sm">
            <Link to={listPath(sel.value === "all" ? undefined : sel.value, "/analytics")}>Open analytics</Link>
          </Button>
        }
      />
      <CardContent className="space-y-6">
        <InstanceBanners instances={summary.instances} what="analytics" />
        <KpiTiles summary={summary} />
        <Sparkline points={series} />
      </CardContent>
    </Card>
  );
}

// ---- Needs attention ----

const toneOrder: Record<Tone, number> = { danger: 0, warn: 1, accent: 2 };
const toneIcon: Record<Tone, string> = { danger: "text-danger bg-danger-soft", warn: "text-warn bg-warn-soft", accent: "text-accent bg-accent-soft" };

function hostList(hosts: Host[]): string {
  const names = hosts.map((h) => h.name);
  return names.length <= 3 ? names.join(", ") : `${names.slice(0, 3).join(", ")} and ${names.length - 3} more`;
}

/** " on <instance>" when the dashboard shows several instances. */
const onName = (x: { _instanceName: string }, several: boolean) => (several ? ` on ${x._instanceName}` : "");

function certItems(certs: Tagged<Certificate>[], hosts: Tagged<Host>[] | undefined, now: number, several: boolean): Attention[] {
  const out: Attention[] = [];
  for (const c of certs) {
    const s = certState(c, now);
    // A certificate is used by the hosts of its own instance only.
    const users = (hosts ?? []).filter((h) => h._instance === c._instance && h.enabled && h.certificate_id === c.id);
    const usedBy = users.length > 0 ? ` Used by ${hostList(users)}.` : "";
    const to = instancePath(c._instance, `/certificates/${c.id}`);
    const at = onName(c, several);
    // An ACME certificate of this instance (not a fleet copy) can be ordered again right here.
    const fix = c.source === "acme" && !c.fleet_managed ? <RenewNow cert={c} /> : undefined;
    if (s === "failed") {
      out.push({ key: `cert-${c._instance ?? "local"}-${c.id}`, tone: "danger", icon: ShieldX, title: `Certificate “${c.name}” could not be issued${at}`, detail: usedBy.trim() || undefined, code: c.last_error, to, action: "Open certificate", fix });
    } else if (s === "expired") {
      out.push({
        key: `cert-${c._instance ?? "local"}-${c.id}`,
        tone: "danger",
        icon: ShieldX,
        title: `Certificate “${c.name}”${at} expired ${formatRelative(c.not_after!, now)}`,
        detail: `Browsers show a warning for its domains.${usedBy}`,
        to,
        action: "Open certificate",
        fix,
      });
    } else if (s === "expiring") {
      const what = c.source === "acme" ? "npme renews it about 30 days before the end, so the last renewal did not work." : "Upload a renewed certificate before then.";
      out.push({
        key: `cert-${c._instance ?? "local"}-${c.id}`,
        tone: "warn",
        icon: ShieldAlert,
        title: `Certificate “${c.name}”${at} expires ${formatRelative(c.not_after!, now)}`,
        detail: `${what}${usedBy}`,
        code: c.last_error,
        to,
        action: "Open certificate",
        fix,
      });
    } else if (s === "pending" && users.length > 0) {
      out.push({
        key: `wait-${c._instance ?? "local"}-${c.id}`,
        tone: "accent",
        icon: Clock,
        title: users.length === 1 ? `Host “${users[0].name}”${at} waits for its certificate` : `${users.length} hosts${at} wait for their certificate`,
        detail:
          users.length === 1
            ? `It answers over HTTP only until “${c.name}” is issued.`
            : `${hostList(users)} answer over HTTP only until “${c.name}” is issued.`,
        to: users.length === 1 ? instancePath(c._instance, `/hosts/${users[0].id}`) : to,
        action: users.length === 1 ? "Open host" : "Open certificate",
      });
    }
  }
  return out;
}

/** nginx problems of one instance (null = this instance, read from its nginx status; others from their health report). */
function nginxItems(s: { running: boolean; last_exit?: string; last_reload_error?: string }, name: string | null): Attention[] {
  const out: Attention[] = [];
  const at = name ? ` on ${name}` : "";
  const to = name ? "/fleet" : "/settings#nginx";
  const key = name ?? "local";
  if (!s.running) {
    out.push({
      key: `nginx-down-${key}`,
      tone: "danger",
      icon: CircleAlert,
      title: `nginx is not running${at}`,
      detail: "No host answers requests. npme starts nginx again by itself; if it stays down, check the server logs.",
      code: s.last_exit,
      to,
      action: name ? "Open fleet" : "nginx status",
    });
  }
  if (s.last_reload_error) {
    out.push({
      key: `nginx-reload-${key}`,
      tone: "danger",
      icon: TriangleAlert,
      title: `The last nginx reload failed${at}`,
      detail: "nginx still runs the config from before the last change.",
      code: s.last_reload_error,
      to,
      action: name ? "Open fleet" : "nginx status",
    });
  }
  return out;
}

function spikeItems(list: Tagged<ErrorIncident>[], hosts: Tagged<Host>[] | undefined, several: boolean): Attention[] {
  const names = new Map((hosts ?? []).map((h) => [hostKey(h._instance, h.id), h.name]));
  return list.map((i) => ({
    key: `spike-${i._instance ?? "local"}-${i.id}`,
    tone: "warn",
    icon: TriangleAlert,
    title: `Error spike on ${i.host_name || names.get(hostKey(i._instance, i.host_id)) || i.host_id}${onName(i, several)} since ${formatDateTime(i.started_at)}`,
    detail: `Up to ${formatRate(i.peak_rate_percent)} of the requests failed, usually ${formatRate(i.baseline_rate_percent)}.${i.top_cause_name ? ` Most common cause: ${i.top_cause_name}.` : ""}`,
    to: `/errors/incidents?host=${encodeURIComponent(hostKey(i._instance, i.host_id))}`,
    action: "Open incidents",
  }));
}

/** "Renew now" of a certificate in the attention list: orders it again on its instance, at once. */
function RenewNow({ cert }: { cert: Tagged<Certificate> }) {
  return (
    <InstanceProvider value={cert._instance}>
      <RenewNowButton id={cert.id} name={cert.name} />
    </InstanceProvider>
  );
}

function RenewNowButton({ id, name }: { id: string; name: string }) {
  const can = useCan();
  const renew = useRenewCertificate();
  if (!can("certs:write")) return null;
  return (
    <>
      <Button
        size="sm"
        variant="secondary"
        pending={renew.isPending}
        onClick={() => renew.mutate(id, { onSuccess: () => toast({ title: "Renewal started", description: name }) })}
      >
        Renew now
      </Button>
      {renew.error && <span className="basis-full text-[13px] text-danger">{toProblem(renew.error).detail}</span>}
    </>
  );
}

function AttentionRow({ item }: { item: Attention }) {
  const Icon = item.icon;
  return (
    <li className="flex gap-3 py-3 first:pt-0 last:pb-0">
      <span className={cn("grid size-7 shrink-0 place-items-center rounded-full", toneIcon[item.tone])}>
        <Icon className="size-4" aria-hidden />
      </span>
      <div className="min-w-0 flex-1">
        <p className="text-sm font-medium">{item.title}</p>
        {item.detail && <p className="mt-0.5 text-[13px] text-muted">{item.detail}</p>}
        {item.code && <p className="mt-1.5 line-clamp-3 rounded-md bg-raised px-2 py-1 font-mono text-xs break-words">{item.code}</p>}
        <span className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1">
          {item.fix}
          <Link to={item.to} className="inline-block text-[13px] font-medium text-accent hover:underline">
            {item.action}
          </Link>
        </span>
      </div>
    </li>
  );
}

/** One source of the attention list that failed to load: says which, with a retry. */
function SourceError({ what, query }: { what: string; query: UseQueryResult<unknown> }) {
  const p = toProblem(query.error);
  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-1 py-3 text-[13px] first:pt-0 last:pb-0">
      <CircleAlert className="size-4 shrink-0 text-danger" aria-hidden />
      <span className="min-w-0 flex-1">
        Could not check {what}: {p.detail || p.code}
      </span>
      <Button variant="ghost" size="sm" onClick={() => query.refetch()} pending={query.isFetching}>
        <RotateCw aria-hidden />
        Try again
      </Button>
    </li>
  );
}

function AttentionCard({ canCerts, canHosts, canLogs }: { canCerts: boolean; canHosts: boolean; canLogs: boolean }) {
  // Only what the user may read is loaded; the sources below follow the same checks.
  const fleet = useFleetInstances();
  const sel = useSelection();
  const several = fleet.isController && sel.value === "all";
  const { query: certs, instances: certInstances } = useMergedList({
    op: "list-certificates",
    local: certificatesQuery,
    pick: (b) => (b as { certificates?: Certificate[] | null }).certificates ?? [],
    enabled: canCerts,
  });
  const { query: hosts } = useMergedList({
    op: "list-hosts",
    local: hostsQuery,
    pick: (b) => (b as { hosts?: Host[] | null }).hosts ?? [],
    enabled: canHosts,
  });
  // nginx of this instance from its status; the other instances report it in their health.
  const showLocal = sel.value === "all" || sel.value === "local" || !fleet.isController;
  const nginx = useNginxStatus(canHosts && showLocal);
  const spikes = useMergedList({
    op: "list-error-incidents",
    local: openErrorIncidentsQuery,
    pick: (b) => ((b as { incidents?: ErrorIncident[] | null }).incidents ?? []) as ErrorIncident[],
    enabled: canLogs,
  }).query;
  // Registration expiry of the domains (every 5 minutes) and broken endpoints (every minute) of every instance.
  const domains = useLiveFleet<DomainList>("list-domain-expiry", {}, (b) => [b as DomainList], { key: qk.domainExpiry, enabled: canHosts, refetchInterval: 5 * 60_000 }).query;
  const broken = useLiveFleet<BrokenEndpoint>("list-broken-endpoints", {}, (b) => (b as { items?: BrokenEndpoint[] | null }).items ?? [], {
    key: qk.brokenEndpoints({}),
    enabled: canLogs,
    refetchInterval: 60_000,
  }).query;
  const now = certs.dataUpdatedAt;
  const hostNames = useMemo(() => new Map((hosts.data ?? []).map((h) => [`${h._instance ?? "local"}:${h.id}`, h.name])), [hosts.data]);

  const remoteNginx = useMemo(
    () =>
      fleet.isController && canHosts
        ? fleet.instances
            .filter((i) => i.health && i.state === "online" && (sel.value === "all" || sel.value === i.id))
            .flatMap((i) => nginxItems({ running: i.health!.nginx_running, last_reload_error: i.health!.last_reload_error }, i.name))
        : [],
    [fleet.isController, fleet.instances, canHosts, sel.value],
  );

  const items = useMemo(() => {
    const list = [
      ...(canCerts && certs.data ? certItems(certs.data, hosts.data, now, several) : []),
      ...(canHosts && showLocal && nginx.data ? nginxItems(nginx.data, null) : []),
      ...remoteNginx,
      ...(canLogs && spikes.data ? spikeItems(spikes.data.filter((i) => !i.ended_at), hosts.data, several) : []),
      ...(canHosts && domains.data ? domainItems(expiringDomains(domains.data), several, (inst, id) => hostNames.get(`${inst ?? "local"}:${id}`)) : []),
      ...(canLogs && broken.data ? brokenItems(broken.data, several, broken.dataUpdatedAt, fleet.isController) : []),
    ];
    return list.sort((a, b) => toneOrder[a.tone] - toneOrder[b.tone]);
  }, [canCerts, canHosts, canLogs, certs.data, hosts.data, nginx.data, spikes.data, domains.data, broken.data, broken.dataUpdatedAt, hostNames, now, several, showLocal, remoteNginx, fleet.isController]);

  const sources = [
    canCerts && { what: "certificates", query: certs as UseQueryResult<unknown> },
    canHosts && { what: "hosts", query: hosts as UseQueryResult<unknown> },
    canHosts && showLocal && !isNginxNotManaged(nginx.error) && { what: "nginx", query: nginx as UseQueryResult<unknown> },
    canLogs && { what: "error spikes", query: spikes as UseQueryResult<unknown> },
    canHosts && { what: "domain expiry", query: domains as UseQueryResult<unknown> },
    canLogs && problemCode(broken.error) !== offCode && { what: "broken endpoints", query: broken as UseQueryResult<unknown> },
  ].filter((s): s is { what: string; query: UseQueryResult<unknown> } => !!s);
  if (sources.length === 0) return null;
  const loading = sources.some((s) => s.query.isPending);
  const failed = sources.filter((s) => s.query.isError);

  return (
    <Card>
      <CardHeader
        title="Needs attention"
        description="Certificates that fail or run out, domains whose registration runs out, error spikes and broken endpoints on your hosts, and problems with nginx."
      />
      <CardContent>
        <InstanceBanners instances={certInstances} what="certificates" />
        {items.length === 0 && failed.length === 0 && !loading ? (
          <p className="flex items-center gap-2 text-sm">
            <CircleCheck className="size-4 text-ok" aria-hidden />
            Nothing needs attention.
          </p>
        ) : (
          <ul className="divide-y divide-line">
            {items.map((i) => (
              <AttentionRow key={i.key} item={i} />
            ))}
            {failed.map((s) => (
              <SourceError key={s.what} what={s.what} query={s.query} />
            ))}
            {loading && (
              <li className="flex gap-3 py-3 first:pt-0 last:pb-0" role="status" aria-label="Loading">
                <Skeleton className="size-7 rounded-full" />
                <div className="flex-1 space-y-2">
                  <Skeleton className="h-4 w-2/3" />
                  <Skeleton className="h-3 w-1/2" />
                </div>
              </li>
            )}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}

// ---- Pinned saved filters ----

/** A card per saved filter pinned to the dashboard (analytics:read on all resources), of every selected instance. */
function PinnedSegments() {
  const { query, instances, allowed } = useSegments();
  const pinned = (query.data ?? []).filter((s) => s.pinned);
  if (!allowed || pinned.length === 0) return null;
  return (
    <div className="space-y-3">
      <InstanceBanners instances={instances} what="saved filters" />
      <div className="grid gap-6 md:grid-cols-2">
        {pinned.map((s) => (
          <SegmentCard key={rowKey(s)} segment={s} />
        ))}
      </div>
    </div>
  );
}

// ---- Hosts and nginx ----

function HostsCard({ canWrite }: { canWrite: boolean }) {
  const sel = useSelection();
  const { query: hosts, instances } = useMergedList({
    op: "list-hosts",
    local: hostsQuery,
    pick: (b) => (b as { hosts?: Host[] | null }).hosts ?? [],
  });
  // The list pages keep the instance of the selector.
  const to = (path: string) => listPath(sel.value === "all" ? undefined : sel.value, path);
  return (
    <Card>
      <CardHeader
        title="Hosts"
        actions={
          <Link to={to("/hosts")} className="text-[13px] font-medium text-accent hover:underline">
            All hosts
          </Link>
        }
      />
      <CardContent>
        <InstanceBanners instances={instances} what="hosts" />
        <QueryState
          query={hosts}
          loading={<Skeleton className="h-24 w-full" />}
          empty={
            <EmptyState
              title="No hosts yet"
              description="A host tells nginx where to send requests for a domain."
              action={canWrite && <NewOnInstanceButton to="/hosts/new" label="Add host" />}
            />
          }
        >
          {(list) => {
            const disabled = list.filter((h) => !h.enabled).length;
            return (
              <div>
                <p className="text-2xl font-semibold tracking-tight tabular-nums">
                  {list.length} <span className="text-sm font-normal text-muted">{list.length === 1 ? "host" : "hosts"}</span>
                </p>
                <ul className="mt-3 space-y-0.5">
                  {kinds.map((k) => {
                    const n = list.filter((h) => h.kind === k).length;
                    if (n === 0) return null;
                    const { label, icon: Icon } = kindMeta[k];
                    return (
                      <li key={k}>
                        <Link to={to(`/hosts?kind=${k}&state=all`)} className="-mx-2 flex items-center gap-2.5 rounded-md px-2 py-1.5 text-sm hover:bg-raised">
                          <Icon className="size-4 text-muted" aria-hidden />
                          <span className="flex-1">{label}</span>
                          <span className="tabular-nums">{n}</span>
                        </Link>
                      </li>
                    );
                  })}
                </ul>
                <p className="mt-3 border-t border-line pt-3 text-[13px] text-muted">
                  {disabled === 0 ? "All hosts are enabled." : disabled === 1 ? "1 host is disabled and answers no requests." : `${disabled} hosts are disabled and answer no requests.`}
                </p>
              </div>
            );
          }}
        </QueryState>
      </CardContent>
    </Card>
  );
}

/** nginx of every other instance under All, from their health reports (one line each). */
function FleetNginx() {
  const fleet = useFleetInstances();
  return (
    <ul className="space-y-1.5 border-t border-line pt-3 text-[13px]">
      {fleet.instances.map((i) => (
        <li key={i.id} className="flex items-center justify-between gap-3">
          <span className="min-w-0 truncate">{i.name}</span>
          {i.state === "offline" || i.state === "connecting" ? (
            <Badge tone="neutral" dot>
              {stateLabel(i.state)}
            </Badge>
          ) : !i.health ? (
            <span className="text-muted">No health report yet</span>
          ) : (
            <span className="flex shrink-0 items-center gap-2">
              {i.health.last_reload_error && <span className="text-danger">Last reload failed</span>}
              <Badge tone={i.health.nginx_running ? "ok" : "danger"} dot>
                {i.health.nginx_running ? "Running" : "Not running"}
              </Badge>
            </span>
          )}
        </li>
      ))}
    </ul>
  );
}

function NginxCard() {
  const fleet = useFleetInstances();
  const sel = useSelection();
  // One other instance selected: its nginx state comes from its health report; else this instance's nginx status
  // (under All named, with one line per other instance below it).
  const remote = fleet.isController ? fleet.find(sel.value) : undefined;
  const all = fleet.isController && sel.value === "all";
  const nginx = useNginxStatus(!remote);
  const health = remote?.health;
  return (
    <Card>
      <CardHeader
        title={remote ? `nginx on ${remote.name}` : "nginx"}
        actions={
          <Link to={remote || all ? "/fleet" : "/settings#nginx"} className="text-[13px] font-medium text-accent hover:underline">
            Details
          </Link>
        }
      />
      <CardContent>
        {remote ? (
          health ? (
            <div className="space-y-1.5 text-[13px]">
              <Badge tone={health.nginx_running ? "ok" : "danger"} dot>
                {health.nginx_running ? "Running" : "Not running"}
              </Badge>
              {health.last_reload_error && <p className="text-danger">The last reload failed.</p>}
            </div>
          ) : (
            <p className="text-[13px] text-muted">No health report yet.</p>
          )
        ) : isNginxNotManaged(nginx.error) ? (
          <NginxNotManaged />
        ) : (
          <QueryState query={nginx} loading={<Skeleton className="h-12 w-full" />}>
            {(s) => (
              <div className="space-y-1.5 text-[13px]">
                {all && <p className="font-medium">{fleet.localName}</p>}
                {s.running ? (
                  <Badge tone="ok" dot>
                    Running
                  </Badge>
                ) : (
                  <Badge tone="danger" dot>
                    Not running
                  </Badge>
                )}
                {s.started_at && <p className="text-muted">Started {formatRelative(s.started_at)}</p>}
                <p className="text-muted">{s.last_reload ? `Config reloaded ${formatRelative(s.last_reload)}` : "Not reloaded since the start"}</p>
              </div>
            )}
          </QueryState>
        )}
        {all && (
          <div className="mt-3">
            <FleetNginx />
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// ---- Top domains ----

function TopDomainsCard() {
  const top = useTopDomains();
  const sel = useSelection();
  // With analytics off the traffic card already says so.
  if (problemCode(top.error) === offCode) return null;
  return (
    <Card>
      <CardHeader title="Top domains" description="Most requested domains in the last 24 hours." />
      <CardContent>
        <InstanceBanners instances={top.instances} what="analytics" />
        <QueryState
          query={top}
          loading={<Skeleton className="h-32 w-full" />}
          empty={<p className="text-sm text-muted">No requests in the last 24 hours.</p>}
        >
          {(items) => {
            const max = Math.max(...items.map((i) => i.requests), 1);
            return (
              <ul className="-mx-2 space-y-0.5">
                {items.map((i) => (
                  <li key={i.key}>
                    <Link
                      to={listPath(sel.value === "all" ? undefined : sel.value, `/analytics?domain=${encodeURIComponent(i.key)}`)}
                      className="block rounded-md px-2 py-2 hover:bg-raised"
                      title={i.key === "_" ? "Requests for domains that no host answers (nginx default server)" : undefined}
                    >
                      <span className="flex items-baseline justify-between gap-3 text-sm">
                        <span className={cn("min-w-0 truncate", i.key === "_" ? "text-muted italic" : "font-mono text-[13px]")}>{domainLabel(i.key)}</span>
                        <span className="flex shrink-0 gap-3 tabular-nums">
                          {i.visitors !== null && (
                            <span className="hidden text-muted sm:inline">
                              {formatNumber(i.visitors)} {i.visitors === 1 ? "visitor" : "visitors"}
                            </span>
                          )}
                          <span>
                            {formatNumber(i.requests)} {i.requests === 1 ? "request" : "requests"}
                          </span>
                        </span>
                      </span>
                      <span className="mt-1.5 block h-1.5 rounded-full bg-accent-soft" aria-hidden>
                        <span className="block h-full rounded-full bg-accent" style={{ width: `${(i.requests / max) * 100}%` }} />
                      </span>
                    </Link>
                  </li>
                ))}
              </ul>
            );
          }}
        </QueryState>
      </CardContent>
    </Card>
  );
}

// ---- Shared ----

function InlineError({ query }: { query: UseQueryResult<unknown> }) {
  return (
    <div className="space-y-3">
      <ProblemAlert problem={toProblem(query.error)} />
      <Button variant="secondary" size="sm" onClick={() => query.refetch()} pending={query.isFetching}>
        <RotateCw aria-hidden />
        Try again
      </Button>
    </div>
  );
}

// ---- Instances ----

/** The instances of a controller: state, health problems and a link to the fleet page. */
function InstancesCard() {
  const fleet = useFleetInstances();
  if (!fleet.isController) return null;
  return (
    <Card>
      <CardHeader
        title="Instances"
        description="This instance and the instances it manages."
        actions={
          <Link to="/fleet" className="text-[13px] font-medium text-accent hover:underline">
            Fleet
          </Link>
        }
      />
      <CardContent>
        <ul className="divide-y divide-line">
          <li className="flex items-center gap-3 py-2.5 first:pt-0 last:pb-0">
            <span className="min-w-0 flex-1 truncate text-sm font-medium">{fleet.localName}</span>
            <span className="text-[13px] text-muted">This instance</span>
          </li>
          {fleet.instances.map((i) => {
            const problems = i.state === "online" ? healthProblems(i.health) : [];
            return (
              <li key={i.id} className="py-2.5 first:pt-0 last:pb-0">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <span className="min-w-0 flex-1 truncate text-sm font-medium">{i.name}</span>
                  <Badge tone={stateTone(i.state)} dot>
                    {stateLabel(i.state)}
                  </Badge>
                </div>
                {i.state === "version_mismatch" && <p className="mt-0.5 text-[13px] text-muted">Runs {i.version}: read-only from here until both run the same version.</p>}
                {problems.length > 0 && (
                  <ul className="mt-1 space-y-0.5 text-[13px] text-warn">
                    {problems.map((p) => (
                      <li key={p} className="flex gap-1.5">
                        <TriangleAlert className="mt-0.5 size-3.5 shrink-0" aria-hidden />
                        {p}
                      </li>
                    ))}
                  </ul>
                )}
              </li>
            );
          })}
        </ul>
      </CardContent>
    </Card>
  );
}

/** Start page: traffic of the last 24 h, what needs attention, uptime, apps, hosts, nginx and the busiest domains. */
export function DashboardPage() {
  const can = useCan();
  const canAnalytics = can("analytics:read", "any");
  const canHosts = can("hosts:read", "any");
  const fleet = useFleetInstances();
  return (
    <>
      <PageHeader title="Dashboard" />
      <div className="space-y-6">
        <InstancesCard />
        <ProxySuggestions className="space-y-2" />
        {canAnalytics && <TrafficCard />}
        {canAnalytics && <PinnedSegments />}
        <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_20rem]">
          <div className="min-w-0 space-y-6">
            <AttentionCard canCerts={can("certs:read")} canHosts={canHosts} canLogs={can("logs:read", "*")} />
            {can("uptime:read", "*") && <UptimeCard />}
            {(can("apps:read", "app", "*") || fleet.isController) && <AppsCard />}
            {(can("sites:read", "site", "*") || can("apps:read", "app", "*")) && <SecurityCard />}
            {canAnalytics && <TopDomainsCard />}
          </div>
          {canHosts && (
            <div className="space-y-6">
              <HostsCard canWrite={can("hosts:write", "host", "*")} />
              <NginxCard />
            </div>
          )}
        </div>
      </div>
    </>
  );
}
