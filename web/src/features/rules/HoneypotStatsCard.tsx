// "How well your honeypots work" at the bottom of Rules → Honeypot (owner UX round 2026-12-21, item 27): per honeypot
// and in total the hits, caught addresses, blocks, real-host requests before and refused ones after, the first hit after
// creation and the top countries, for 24 hours, 7 days or 30 days. Under All every instance, addresses counted once.
import { useMemo, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { DataTable, type Column } from "../../components/ui/data-table";
import { Skeleton } from "../../components/ui/skeleton";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { ProblemAlert } from "../../components/ProblemAlert";
import { formatDateTime, formatNumber } from "../../lib/format";
import { analyticsRetry, toProblem } from "../../lib/problem";
import { analyticsOff } from "../analytics/api";
import { countryName } from "../analytics/isoNumeric";
import { useCan } from "../auth/useMe";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { instancePath } from "../fleet/instance";
import { useLiveFleet, type Tagged } from "../fleet/lists";
import { THREAT_RANGES, threatRangeNames, type ThreatRange } from "../threats/api";
import { durationText } from "../threats/Funnel";
import { newSalt } from "../threats/addrHash";
import { instanceTotals, medianTimeToFirstHit, mergeTotals, timeToFirstHit, type CountryCount, type HoneypotHost, type HoneypotStats, type HoneypotTotals } from "./honeypotStats";

type HostRow = Tagged<HoneypotHost>;
type InstanceRow = { key: string; name: string; totals: HoneypotTotals };

const pickOne = (b: unknown): HoneypotStats[] => [b as HoneypotStats];

const help = {
  hits: "Requests to the honeypots (not ACME challenges)",
  caught: "Distinct addresses among the hits",
  blocked: "Addresses a honeypot block made in the range covers (also copies of another instance's honeypot block)",
  before: "Blocked addresses that had sent requests to a real host (not a honeypot) in the range before their block",
  saved: "Requests of the blocked addresses to real hosts that npme refused after the block",
  first: "Time from creating the honeypot host to its first hit",
};

function countriesText(list: CountryCount[] | null | undefined): string {
  const l = list ?? [];
  if (l.length === 0) return "–";
  return l.map((c) => `${c.country ? countryName(c.country) : "Unknown"} ${formatNumber(c.addresses)}`).join(" · ");
}

function FirstHit({ h }: { h: HoneypotHost }) {
  const s = timeToFirstHit(h);
  if (s === null) return <span className="text-muted">No hit yet</span>;
  const title = `Created ${formatDateTime(h.created_at)}, first hit ${formatDateTime(h.first_hit_at)}${h.first_hit_hourly ? " (hour precision: older than the raw request rows)" : ""}`;
  return (
    <span title={title}>
      {h.first_hit_hourly ? "≈ " : ""}
      {durationText(s)}
    </span>
  );
}

function hostColumns(showInstance: boolean): Column<HostRow>[] {
  const num = (key: string, header: string, title: string, value: (h: HostRow) => number): Column<HostRow> => ({
    key,
    header: <span title={title}>{header}</span>,
    sort: { value, desc: true },
    className: "text-right text-[13px] tabular-nums",
    cell: (h) => formatNumber(value(h)),
  });
  const out: Column<HostRow>[] = [
    {
      key: "domain",
      header: "Honeypot",
      sort: (h) => h.domains?.[0] ?? h.host_id,
      className: "max-w-64",
      cell: (h) => (
        <>
          <Link to={instancePath(h._instance, `/hosts/${h.host_id}`)} className="block truncate font-mono text-[13px] hover:underline" title={(h.domains ?? []).join(", ")}>
            {h.domains?.[0] ?? h.host_id}
          </Link>
          {!h.enabled && <span className="text-xs text-muted">disabled</span>}
        </>
      ),
    },
  ];
  if (showInstance) out.push({ key: "instance", header: "Instance", sort: (h) => h._instanceName, className: "max-w-32 truncate text-[13px]", cell: (h) => h._instanceName });
  out.push(
    num("hits", "Hits", help.hits, (h) => h.numbers.hits),
    num("caught", "Caught", help.caught, (h) => h.numbers.addresses),
    num("blocked", "Blocked", help.blocked, (h) => h.numbers.blocked),
    num("before", "Seen on real hosts first", help.before, (h) => h.numbers.hit_real_before),
    num("saved", "Requests refused after", help.saved, (h) => h.numbers.saved_requests),
    {
      key: "first",
      header: <span title={help.first}>First hit after</span>,
      sort: (h) => timeToFirstHit(h),
      className: "text-[13px] whitespace-nowrap",
      cell: (h) => <FirstHit h={h} />,
    },
    { key: "countries", header: "Top countries", className: "max-w-64 truncate text-[13px] text-muted", cell: (h) => <span title={countriesText(h.numbers.countries)}>{countriesText(h.numbers.countries)}</span> },
  );
  return out;
}

const instanceColumns: Column<InstanceRow>[] = [
  { key: "name", header: "Instance", sort: (r) => r.name, className: "text-[13px]", cell: (r) => r.name },
  ...(
    [
      ["hits", "Hits", help.hits, (t: HoneypotTotals) => t.hits],
      ["caught", "Caught", help.caught, (t: HoneypotTotals) => t.addresses],
      ["blocked", "Blocked", help.blocked, (t: HoneypotTotals) => t.blocked],
      ["before", "Seen on real hosts first", help.before, (t: HoneypotTotals) => t.hitRealBefore],
      ["saved", "Requests refused after", help.saved, (t: HoneypotTotals) => t.saved],
    ] as const
  ).map(
    ([key, header, title, value]): Column<InstanceRow> => ({
      key,
      header: <span title={title}>{header}</span>,
      sort: { value: (r) => value(r.totals), desc: true },
      className: "text-right text-[13px] tabular-nums",
      cell: (r) => formatNumber(value(r.totals)),
    }),
  ),
  { key: "countries", header: "Top countries", className: "max-w-64 truncate text-[13px] text-muted", cell: (r) => countriesText(r.totals.countries) },
];

function Tile({ label, value, title }: { label: string; value: ReactNode; title: string }) {
  return (
    <div title={title} className="rounded-lg border border-line bg-raised/40 px-3 py-2">
      <dt className="text-xs text-muted">{label}</dt>
      <dd className="text-lg font-semibold tabular-nums">{value}</dd>
    </div>
  );
}

/** The statistics card; showInstance: under All on a controller (instance column, per-instance totals). */
export function HoneypotStatsCard({ showInstance }: { showInstance: boolean }) {
  const can = useCan();
  const allowed = can("analytics:read", "*") && can("logs:read", "*");
  const [range, setRange] = useState<ThreatRange>("24h");
  // One salt for the life of the card: the same for every instance and every refetch (so the cache keeps working).
  const [salt] = useState(newSalt);
  const query = { range, salt };
  const live = useLiveFleet<HoneypotStats>("get-honeypot-stats", query, pickOne, {
    key: ["analytics", "honeypot-stats", range, salt],
    enabled: allowed,
    retry: analyticsRetry,
    keepPrevious: true,
    refetchInterval: 60_000,
  });
  const answers = useMemo(() => live.query.data ?? [], [live.query.data]);
  const hosts: HostRow[] = useMemo(
    () => answers.flatMap((a) => (a.hosts ?? []).map((h) => ({ ...h, _instance: a._instance, _instanceName: a._instanceName }))),
    [answers],
  );
  const totals = useMemo(() => (answers.length > 0 ? mergeTotals(answers) : null), [answers]);
  const perInstance: InstanceRow[] = useMemo(
    () => answers.map((a) => ({ key: a._instance ?? "local", name: a._instanceName, totals: instanceTotals(a) })),
    [answers],
  );
  const median = medianTimeToFirstHit(hosts);
  const partialFrom = answers.filter((a) => a.partial).map((a) => a.from);
  const several = answers.length > 1;

  const header = (
    <CardHeader
      title="How well your honeypots work"
      description="Hits, caught and blocked addresses, and what the blocks saved on your real hosts."
      actions={
        <Tabs value={range} onValueChange={(v) => setRange(v as ThreatRange)}>
          <TabsList aria-label="Range of the honeypot statistics">
            {THREAT_RANGES.map((r) => (
              <TabsTrigger key={r} value={r}>
                {threatRangeNames[r]}
              </TabsTrigger>
            ))}
          </TabsList>
        </Tabs>
      }
    />
  );
  let body: ReactNode;
  if (!allowed) {
    body = <p className="text-[13px] text-muted">The statistics need the read rights for logs and analytics on all resources.</p>;
  } else if (analyticsOff(live.query.error, live.instances)) {
    body = <p className="text-[13px] text-muted">Analytics storage is off{showInstance ? " on every instance" : ""}: the honeypot statistics need the stored requests.</p>;
  } else if (live.query.error && answers.length === 0) {
    body = <ProblemAlert problem={toProblem(live.query.error)} />;
  } else if (!totals) {
    body = <Skeleton className="h-40" />;
  } else {
    body = (
      <div className="space-y-4">
        <InstanceBanners instances={live.instances} what="honeypot statistics" />
        <dl className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
          <Tile label="Hits" value={formatNumber(totals.hits)} title={help.hits} />
          <Tile label="Addresses caught" value={formatNumber(totals.addresses)} title={help.caught} />
          <Tile label="Blocked" value={formatNumber(totals.blocked)} title={help.blocked} />
          <Tile label="Seen on real hosts first" value={formatNumber(totals.hitRealBefore)} title={help.before} />
          <Tile label="Requests refused after" value={formatNumber(totals.saved)} title={help.saved} />
          <Tile label="Median first hit after" value={median === null ? "–" : durationText(median)} title={`${help.first}, median over the honeypots with a hit`} />
        </dl>
        <p className="text-[13px]">
          <span className="text-muted">Top countries of the caught addresses: </span>
          {countriesText(totals.countries)}
        </p>
        <div className="space-y-1 text-xs text-muted">
          {!several && totals.fleetBlocked > 0 && (
            <p>{formatNumber(totals.fleetBlocked)} of the blocked addresses come from copies of another instance's honeypot blocks (fleet blocks).</p>
          )}
          {several && <p>Addresses seen on several instances count once; hits and refused requests are added up.</p>}
          {totals.approx && <p>An instance had more addresses than it lists (over 10,000): its addresses are added, not matched across instances.</p>}
          {partialFrom.length > 0 && <p>The raw request rows reach back to {formatDateTime(Math.max(...partialFrom))}: the numbers start there.</p>}
          {answers.some((a) => a.blocks_sampled) && <p>More than 10,000 blocks were made in this range: the newest 10,000 were used.</p>}
        </div>
        {several && (
          <DataTable
            rows={perInstance}
            rowKey={(r) => r.key}
            columns={instanceColumns}
            initial={{ sort: { key: "hits", dir: "desc" } }}
            label="Search instances"
            placeholder="Search instance"
            search={(r) => [r.name]}
            what="instances"
          />
        )}
        {hosts.length === 0 ? (
          <p className="text-[13px] text-muted">No honeypot host yet. Create one under Hosts with the kind Honeypot.</p>
        ) : (
          <DataTable
            rows={hosts}
            rowKey={(h) => `${h._instance ?? "local"}:${h.host_id}`}
            columns={hostColumns(showInstance)}
            search={(h) => [...(h.domains ?? []), showInstance ? h._instanceName : null]}
            filters={showInstance ? [{ key: "instance", label: "Instance", value: (h) => h._instanceName }] : []}
            groups={showInstance ? [{ key: "instance", label: "Group by instance", value: (h) => ({ key: h._instance ?? "local", name: h._instanceName }) }] : []}
            initial={{ sort: { key: "hits", dir: "desc" } }}
            label="Search honeypot statistics"
            placeholder="Search domain"
            what="honeypots"
          />
        )}
      </div>
    );
  }
  return (
    <Card>
      {header}
      <CardContent>{body}</CardContent>
    </Card>
  );
}
