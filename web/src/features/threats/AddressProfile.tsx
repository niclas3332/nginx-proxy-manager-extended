import { Radar, X } from "lucide-react";
import { Dialog as D } from "radix-ui";
import { useMemo, useState } from "react";
import { Link, useParams } from "react-router";
import { Bar, CartesianGrid, ComposedChart, ReferenceLine, Tooltip, XAxis, YAxis, type TooltipContentProps } from "recharts";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { SkeletonRows } from "../../components/ui/skeleton";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { formatDateTime, formatNumber } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { analyticsOff } from "../analytics/api";
import { validAddress } from "../analytics/conds";
import { countryName } from "../analytics/isoNumeric";
import { DAY_MS } from "../analytics/state";
import { useCan } from "../auth/useMe";
import { originLabel } from "../crowdsec/merge";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { selectionRef, useFleetInstances, useSelection, type Selection } from "../fleet/lists";
import { scenarioLabel } from "../rules/model";
import { AnalyticsOff } from "../settings/AnalyticsSettingsForm";
import { THREAT_RANGES, threatRangeNames, useThreatProfile, type ThreatRange } from "./api";
import { AddressLinks } from "./AddressLinks";
import { BlockStatePanel } from "./BlockState";
import { originText } from "./fleetOrigin";
import { blockReasonLabel, refusedLabel, ruleLabel } from "./labels";
import { instanceSetLabel } from "../fleet/notes";
import { mergeProfiles, type MergedProfile, type ThreatProfilePoint } from "./merge";
import { bucketFormat } from "./RejectionsChart";

/** A point in time on the timeline: a block, its end, a CrowdSec decision or a return after a block. */
type Marker = { t: number; kind: "block" | "end" | "crowdsec" | "back"; text: string; instance?: string };

const markerColor: Record<Marker["kind"], string> = {
  block: "var(--color-danger)",
  end: "var(--color-muted)",
  crowdsec: "var(--color-accent)",
  back: "var(--color-warn)",
};
const markerName: Record<Marker["kind"], string> = { block: "Blocked", end: "Block ended", crowdsec: "CrowdSec", back: "Came back" };

/** The markers of a profile, oldest first: blocks (start and end, "came back" when requests followed), CrowdSec decisions. */
function markers(p: MergedProfile, now: number): Marker[] {
  const out: Marker[] = [];
  for (const b of p.blocks) {
    const who = b.kind === "fleet" ? "Fleet block" : "Block";
    const instance = p.several ? b.instanceName : undefined;
    out.push({ t: b.created_at, kind: "block", text: `${who} of ${b.target}: ${blockReasonLabel(b.reason) || "no reason"}`, instance });
    const end = b.released_at || (b.expires_at && b.expires_at <= now ? b.expires_at : 0);
    if (!b.active && end > 0) {
      out.push({ t: end, kind: "end", text: `${who} of ${b.target} ended${b.released_by ? ` (${b.released_by})` : ""}`, instance });
      if (b.returns !== null && b.returns > 0) out.push({ t: end, kind: "back", text: `Came back: ${formatNumber(b.returns)} ${b.returns === 1 ? "request" : "requests"} after the block ended`, instance });
    }
  }
  for (const d of p.crowdsec) {
    const names = p.several ? instanceSetLabel(d.instances.map((i) => i.name), p.instanceCount) : undefined;
    if (d.first_seen > 0) out.push({ t: d.first_seen, kind: "crowdsec", text: `CrowdSec ${d.type} (${originLabel(d.origin_class)}${d.scenario ? `, ${scenarioLabel(d.scenario)}` : ""})`, instance: names });
    if (d.ended_at > 0) out.push({ t: d.ended_at, kind: "end", text: `CrowdSec ${d.type} ended`, instance: names });
  }
  return out.sort((a, b) => a.t - b.t);
}

/** The bucket start a time falls into; undefined outside the timeline. */
function bucketOf(points: ThreatProfilePoint[], t: number, to: number): number | undefined {
  if (points.length === 0 || t < points[0].t || t >= to) return undefined;
  let found = points[0].t;
  for (const p of points) {
    if (p.t > t) break;
    found = p.t;
  }
  return found;
}

const rangeMs: Record<ThreatRange, number> = { "24h": DAY_MS, "7d": 7 * DAY_MS, "30d": 30 * DAY_MS };

const sum = (m: Record<string, number> | undefined) => Object.values(m ?? {}).reduce((n, v) => n + v, 0);

function Timeline({ p, marks }: { p: MergedProfile; marks: Marker[] }) {
  const fmt = bucketFormat(p.step);
  const rows = useMemo(() => p.timeline.map((x) => ({ t: x.t, requests: x.requests, refused: sum(x.rejected), hits: sum(x.rules), raw: x })), [p.timeline]);
  const lines = useMemo(() => {
    const seen = new Set<string>();
    const out: { x: number; kind: Marker["kind"] }[] = [];
    for (const m of marks) {
      const x = bucketOf(p.timeline, m.t, p.to);
      if (x === undefined || seen.has(`${x}:${m.kind}`)) continue;
      seen.add(`${x}:${m.kind}`);
      out.push({ x, kind: m.kind });
    }
    return out;
  }, [marks, p.timeline, p.to]);
  if (rows.every((r) => r.requests === 0) && lines.length === 0) return <p className="py-8 text-center text-[13px] text-muted">No requests of this address in the range.</p>;
  return (
    <div>
      <div className="h-56 w-full" role="img" aria-label="Requests, refused requests and rule hits of this address over time">
        <ComposedChart responsive style={{ width: "100%", height: 224 }} data={rows} margin={{ top: 8, right: 8, bottom: 0, left: 0 }}>
          <CartesianGrid vertical={false} stroke="var(--color-line)" />
          <XAxis dataKey="t" tickFormatter={(t: number) => fmt.format(t)} tick={{ fontSize: 11 }} minTickGap={32} />
          <YAxis width={44} allowDecimals={false} tick={{ fontSize: 11 }} tickFormatter={(n: number) => formatNumber(n)} />
          <Tooltip content={(tp: TooltipContentProps) => <Hover p={tp} fmt={fmt} />} />
          <Bar dataKey="requests" name="Requests" fill="var(--color-accent)" fillOpacity={0.35} isAnimationActive={false} />
          <Bar dataKey="refused" name="Refused" fill="var(--color-danger)" isAnimationActive={false} />
          <Bar dataKey="hits" name="Rule hits" fill="var(--color-warn)" isAnimationActive={false} />
          {lines.map((l) => (
            <ReferenceLine key={`${l.x}:${l.kind}`} x={l.x} stroke={markerColor[l.kind]} strokeDasharray={l.kind === "end" ? "2 3" : "4 3"} strokeWidth={1.5} ifOverflow="extendDomain" />
          ))}
        </ComposedChart>
      </div>
      <ul className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
        <li className="flex items-center gap-1.5">
          <span className="size-2.5 rounded-sm bg-accent/35" aria-hidden />
          Requests
        </li>
        <li className="flex items-center gap-1.5">
          <span className="size-2.5 rounded-sm bg-danger" aria-hidden />
          Refused
        </li>
        <li className="flex items-center gap-1.5">
          <span className="size-2.5 rounded-sm bg-warn" aria-hidden />
          Rule hits
        </li>
        {(Object.keys(markerName) as Marker["kind"][]).map((k) => (
          <li key={k} className="flex items-center gap-1.5">
            <span className="h-3 w-0 border-l-2 border-dashed" style={{ borderColor: markerColor[k] }} aria-hidden />
            {markerName[k]}
          </li>
        ))}
      </ul>
    </div>
  );
}

function Hover({ p, fmt }: { p: TooltipContentProps; fmt: Intl.DateTimeFormat }) {
  if (!p.active || !p.payload?.length) return null;
  const row = p.payload[0].payload as { t: number; requests: number; refused: number; hits: number; raw: ThreatProfilePoint };
  const refused = Object.entries(row.raw.rejected ?? {}).filter(([, n]) => n > 0);
  const rules = Object.entries(row.raw.rules ?? {}).filter(([, n]) => n > 0);
  return (
    <div className="max-w-72 rounded-md border border-line bg-surface px-2.5 py-1.5 text-xs shadow-md">
      <p className="mb-1 text-muted">{fmt.format(row.t)} UTC</p>
      <p className="tabular-nums">Requests: {formatNumber(row.requests)}</p>
      {refused.map(([c, n]) => (
        <p key={c} className="tabular-nums text-danger">
          Refused by {refusedLabel(c)}: {formatNumber(n)}
        </p>
      ))}
      {rules.map(([r, n]) => (
        <p key={r} className="tabular-nums">
          Rule {ruleLabel(r)}: {formatNumber(n)}
        </p>
      ))}
    </div>
  );
}

/** Rule hits per bucket, newest first (at most 50 rows). */
function RuleHits({ p }: { p: MergedProfile }) {
  const fmt = bucketFormat(p.step);
  const rows = useMemo(() => {
    const out: { t: number; rule: string; n: number }[] = [];
    for (const x of p.timeline) for (const [rule, n] of Object.entries(x.rules ?? {})) if (n > 0) out.push({ t: x.t, rule, n });
    return out.sort((a, b) => b.t - a.t || a.rule.localeCompare(b.rule)).slice(0, 50);
  }, [p.timeline]);
  if (rows.length === 0) return <p className="text-[13px] text-muted">No rule hits in the range.</p>;
  return (
    <Table>
      <THead>
        <tr>
          <TH>{p.step === "day" ? "Day (UTC)" : "Hour (UTC)"}</TH>
          <TH>Rule</TH>
          <TH className="text-right">Hits</TH>
        </tr>
      </THead>
      <TBody>
        {rows.map((r) => (
          <TR key={`${r.t}:${r.rule}`}>
            <TD className="text-[13px] whitespace-nowrap tabular-nums">{fmt.format(r.t)}</TD>
            <TD className="text-[13px]">{ruleLabel(r.rule)}</TD>
            <TD className="text-right text-[13px] tabular-nums">{formatNumber(r.n)}</TD>
          </TR>
        ))}
      </TBody>
    </Table>
  );
}

function Blocks({ p, now }: { p: MergedProfile; now: number }) {
  const fleet = useFleetInstances();
  if (p.blocks.length === 0) return <p className="text-[13px] text-muted">npme never blocked this address.</p>;
  return (
    <Table>
      <THead>
        <tr>
          <TH>Target</TH>
          {p.several && <TH>Instance</TH>}
          <TH>Reason</TH>
          <TH className="hidden sm:table-cell">Created</TH>
          <TH>State</TH>
          <TH className="text-right" title="Requests after the block ended">
            Came back
          </TH>
        </tr>
      </THead>
      <TBody>
        {p.blocks.map((b) => {
          const end = b.released_at || (b.expires_at && b.expires_at <= now ? b.expires_at : 0);
          return (
            <TR key={`${b.instance ?? "local"}:${b.id}`}>
              <TD className="font-mono text-[13px]">{b.target}</TD>
              {p.several && <TD className="max-w-32 truncate text-[13px]">{b.instanceName}</TD>}
              <TD className="text-[13px]">
                <span className="flex flex-wrap items-center gap-1.5">
                  {b.kind === "fleet" && <Badge className="px-1.5">Fleet</Badge>}
                  {blockReasonLabel(b.reason) || "–"}
                </span>
                {b.kind === "fleet" && b.origin && <span className="block text-xs text-muted">{originText(b.origin, fleet)}</span>}
              </TD>
              <TD className="hidden text-[13px] whitespace-nowrap sm:table-cell">{formatDateTime(b.created_at)}</TD>
              <TD className="text-[13px] whitespace-nowrap">
                {b.active ? (
                  <Badge tone="danger" className="px-1.5">
                    {b.expires_at ? `Until ${formatDateTime(b.expires_at)}` : "Until unblocked"}
                  </Badge>
                ) : (
                  <span className="text-muted">{end ? `Ended ${formatDateTime(end)}` : "Ended"}</span>
                )}
              </TD>
              <TD className="text-right text-[13px] tabular-nums">{b.returns === null ? "–" : formatNumber(b.returns)}</TD>
            </TR>
          );
        })}
      </TBody>
    </Table>
  );
}

function Decisions({ p }: { p: MergedProfile }) {
  if (p.crowdsec.length === 0) return <p className="text-[13px] text-muted">No CrowdSec decision for this address in the kept history (30 days).</p>;
  return (
    <Table>
      <THead>
        <tr>
          <TH>Type</TH>
          {p.several && <TH>Instance</TH>}
          <TH>Origin</TH>
          <TH className="hidden md:table-cell">Scenario</TH>
          <TH className="hidden sm:table-cell">First seen</TH>
          <TH>State</TH>
        </tr>
      </THead>
      <TBody>
        {p.crowdsec.map((d) => (
          <TR key={`${d.lapi_key}:${d.decision_id}`}>
            <TD className="text-[13px]">
              <Badge tone={d.type === "captcha" ? "warn" : "neutral"}>{d.type}</Badge>
            </TD>
            {p.several && (
              <TD className="max-w-32 truncate text-[13px]" title={d.instances.map((i) => i.name).join(", ")}>
                {instanceSetLabel(d.instances.map((i) => i.name), p.instanceCount)}
              </TD>
            )}
            <TD className="text-[13px]">{originLabel(d.origin_class)}</TD>
            <TD className="hidden max-w-56 truncate text-[13px] md:table-cell" title={d.scenario}>
              {scenarioLabel(d.scenario)}
            </TD>
            <TD className="hidden text-[13px] whitespace-nowrap sm:table-cell">{d.first_seen ? formatDateTime(d.first_seen) : "–"}</TD>
            <TD className="text-[13px] whitespace-nowrap">
              {d.active ? `Active until ${formatDateTime(d.until)}` : <span className="text-muted">{d.ended_at ? `Ended ${formatDateTime(d.ended_at)}` : "Ended"}</span>}
            </TD>
          </TR>
        ))}
      </TBody>
    </Table>
  );
}

function Facts({ p }: { p: MergedProfile }) {
  const facts: [string, string][] = [
    ["First seen", p.firstSeen ? formatDateTime(p.firstSeen) : "–"],
    ["Last seen", p.lastSeen ? formatDateTime(p.lastSeen) : "–"],
    ["Country", p.country ? `${countryName(p.country)} (${p.country})` : "Unknown"],
    ["Network", p.asn > 0 ? `AS${p.asn}${p.asnOrg ? ` ${p.asnOrg}` : ""}` : "Unknown"],
    ["Requests", formatNumber(p.requests)],
    ["Requests after its latest block", formatNumber(p.returns)],
  ];
  return (
    <dl className="grid gap-x-6 gap-y-3 text-[13px] sm:grid-cols-3">
      {facts.map(([k, v]) => (
        <div key={k} className="min-w-0">
          <dt className="text-muted">{k}</dt>
          <dd className="truncate font-medium" title={v}>
            {v}
          </dd>
        </div>
      ))}
    </dl>
  );
}

/**
 * The profile of one address: facts, timeline with block and CrowdSec markers, blocks, CrowdSec decisions and rule
 * hits. selection: the instance to ask (undefined = the page's selection; All on a controller = every instance, summed).
 */
export function AddressProfile({ ip, selection }: { ip: string; selection?: Selection }) {
  const can = useCan();
  const sel = useSelection();
  const [range, setRange] = useState<ThreatRange>("7d");
  const allowed = can("logs:read", "*") && can("analytics:read", "*");
  const valid = validAddress(ip);
  const q = useThreatProfile(ip, range, selection, allowed && valid);
  const p = useMemo(() => mergeProfiles(q.query.data ?? []), [q.query.data]);
  // When the answer arrived: blocks whose expiry lies before it have ended.
  const now = q.query.dataUpdatedAt;
  const marks = useMemo(() => (p ? markers(p, now) : []), [p, now]);
  const target = selection ?? sel.value;

  if (!allowed) return <p className="text-sm text-muted">You need the read rights for logs and analytics on all resources to see address profiles.</p>;
  if (!valid) return <p className="text-sm text-muted">“{ip}” is not a single IP address.</p>;
  const off = analyticsOff(q.query.error, q.instances);
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Tabs value={range} onValueChange={(v) => setRange(v as ThreatRange)}>
          <TabsList aria-label="Range">
            {THREAT_RANGES.map((r) => (
              <TabsTrigger key={r} value={r}>
                {threatRangeNames[r]}
              </TabsTrigger>
            ))}
          </TabsList>
        </Tabs>
        <AddressLinks ip={ip} skip="profile" traffic={selectionRef(target)} list={selectionRef(target)} since={now ? now - rangeMs[range] : undefined} />
      </div>
      <BlockStatePanel ip={ip} selection={target} p={p ?? undefined} />
      <InstanceBanners instances={q.instances} what="address profiles" />
      {off ? (
        <AnalyticsOff hint={toProblem(q.query.error).hint} />
      ) : q.query.isError ? (
        <ProblemAlert problem={toProblem(q.query.error)} />
      ) : !p ? (
        <SkeletonRows rows={5} />
      ) : p.unavailable ? (
        <p role="note" className="rounded-lg border border-line bg-raised/50 px-3.5 py-2.5 text-[13px]">
          npme stores this address only shortened (the privacy level of the hosts it reached), so there is no profile of it.
        </p>
      ) : (
        <>
          <Facts p={p} />
          {p.several && <p className="text-xs text-muted">The numbers are summed over the instances that saw this address.</p>}
          <Card>
            <CardHeader title="Timeline" description={`Requests, refused requests and rule hits per ${p.step === "day" ? "day" : "hour"} (UTC), from the stored single requests`} />
            <CardContent className="space-y-3">
              <Timeline p={p} marks={marks} />
              {marks.length > 0 && (
                <ul className="space-y-1 text-[13px]" aria-label="Markers">
                  {marks.map((m, i) => (
                    <li key={i} className="flex flex-wrap items-baseline gap-x-2">
                      <span className="size-2 shrink-0 translate-y-[-1px] rounded-full" style={{ background: markerColor[m.kind] }} aria-hidden />
                      <span className="text-muted tabular-nums">{formatDateTime(m.t)}</span>
                      <span>{m.text}</span>
                      {m.instance && <span className="text-xs text-muted">· {m.instance}</span>}
                    </li>
                  ))}
                </ul>
              )}
            </CardContent>
          </Card>
          <Card>
            <CardHeader title="Blocks" description="npme blocks of this address and range blocks that contain it, ended ones too" />
            <CardContent>
              <Blocks p={p} now={now} />
            </CardContent>
          </Card>
          <Card>
            <CardHeader title="CrowdSec decisions" />
            <CardContent>
              <Decisions p={p} />
            </CardContent>
          </Card>
          <Card>
            <CardHeader title="Rule hits" />
            <CardContent>
              <RuleHits p={p} />
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}

/** Side panel with the profile of ip (open while ip is set). selection: the instance to ask. */
export function AddressProfileSheet({ ip, selection, href, onClose }: { ip: string | null; selection?: Selection; href: string; onClose: () => void }) {
  return (
    <D.Root open={ip !== null} onOpenChange={(o) => !o && onClose()}>
      <D.Portal>
        <D.Overlay className="fixed inset-0 z-50 bg-ink/40 animate-fade-in dark:bg-black/60" />
        <D.Content
          aria-describedby={undefined}
          className="fixed inset-y-0 right-0 z-50 flex w-[48rem] max-w-full flex-col border-l border-line bg-surface shadow-xl animate-slide-in-right"
        >
          {ip !== null && (
            <>
              <div className="flex items-start gap-3 border-b border-line px-5 py-4">
                <div className="min-w-0 flex-1">
                  <D.Title className="flex items-center gap-2 text-[15px] font-semibold">
                    <Radar className="size-4 text-muted" aria-hidden />
                    <span className="truncate font-mono">{ip}</span>
                  </D.Title>
                  <Link to={href} className="mt-1 inline-block text-[13px] text-accent hover:underline" onClick={onClose}>
                    Open as a page
                  </Link>
                </div>
                <D.Close className="grid size-8 shrink-0 place-items-center rounded-md text-muted hover:bg-raised hover:text-ink" aria-label="Close address profile">
                  <X className="size-4" />
                </D.Close>
              </div>
              <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">
                <AddressProfile ip={ip} selection={selection} />
              </div>
            </>
          )}
        </D.Content>
      </D.Portal>
    </D.Root>
  );
}

/** Route /threats/address/:ip: the profile as a page (deep link; it asks the instances of the selection). */
export function AddressProfilePage() {
  const { ip: raw = "" } = useParams();
  const ip = raw.trim();
  return (
    <>
      <PageHeader title="Address profile" description={<span className="font-mono">{ip}</span>} />
      {validAddress(ip) ? (
        <AddressProfile ip={ip} />
      ) : (
        <EmptyState icon={<Radar />} title="Not an address" description="The profile needs a single IPv4 or IPv6 address." />
      )}
    </>
  );
}
