import { useQueries } from "@tanstack/react-query";
import { Radar } from "lucide-react";
import { useCallback, useMemo, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Skeleton, SkeletonRows } from "../../components/ui/skeleton";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { formatDateTime, formatNumber, formatPercent } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { analyticsOff, rowHostKey, useHostName, type TopItem } from "../analytics/api";
import { useBlockState } from "../analytics/blockState";
import { AddressBadge, RowBlockMenu } from "../analytics/components/BlockBadges";
import { FilterBar } from "../analytics/components/FilterBar";
import { WorldMap } from "../analytics/components/WorldMap";
import { normalizeValue, valueError, type Cond, type CondField } from "../analytics/conds";
import { countryName } from "../analytics/isoNumeric";
import { useAnalyticsNow, useAnalyticsState, type AnalyticsState, type SetOpts } from "../analytics/state";
import { useCan } from "../auth/useMe";
import { InstanceBanners } from "../fleet/InstanceBanners";
import type { InstanceRef } from "../fleet/instance";
import { useFleetInstances, useSelection, type Selection } from "../fleet/lists";
import { analyticsSettingsQuery } from "../hosts/api";
import { AnalyticsOff } from "../settings/AnalyticsSettingsForm";
import { REFUSED, requestsHref, RULE_HIT, THREAT_RANGES, threatRange, threatRangeNames, useThreatAddresses, useThreatHashes, useThreats, threatsKey, type ThreatRange } from "./api";
import { FleetThreats } from "./FleetThreats";
import { Funnel } from "./Funnel";
import { REQUEST_RULES, ruleLabel } from "./labels";
import { newSalt } from "./addrHash";
import { currentSets, mergeThreats, retentionText, type Figure, type MergedThreats, type ThreatTopItem, type Unmatched } from "./merge";
import { AddressLinksMenu } from "./AddressLinks";
import { ProfileLink } from "./ProfileLink";
import { RejectionsChart } from "./RejectionsChart";

const linkClass = "text-accent hover:underline";

/** A condition of field = value, or null when the value cannot be one (an empty user agent). */
function isCond(field: CondField, value: string): Cond | null {
  const v = normalizeValue(field, value);
  return valueError(field, v) === null ? { field, op: "is", values: [v] } : null;
}

const figureNames: Record<Figure | "rules", string> = {
  all: "the detection rate",
  refused: "refused addresses",
  detected: "detected addresses",
  watched: "watched now",
  funnelWatched: "the block conversion",
  blocked: "the block conversion",
  pushed: "the block conversion",
  banned: "the block conversion",
  cameBack: "the block conversion",
  knownBefore: "the block conversion",
  repeat: "the block conversion",
  rules: "detection by rule",
};

/**
 * The note of the instances whose addresses are added to the fleet numbers, not matched with the other instances. One
 * note per reason (and figures): instances with the same reason are named together.
 */
function unmatchedText(u: Unmatched, names: string[]): string {
  const who = names.join(", ");
  const many = names.length > 1;
  if (u.reason === "missing") return `${who}: ${many ? "their" : "its"} address hashes did not load, so ${many ? "their" : "its"} address numbers are added to the totals, not matched with the other instances.`;
  if (u.reason === "older") return `${who} ${many ? "run" : "runs"} an older npme version: ${many ? "their" : "its"} address numbers are added to the totals, not matched with the other instances, so an address ${many ? "they share" : "it shares"} with another instance counts twice.`;
  const what = [...new Set(u.figures.map((f) => figureNames[f]))];
  const list = what.length > 1 ? `${what.slice(0, -1).join(", ")} and ${what[what.length - 1]}` : what[0];
  return `${who} ${many ? "have" : "has"} more than 10,000 addresses in this range: for ${list}, ${many ? "their" : "its"} addresses beyond the first 10,000 are added, not matched with the other instances.`;
}

/** The unmatched instances grouped by their note (same reason and figures). */
function unmatchedGroups(list: Unmatched[]): { u: Unmatched; names: string[] }[] {
  const out = new Map<string, { u: Unmatched; names: string[] }>();
  for (const u of list) {
    const key = u.reason === "cap" ? `cap:${[...new Set(u.figures.map((f) => figureNames[f]))].join(",")}` : u.reason;
    const g = out.get(key);
    if (g) g.names.push(u.name);
    else out.set(key, { u, names: [u.name] });
  }
  return [...out.values()];
}

/** "Only inside the raw retention (7 days)" for the instances whose answer lies beyond their raw retention. */
function useRawText(refs: InstanceRef[]): string {
  const results = useQueries({ queries: refs.map((r) => analyticsSettingsQuery(r)) });
  const days = results.map((r) => r.data?.raw_retention_days).filter((d): d is number => d !== undefined);
  const n = retentionText(days);
  return n ? `Only inside the raw retention (${n})` : "Only inside the raw retention";
}

/** A count that opens the request list (href), or a muted dash with the raw retention text when it is null. */
/** Title of an address figure while the address hashes of the instances are loading. */
const PENDING_TEXT = "Loading the address numbers of every instance";

function Num({ value, href, rawText, format = formatNumber, pending }: { value: number | null | undefined; href?: string; rawText: string; format?: (n: number) => string; pending?: boolean }) {
  if (pending)
    return (
      <span className="text-muted" title={PENDING_TEXT}>
        …
      </span>
    );
  if (value === null || value === undefined)
    return (
      <span className="text-muted" title={rawText}>
        –
      </span>
    );
  return href ? (
    <Link to={href} className={linkClass}>
      {format(value)}
    </Link>
  ) : (
    <>{format(value)}</>
  );
}

function Tiles({ data, href, watchedHref, rawText }: { data: MergedThreats; href: (conds: Cond[]) => string; watchedHref: string; rawText: string }) {
  const k = data.kpis;
  const p = data.addressPending;
  const tiles: { label: string; help: string; value: ReactNode }[] = [
    { label: "Refused requests", help: "Requests npme refused on purpose (every reason below)", value: <Num value={k.rejected} href={href([REFUSED])} rawText={rawText} /> },
    { label: "Share of all requests", help: "Refused requests / all requests of the range", value: <Num value={k.rejected_share} href={href([REFUSED])} rawText={rawText} format={formatPercent} /> },
    { label: "Refused addresses", help: "Distinct full addresses with a refused request", value: <Num value={k.rejected_addresses} href={href([REFUSED])} rawText={rawText} pending={p} /> },
    {
      label: "Detected addresses",
      help: "Distinct addresses with a rule hit, or a many-404s, host-sweep or rate-limit block",
      value: <Num value={k.detected_addresses} href={href([RULE_HIT])} rawText={rawText} pending={p} />,
    },
    { label: "Detection rate", help: "Detected addresses / all distinct addresses of the range", value: <Num value={k.detection_rate} href={href([RULE_HIT])} rawText={rawText} format={formatPercent} pending={p} /> },
    { label: "Watched now", help: "Addresses on the scanner's watch list now (Blocked IPs → Watching)", value: <Num value={k.watched_now} href={watchedHref} rawText={rawText} pending={p} /> },
  ];
  return (
    <Card aria-label="Totals" className="overflow-hidden">
      <dl className="grid grid-cols-2 py-1 sm:grid-cols-3 lg:grid-cols-6">
        {tiles.map((t) => (
          <div key={t.label} className="min-w-0 px-5 py-4" title={t.help}>
            <dt className="truncate text-[13px] text-muted">{t.label}</dt>
            <dd className="mt-1 text-2xl font-semibold tracking-tight tabular-nums">{t.value}</dd>
          </div>
        ))}
      </dl>
    </Card>
  );
}

/** A top list of the raw rows (autonomous systems, paths, user agents); null beyond the raw retention. */
function RawTop({ title, items, field, href, rawText, mono }: { title: string; items: ThreatTopItem[] | null; field: CondField; href: (c: Cond) => string; rawText: string; mono?: boolean }) {
  return (
    <Card>
      <CardHeader title={title} description="Refused or rule-hit requests" />
      <CardContent>
        {items === null ? (
          <p className="py-4 text-center text-[13px] text-muted">{rawText}.</p>
        ) : items.length === 0 ? (
          <p className="py-4 text-center text-[13px] text-muted">Nothing in this range.</p>
        ) : (
          <Table>
            <TBody>
              {items.map((x) => {
                const c = isCond(field, x.key);
                const label = field === "asn" ? x.label || `AS${x.key}` : x.key || "(empty)";
                return (
                  <TR key={x.key}>
                    <TD className="max-w-72 text-[13px]">
                      <span className={mono ? "block truncate font-mono" : "block truncate"} title={label}>
                        {label}
                      </span>
                      {field === "asn" && <span className="block text-xs text-muted">AS{x.key}</span>}
                    </TD>
                    <TD className="text-right text-[13px] tabular-nums" title="Opens every request that matches, refused or not">
                      {c ? (
                        <Link to={href(c)} className={linkClass}>
                          {formatNumber(x.requests)}
                        </Link>
                      ) : (
                        formatNumber(x.requests)
                      )}
                    </TD>
                  </TR>
                );
              })}
            </TBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}

function Detection({ data, href, blockedHref, rawText }: { data: MergedThreats; href: (c: Cond) => string; blockedHref: string; rawText: string }) {
  const rules = data.detection;
  const max = Math.max(1, ...(rules ?? []).map((r) => r.addresses));
  return (
    <Card>
      <CardHeader title="Detection by rule" description="Distinct addresses per blocking rule" />
      <CardContent>
        {data.addressPending ? (
          <Skeleton className="h-32 w-full" title={PENDING_TEXT} />
        ) : rules === null ? (
          <p className="py-4 text-center text-[13px] text-muted">{rawText}.</p>
        ) : rules.length === 0 ? (
          <p className="py-4 text-center text-[13px] text-muted">No address hit a rule in this range.</p>
        ) : (
          <ol className="space-y-2">
            {rules.map((r) => {
              const perRequest = REQUEST_RULES.includes(r.rule);
              return (
                <li key={r.rule} className="grid grid-cols-[9.5rem_minmax(0,1fr)_4rem] items-center gap-3 text-[13px]">
                  <span className="truncate" title={perRequest ? undefined : "An address rule: counted from its blocks"}>
                    {ruleLabel(r.rule)}
                  </span>
                  <span className="h-4 rounded bg-raised/70" aria-hidden>
                    <span className="block h-full rounded bg-warn/70" style={{ width: `${(r.addresses / max) * 100}%` }} />
                  </span>
                  <span className="text-right font-medium tabular-nums">
                    <Link
                      to={perRequest ? href({ field: "rule", op: "is", values: [r.rule] }) : blockedHref}
                      className={linkClass}
                      title={perRequest ? "Show the requests that hit this rule" : "Show the blocks on Blocked IPs"}
                    >
                      {formatNumber(r.addresses)}
                    </Link>
                  </span>
                </li>
              );
            })}
          </ol>
        )}
      </CardContent>
    </Card>
  );
}

function Countries({ data, state, onChange, href }: { data: MergedThreats; state: AnalyticsState; onChange: (s: AnalyticsState) => void; href: (c: Cond[]) => string }) {
  const items: TopItem[] = data.countries.map((c) => ({ key: c.country, label: c.country, requests: c.rejected + c.rule_hits, visitors: null, avg_response_ms: null }));
  return (
    <Card>
      <CardHeader title="Top countries" description="Refused requests and rule hits. Click a country on the map to filter the page by it." />
      <CardContent className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_20rem]">
        <WorldMap items={items.filter((i) => i.key)} state={state} onChange={onChange} unit={{ one: "refused or flagged request", many: "refused or flagged requests" }} />
        {data.countries.length === 0 ? (
          <p className="py-4 text-center text-[13px] text-muted">Nothing in this range.</p>
        ) : (
          <Table>
            <THead>
              <tr>
                <TH>Country</TH>
                <TH className="text-right">Refused</TH>
                <TH className="text-right">Rule hits</TH>
              </tr>
            </THead>
            <TBody>
              {data.countries.map((c) => {
                const cond = isCond("country", c.country);
                return (
                  <TR key={c.country || "unknown"}>
                    <TD className="max-w-40 truncate text-[13px]">{c.country ? countryName(c.country) : "Unknown"}</TD>
                    <TD className="text-right text-[13px] tabular-nums">
                      {cond ? (
                        <Link to={href([cond, REFUSED])} className={linkClass}>
                          {formatNumber(c.rejected)}
                        </Link>
                      ) : (
                        formatNumber(c.rejected)
                      )}
                    </TD>
                    <TD className="text-right text-[13px] tabular-nums">
                      {cond ? (
                        <Link to={href([cond, RULE_HIT])} className={linkClass}>
                          {formatNumber(c.rule_hits)}
                        </Link>
                      ) : (
                        formatNumber(c.rule_hits)
                      )}
                    </TD>
                  </TR>
                );
              })}
            </TBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}

function Hosts({ data, hrefHost }: { data: MergedThreats; hrefHost: (host: string, ref: InstanceRef, conds: Cond[]) => string }) {
  const hostName = useHostName();
  return (
    <Card>
      <CardHeader title="Top hosts" description="By refused requests plus rule hits" />
      <CardContent>
        {data.hosts.length === 0 ? (
          <p className="py-4 text-center text-[13px] text-muted">Nothing in this range.</p>
        ) : (
          <Table>
            <THead>
              <tr>
                <TH>Host</TH>
                <TH className="text-right">Refused</TH>
                <TH className="text-right">Rule hits</TH>
              </tr>
            </THead>
            <TBody>
              {data.hosts.map((h) => {
                const key = rowHostKey({ host_id: h.host_id, _instance: h.instance });
                return (
                  <TR key={`${h.instance ?? "local"}:${h.host_id}`}>
                    <TD className="max-w-56 text-[13px]">
                      <span className="block truncate">{hostName(key)}</span>
                      {data.several && <span className="block truncate text-xs text-muted">{h.instanceName}</span>}
                    </TD>
                    <TD className="text-right text-[13px] tabular-nums">
                      <Link to={hrefHost(h.host_id === "_" ? "_" : key, h.instance, [REFUSED])} className={linkClass}>
                        {formatNumber(h.rejected)}
                      </Link>
                    </TD>
                    <TD className="text-right text-[13px] tabular-nums">
                      <Link to={hrefHost(h.host_id === "_" ? "_" : key, h.instance, [RULE_HIT])} className={linkClass}>
                        {formatNumber(h.rule_hits)}
                      </Link>
                    </TD>
                  </TR>
                );
              })}
            </TBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}

/** The refused or rule-hit addresses (list-threat-addresses); a click opens the address profile. */
function Addresses({ state, enabled, several, hrefIn }: { state: AnalyticsState; enabled: boolean; several: boolean; hrefIn: (conds: Cond[], ref: InstanceRef) => string }) {
  const q = useThreatAddresses(state, enabled);
  const [shown, setShown] = useState(50);
  const rows = useMemo(() => [...(q.query.data ?? [])].sort((a, b) => b.rejected + b.rule_hits - (a.rejected + a.rule_hits) || b.requests - a.requests), [q.query.data]);
  const visible = rows.slice(0, shown);
  const blocks = useBlockState(useMemo(() => visible.map((r) => ({ ip: r.ip, _instance: r._instance })), [visible]));
  return (
    <Card>
      <CardHeader title="Addresses" description="Full addresses with a refused request or a rule hit (stored single requests). Click an address for its profile; the row menus link its views and block, unblock or allow it on the row's instance." />
      <CardContent className="space-y-3">
        {q.query.isPending ? (
          <SkeletonRows rows={4} />
        ) : q.query.isError ? (
          <ProblemAlert problem={toProblem(q.query.error)} />
        ) : rows.length === 0 ? (
          <p className="py-4 text-center text-[13px] text-muted">No refused or rule-hit address in this range.</p>
        ) : (
          <Table>
            <THead>
              <tr>
                <TH>Address</TH>
                {several && <TH>Instance</TH>}
                <TH className="text-right">Refused</TH>
                <TH className="text-right">Rule hits</TH>
                <TH className="hidden text-right sm:table-cell">Requests</TH>
                <TH className="hidden md:table-cell">Network</TH>
                <TH className="hidden lg:table-cell">Last seen</TH>
                <TH className="w-px">
                  <span className="sr-only">Actions</span>
                </TH>
              </tr>
            </THead>
            <TBody>
              {visible.map((a) => {
                const ip: Cond = { field: "ip", op: "is", values: [a.ip] };
                return (
                  <TR key={`${a._instance ?? "local"}:${a.ip}`}>
                    <TD className="max-w-56 text-[13px]">
                      <span className="flex min-w-0 items-center gap-1.5">
                        <ProfileLink ip={a.ip} instance={a._instance} className="truncate font-mono" />
                        <AddressBadge ip={a.ip} info={blocks.ip({ ip: a.ip, _instance: a._instance })} instance={a._instance} />
                      </span>
                      <span className="block truncate text-xs text-muted">{a.country ? countryName(a.country) : "Unknown country"}</span>
                    </TD>
                    {several && <TD className="max-w-32 truncate text-[13px]">{a._instanceName}</TD>}
                    <TD className="text-right text-[13px] tabular-nums">
                      <Link to={hrefIn([ip, REFUSED], a._instance)} className={linkClass}>
                        {formatNumber(a.rejected)}
                      </Link>
                    </TD>
                    <TD className="text-right text-[13px] tabular-nums">
                      <Link to={hrefIn([ip, RULE_HIT], a._instance)} className={linkClass}>
                        {formatNumber(a.rule_hits)}
                      </Link>
                    </TD>
                    <TD className="hidden text-right text-[13px] tabular-nums sm:table-cell">
                      <Link to={hrefIn([ip], a._instance)} className={linkClass}>
                        {formatNumber(a.requests)}
                      </Link>
                    </TD>
                    <TD className="hidden max-w-48 truncate text-[13px] md:table-cell" title={a.asn ? `AS${a.asn}` : undefined}>
                      {a.asn_org || (a.asn ? `AS${a.asn}` : "–")}
                    </TD>
                    <TD className="hidden text-[13px] whitespace-nowrap lg:table-cell">{a.last_seen ? formatDateTime(a.last_seen) : "–"}</TD>
                    <TD className="whitespace-nowrap">
                      <span className="flex items-center justify-end">
                        <AddressLinksMenu ip={a.ip} traffic={a._instance} />
                        <RowBlockMenu ip={a.ip} instance={a._instance} info={blocks.ip({ ip: a.ip, _instance: a._instance })} />
                      </span>
                    </TD>
                  </TR>
                );
              })}
            </TBody>
          </Table>
        )}
        {rows.length > shown && (
          <Button variant="secondary" size="sm" onClick={() => setShown((n) => n + 50)}>
            Show more
          </Button>
        )}
      </CardContent>
    </Card>
  );
}

function ThreatsContent() {
  const fleet = useFleetInstances();
  const sel = useSelection();
  const [state, setState] = useAnalyticsState();
  const { now, freshen, reset } = useAnalyticsNow();
  const range = threatRange(state);
  const all = fleet.isController && sel.value === "all";
  // One salt for the life of the page: the same for every instance and every refetch (so the cache keeps working).
  const [salt] = useState(newSalt);
  const q = useThreats(state, true);
  // Under All the address hashes come in their own, rarer query (up to about 1.5 MB per instance, every 5 minutes).
  // The merge uses them only when they and the counts belong to the same key (range, filters, salt): an answer kept
  // from an earlier key (placeholder) never mixes with the counts; meanwhile the address figures show as loading. A
  // failed hash query names every instance as missing.
  const h = useThreatHashes(state, all, salt);
  const key = threatsKey(state, salt);
  const countsKey = q.query.isPlaceholderData ? null : key;
  const hashData = h.query.isPlaceholderData ? undefined : h.query.data;
  const hashFailed = h.query.isError;
  const data = useMemo(() => {
    const sets = all ? currentSets(countsKey, hashData ? { key, data: hashData } : null, hashFailed) : undefined;
    return mergeThreats(q.query.data ?? [], sets);
  }, [all, countsKey, key, hashData, hashFailed, q.query.data]);
  const rawText = useRawText(useMemo(() => (data?.instances ?? []).filter((i) => !i.raw).map((i) => i.ref), [data]));

  const change = useCallback(
    (next: AnalyticsState, opts?: SetOpts) => {
      if (next.range !== state.range) reset();
      else freshen();
      setState(next, opts);
    },
    [setState, reset, freshen, state.range],
  );

  // Links keep the page's filters and range (the selection stays); a row of one instance names it as the hint ?on=.
  const instSel = (ref: InstanceRef): Selection | undefined => (fleet.isController ? (ref ?? "local") : undefined);
  const href = (conds: Cond[]) => requestsHref(state, range, { conds });
  const hrefOne = (c: Cond) => href([c]);
  const hrefIn = (conds: Cond[], ref: InstanceRef) => requestsHref(state, range, { conds }, instSel(ref));
  const hrefHost = (host: string, ref: InstanceRef, conds: Cond[]) => requestsHref(state, range, { conds, host }, instSel(ref));
  const blockedHref = "/blocked-ips";
  const addresses = useThreatAddresses(state, all);

  const off = analyticsOff(q.query.error, q.instances);
  return (
    <>
      <PageHeader
        title="Threats"
        description="Requests npme refused on purpose, what the blocking rules detected, and how many of those addresses were blocked and banned."
        actions={
          <Tabs value={range} onValueChange={(v) => change({ ...state, range: v as ThreatRange, from: undefined, to: undefined })}>
            <TabsList aria-label="Range">
              {THREAT_RANGES.map((r) => (
                <TabsTrigger key={r} value={r}>
                  {threatRangeNames[r]}
                </TabsTrigger>
              ))}
            </TabsList>
          </Tabs>
        }
      />
      <InstanceBanners instances={q.instances} what="threat numbers" />
      {off ? (
        <AnalyticsOff hint={toProblem(q.query.error).hint} />
      ) : (
        <div className="space-y-4">
          <FilterBar state={state} now={now} onChange={change} hidden={data?.hidden === true} />
          {q.query.isError && !data ? (
            <ProblemAlert problem={toProblem(q.query.error)} />
          ) : !data ? (
            <>
              <Skeleton className="h-24 w-full rounded-xl" />
              <Skeleton className="h-64 w-full rounded-xl" />
            </>
          ) : (
            <>
              {unmatchedGroups(data.unmatched).map((g) => (
                <p key={g.names.join("\u0000")} role="note" className="text-xs text-muted">
                  {unmatchedText(g.u, g.names)}
                </p>
              ))}
              {data.several && data.noRaw.length > 0 && data.raw && (
                <p role="note" className="text-xs text-muted">
                  {data.noRaw.join(", ")}: the range starts before the raw retention, so the address numbers leave {data.noRaw.length === 1 ? "it" : "them"} out.
                </p>
              )}
              <Tiles data={data} href={href} watchedHref={blockedHref} rawText={rawText} />
              <Card>
                <CardHeader title="Refused requests over time" description={`By reason, per ${data.step === "day" ? "day" : "hour"} (UTC). The totals open the request list.`} />
                <CardContent className="space-y-2">
                  <RejectionsChart series={data.rejections} step={data.step} href={(cls) => href([{ field: "blocked", op: "is", values: [cls] }])} />
                  <p className="text-xs text-muted">Scanner blocks, CrowdSec bans and user-agent blocks close the connection without an answer (logged as status 444) or answer with the block response chosen in Rules → Responses.</p>
                </CardContent>
              </Card>
              <div className="grid gap-4 lg:grid-cols-2">
                <Detection data={data} href={hrefOne} blockedHref={blockedHref} rawText={rawText} />
                <Card>
                  <CardHeader title="Block conversion" description="Addresses from detection to a CrowdSec ban" />
                  <CardContent>
                    {data.addressPending ? (
                      <Skeleton className="h-48 w-full" title={PENDING_TEXT} />
                    ) : data.funnel ? (
                      <Funnel funnel={data.funnel} sampled={data.funnelSampled} several={data.several} links={{ detected: href([RULE_HIT]), blocked: blockedHref, crowdsec: "/crowdsec" }} />
                    ) : (
                      <p className="py-4 text-center text-[13px] text-muted">{rawText}.</p>
                    )}
                  </CardContent>
                </Card>
              </div>
              {all && <FleetThreats data={data} addresses={addresses.query.data ?? []} salt={salt} state={state} range={range} rawText={rawText} />}
              <Countries data={data} state={state} onChange={change} href={href} />
              <div className="grid gap-4 md:grid-cols-2">
                <Hosts data={data} hrefHost={hrefHost} />
                <RawTop title="Top networks" items={data.asns} field="asn" href={hrefOne} rawText={rawText} />
                <RawTop title="Top paths" items={data.paths} field="path" href={hrefOne} rawText={rawText} mono />
                <RawTop title="Top user agents" items={data.userAgents} field="user_agent" href={hrefOne} rawText={rawText} mono />
              </div>
              <Addresses state={state} enabled several={all} hrefIn={hrefIn} />
            </>
          )}
        </div>
      )}
    </>
  );
}

/** Threats: refused requests by reason, scanner detection, block conversion, top lists and the addresses behind them. */
export function ThreatsPage() {
  const can = useCan();
  if (!can("logs:read", "*") || !can("analytics:read", "*")) {
    return (
      <>
        <PageHeader title="Threats" />
        <EmptyState icon={<Radar />} title="No access to threat numbers" description="You need the read rights for logs and analytics on all resources." />
      </>
    );
  }
  return <ThreatsContent />;
}
