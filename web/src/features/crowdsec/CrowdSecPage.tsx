import { ShieldCheck } from "lucide-react";
import { scenarioLabel } from "../rules/model";
import { useMemo, useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { Select } from "../../components/ui/select";
import { Skeleton, SkeletonRows } from "../../components/ui/skeleton";
import { Table, TBody, TD, TR } from "../../components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { formatNumber } from "../../lib/format";
import { problemCode, toProblem } from "../../lib/problem";
import type { TopItem } from "../analytics/api";
import { WorldMap } from "../analytics/components/WorldMap";
import { countryName } from "../analytics/isoNumeric";
import { DEFAULT_STATE, isValue } from "../analytics/state";
import { useCan } from "../auth/useMe";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { listPath } from "../fleet/instance";
import { useFleetInstances, useMergedList } from "../fleet/lists";
import { useReadOnlyInstances } from "../fleet/listUtil";
import { hostsQuery, type Host } from "../hosts/api";
import { BansChart } from "./BansChart";
import { DecisionsTable } from "./DecisionsTable";
import {
  RANGES,
  useCrowdSecActiveDecisions,
  useCrowdSecAnalytics,
  useCrowdSecHistory,
  useCrowdSecStates,
  type CrowdSecDecision,
  type CSRange,
  type HistoryFilter,
} from "./api";
import {
  mergeAnalytics,
  mergeHistory,
  originLabel,
  type HistoryRow,
  type MergedAnalytics,
} from "./merge";

const rangeNames: Record<CSRange, string> = {
  "24h": "24 hours",
  "7d": "7 days",
  "30d": "30 days",
};
const noAnalytics = (e: string | undefined) => !!e && e.includes("analytics");

function Kpis({ data }: { data: MergedAnalytics | null }) {
  const k = data?.kpis;
  const tiles: [string, number | undefined][] = [
    ["Active bans", k?.active_bans],
    ["New bans", k?.new_bans],
    ["Refused requests", k?.refused],
    ["AppSec blocks", k?.appsec_blocks],
    ["Captcha solved", k?.captcha_solved],
    ["Captcha failed", k?.captcha_failed],
  ];
  return (
    <Card aria-label="Totals" className="overflow-hidden">
      <dl className="grid grid-cols-2 py-1 sm:grid-cols-3 lg:grid-cols-6">
        {tiles.map(([label, v]) => (
          <div key={label} className="min-w-0 px-5 py-4">
            <dt className="text-[13px] text-muted">{label}</dt>
            <dd className="mt-1 text-2xl font-semibold tracking-tight tabular-nums">
              {v === undefined ? (
                <Skeleton className="h-8 w-14" />
              ) : (
                formatNumber(v)
              )}
            </dd>
          </div>
        ))}
      </dl>
    </Card>
  );
}

function TopList({
  title,
  description,
  rows,
  empty = "Nothing in this range.",
  onPick,
  picked,
}: {
  title: string;
  description?: string;
  rows: { key: string; label: ReactNode; count: number; sub?: string }[];
  empty?: string;
  /** A row click filters the decisions below by its key (the same click again clears it). */
  onPick?: (key: string) => void;
  picked?: string;
}) {
  return (
    <Card>
      <CardHeader title={title} description={description} />
      <CardContent>
        {rows.length === 0 ? (
          <p className="py-4 text-center text-[13px] text-muted">{empty}</p>
        ) : (
          <Table>
            <TBody>
              {rows.map((r) => (
                <TR key={r.key}>
                  <TD className="max-w-64 text-[13px]">
                    {onPick ? (
                      <button
                        type="button"
                        className={`block max-w-full truncate text-left hover:text-accent hover:underline ${picked === r.key ? "font-medium text-accent" : ""}`}
                        aria-pressed={picked === r.key}
                        title="Show these decisions below"
                        onClick={() => onPick(picked === r.key ? "" : r.key)}
                      >
                        {r.label}
                      </button>
                    ) : (
                      <span className="block truncate">{r.label}</span>
                    )}
                    {r.sub && (
                      <span className="block truncate text-xs text-muted">
                        {r.sub}
                      </span>
                    )}
                  </TD>
                  <TD className="text-right text-[13px] tabular-nums">
                    {formatNumber(r.count)}
                  </TD>
                </TR>
              ))}
            </TBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}

const emptyFilter: HistoryFilter = {
  country: "",
  scenario: "",
  origin_class: "",
  type: "",
  q: "",
  active: false,
};

/** Decisions of instances without analytics storage, shaped like history rows (active ones only). */
function fromDecision(
  d: CrowdSecDecision & { _instance: string | null; _instanceName: string },
  lapiKey: string,
): HistoryRow & { _instance: string | null } {
  const cls =
    d.origin === "CAPI"
      ? "capi"
      : d.origin === "cscli"
        ? "cscli"
        : d.origin === "crowdsec"
          ? "crowdsec"
          : "other";
  return {
    id: d.id,
    decision_id: d.id,
    lapi_key: lapiKey,
    origin: d.origin,
    origin_class: cls,
    scenario: d.scenario,
    scope: d.scope,
    value: d.value,
    type: d.type,
    country: "",
    asn: 0,
    asn_org: "",
    first_seen: 0,
    last_seen: 0,
    until: Date.parse(d.until),
    ended_at: 0,
    end_reason: "",
    applied: d.applied,
    skip_reason: d.skip_reason,
    active: true,
    instances: [{ ref: d._instance, name: d._instanceName }],
    _instance: d._instance,
  };
}

function CrowdSecContent() {
  const fleet = useFleetInstances();
  const can = useCan();
  const [range, setRange] = useState<CSRange>("24h");
  // The decision filters live in the URL (?q=, ?country=, ?scenario=, ?origin=, ?type=, ?active=1), so other pages
  // link to the decisions of one address (threats/ipLinks.ts).
  const [sp, setSp] = useSearchParams();
  const filter: HistoryFilter = useMemo(
    () => ({
      ...emptyFilter,
      q: (sp.get("q") ?? "").slice(0, 64),
      country: sp.get("country") ?? "",
      scenario: sp.get("scenario") ?? "",
      origin_class: sp.get("origin") ?? "",
      type: sp.get("type") ?? "",
      active: sp.get("active") === "1",
    }),
    [sp],
  );
  const [qInput, setQInput] = useState(filter.q);
  const allowed = can("logs:read", "*");
  const an = useCrowdSecAnalytics(range, allowed);
  const hist = useCrowdSecHistory(filter, allowed);
  const merged = useMemo(
    () => mergeAnalytics(an.query.data ?? []),
    [an.query.data],
  );
  const { query: hostList } = useMergedList({
    op: "list-hosts",
    local: hostsQuery,
    pick: (b) => (b as { hosts?: Host[] | null }).hosts ?? [],
    enabled: can("hosts:read"),
  });
  const hostNames = useMemo(
    () =>
      new Map(
        (hostList.data ?? []).map((h) => [
          `${h._instance ?? "local"}:${h.id}`,
          h.name,
        ]),
      ),
    [hostList.data],
  );

  // Instances without analytics storage: their active decisions only.
  const localOff = fleet.isController
    ? false
    : problemCode(an.query.error) === "analytics_unavailable" ||
      problemCode(hist.query.error) === "analytics_unavailable";
  const offInstances = useMemo(() => {
    const ids = new Map<string, string>();
    for (const i of [...(an.instances ?? []), ...(hist.instances ?? [])])
      if (noAnalytics(i.error)) ids.set(i.id, i.name);
    if (localOff) ids.set("local", fleet.localName);
    return ids;
  }, [an.instances, hist.instances, localOff, fleet.localName]);
  const fallback = useCrowdSecActiveDecisions(allowed && offInstances.size > 0);

  const lapiKeys = useMemo(
    () =>
      new Map(
        (an.query.data ?? []).map((a) => [a._instance ?? "local", a.lapi_key]),
      ),
    [an.query.data],
  );
  const rows = useMemo(() => {
    const out: HistoryRow[] = mergeHistory(hist.items);
    const seen = new Map<string, HistoryRow>();
    const q = filter.q.toLowerCase();
    for (const d of fallback.items) {
      const id = d._instance ?? "local";
      if (!offInstances.has(id)) continue;
      if (
        filter.country ||
        (filter.scenario && d.scenario !== filter.scenario) ||
        (filter.type && d.type !== filter.type) ||
        (q && !d.value.toLowerCase().includes(q))
      )
        continue;
      // Instances without analytics that share a Local API list the same decision: one row with every instance.
      const same = `${d.id}\u0000${d.value}\u0000${d.until}\u0000${d.scenario}`;
      const dup = seen.get(same);
      if (dup) {
        if (!dup.instances.some((i) => i.ref === d._instance))
          dup.instances.push({ ref: d._instance, name: d._instanceName });
        continue;
      }
      const row = fromDecision(d, lapiKeys.get(id) || `instance:${id}`);
      if (filter.origin_class && row.origin_class !== filter.origin_class)
        continue;
      seen.set(same, row);
      out.push(row);
    }
    return out;
  }, [hist.items, fallback.items, offInstances, lapiKeys, filter]);
  const readOnly = useReadOnlyInstances(hist.instances ?? an.instances);

  const origins = (merged?.bansOverTime ?? []).map((s) => ({
    value: s.origin_class,
    label: originLabel(s.origin_class),
  }));
  const options = (
    all: string,
    items: { value: string; label: string }[],
    cur: string,
  ) => [
    { value: "all", label: all },
    ...(cur && !items.some((i) => i.value === cur)
      ? [{ value: cur, label: cur }]
      : []),
    ...items,
  ];
  const countryItems = (merged?.countries ?? []).map((c) => ({
    value: c.country,
    label: countryName(c.country),
  }));
  const scenarioItems = (merged?.scenarios ?? []).map((s) => ({
    value: s.scenario,
    label: scenarioLabel(s.scenario),
  }));
  const mapItems: TopItem[] = (merged?.countries ?? []).map((c) => ({
    key: c.country,
    label: c.country,
    requests: c.count,
    visitors: null,
    avg_response_ms: null,
  }));
  const setF = (p: Partial<HistoryFilter>) =>
    setSp(
      (cur) => {
        const n = new URLSearchParams(cur);
        const f = { ...filter, ...p };
        const put = (k: string, v: string) => (v ? n.set(k, v) : n.delete(k));
        put("q", f.q);
        put("country", f.country);
        put("scenario", f.scenario);
        put("origin", f.origin_class);
        put("type", f.type);
        put("active", f.active ? "1" : "");
        return n;
      },
      { replace: true },
    );
  const anProblem =
    an.query.error && problemCode(an.query.error) !== "analytics_unavailable"
      ? toProblem(an.query.error)
      : null;

  return (
    <>
      <PageHeader
        title="CrowdSec"
        description="Bans from CrowdSec decisions, the requests they refused, AppSec blocks and captchas."
        actions={
          <Tabs value={range} onValueChange={(v) => setRange(v as CSRange)}>
            <TabsList aria-label="Range">
              {RANGES.map((r) => (
                <TabsTrigger key={r} value={r}>
                  {rangeNames[r]}
                </TabsTrigger>
              ))}
            </TabsList>
          </Tabs>
        }
      />
      <div className="space-y-4">
        <InstanceBanners
          instances={an.instances?.filter((i) => !noAnalytics(i.error)) ?? null}
          what="CrowdSec analytics"
        />
        {offInstances.size > 0 && (
          <p
            role="note"
            className="rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-[13px]"
          >
            History needs analytics storage on{" "}
            {[...offInstances.values()].join(", ")}. Only the active decisions
            of{" "}
            {offInstances.size === 1
              ? "that instance are"
              : "those instances are"}{" "}
            shown, and the numbers above leave{" "}
            {offInstances.size === 1 ? "it" : "them"} out.
          </p>
        )}
        {anProblem && <ProblemAlert problem={anProblem} />}
        {merged && merged.sharedLAPIs.length > 0 && (
          <p role="note" className="rounded-lg border border-line bg-raised/50 px-3.5 py-2.5 text-[13px]">
            {merged.sharedLAPIs
              .map((g) => `${g.instances.join(", ")} pull from one Local API`)
              .join("; ")}
            : their decisions are the same, so bans, countries, scenarios, origins and networks count each decision once,
            not once per instance. Refused requests, AppSec blocks and captchas are each instance's own and are added up.
          </p>
        )}
        <Kpis data={merged} />
        {an.query.isPending && offInstances.size === 0 ? (
          <Skeleton className="h-56 w-full" />
        ) : (
          merged && (
            <Card>
              <CardHeader
                title="New bans over time"
                description="By origin, UTC"
              />
              <CardContent>
                <BansChart data={merged} />
              </CardContent>
            </Card>
          )
        )}
        {merged && (
          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader
                title="Top countries"
                description="Ban episodes in the range"
              />
              <CardContent className="space-y-3">
                <WorldMap
                  unit={{ one: "ban", many: "bans" }}
                  items={mapItems}
                  state={{
                    ...DEFAULT_STATE,
                    conds: filter.country ? [{ field: "country", op: "is", values: [filter.country] }] : [],
                  }}
                  onChange={(s) => setF({ country: isValue(s, "country") ?? "" })}
                />
                <Table>
                  <TBody>
                    {merged.countries.map((c) => (
                      <TR key={c.country}>
                        <TD className="text-[13px]">
                          {countryName(c.country)}
                        </TD>
                        <TD className="text-right text-[13px] tabular-nums">
                          {formatNumber(c.count)}
                        </TD>
                      </TR>
                    ))}
                  </TBody>
                </Table>
              </CardContent>
            </Card>
            <div className="space-y-4">
              <TopList
                title="Top origins"
                description="Who made the decisions: the community blocklist (CAPI), this Local API's own detections (crowdsec), cscli, lists, npme"
                rows={merged.origins.map((o) => ({
                  key: o.origin_class,
                  label: originLabel(o.origin_class),
                  sub: o.origin_class,
                  count: o.count,
                }))}
                onPick={(v) => setF({ origin_class: v })}
                picked={filter.origin_class}
              />
              <TopList
                title="Top scenarios"
                rows={merged.scenarios.map((s) => ({
                  key: s.scenario,
                  label: scenarioLabel(s.scenario),
                  count: s.count,
                }))}
                onPick={(v) => setF({ scenario: v })}
                picked={filter.scenario}
              />
              <TopList
                title="Top networks"
                rows={merged.asns.map((a) => ({
                  key: String(a.asn),
                  label: a.org || `AS${a.asn}`,
                  sub: `AS${a.asn}`,
                  count: a.count,
                }))}
              />
              <TopList
                title="Top hosts by refused requests"
                rows={merged.hosts.map((h) => {
                  const name =
                    h.host_id === "_"
                      ? "Default server"
                      : (hostNames.get(
                          `${h.instance ?? "local"}:${h.host_id}`,
                        ) ?? "Deleted host");
                  return {
                    key: `${h.instance ?? "local"}:${h.host_id}`,
                    label: name,
                    sub: fleet.isController ? h.instanceName : undefined,
                    count: h.count,
                  };
                })}
              />
            </div>
          </div>
        )}
        <Card>
          <CardHeader
            title="Decisions"
            description="Every ban, newest first. Remove deletes the decision at the Local API."
          />
          <CardContent className="space-y-3">
            <form
              className="flex flex-wrap items-center gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                setF({ q: qInput.trim() });
              }}
            >
              <Input
                aria-label="Search value"
                mono
                placeholder="Address or range"
                value={qInput}
                onChange={(e) => setQInput(e.target.value)}
                className="max-w-48"
              />
              <Button type="submit" variant="secondary">
                Search
              </Button>
              <Select
                value={filter.country || "all"}
                onValueChange={(v) => setF({ country: v === "all" ? "" : v })}
                options={options("All countries", countryItems, filter.country)}
                className="w-44"
              />
              <Select
                value={filter.scenario || "all"}
                onValueChange={(v) => setF({ scenario: v === "all" ? "" : v })}
                options={options(
                  "All scenarios",
                  scenarioItems,
                  filter.scenario,
                )}
                className="w-56"
              />
              <Select
                value={filter.origin_class || "all"}
                onValueChange={(v) =>
                  setF({ origin_class: v === "all" ? "" : v })
                }
                options={options("All origins", origins, filter.origin_class)}
                className="w-44"
              />
              <Select
                value={filter.type || "all"}
                onValueChange={(v) => setF({ type: v === "all" ? "" : v })}
                options={[
                  { value: "all", label: "All types" },
                  { value: "ban", label: "Ban" },
                  { value: "captcha", label: "Captcha" },
                ]}
                className="w-36"
              />
              <label className="flex items-center gap-2 text-[13px]">
                <input
                  type="checkbox"
                  checked={filter.active}
                  onChange={(e) => setF({ active: e.target.checked })}
                />
                Active only
              </label>
            </form>
            {hist.query.isPending ? (
              <SkeletonRows rows={4} />
            ) : (
              <DecisionsTable
                rows={rows}
                showInstance={fleet.isController}
                readOnly={readOnly}
                total={(hist.instances ?? []).filter((i) => !i.error).length}
              />
            )}
            {hist.hasMore && (
              <Button
                variant="secondary"
                size="sm"
                onClick={hist.loadMore}
                pending={hist.loadingMore}
              >
                Load more
              </Button>
            )}
          </CardContent>
        </Card>
      </div>
    </>
  );
}

/** CrowdSec analytics: bans, refused requests, AppSec and captcha numbers and the decision history. */
export function CrowdSecPage() {
  const can = useCan();
  const allowed = can("logs:read", "*");
  const states = useCrowdSecStates(allowed);
  const list = states.query.data;
  if (!allowed) {
    return (
      <>
        <PageHeader title="CrowdSec" />
        <p className="text-sm text-muted">
          You need the read right for logs on all resources to see CrowdSec
          numbers.
        </p>
      </>
    );
  }
  if (states.query.isPending) {
    return (
      <>
        <PageHeader title="CrowdSec" />
        <SkeletonRows rows={4} />
      </>
    );
  }
  if (list && !list.some((s) => s.state !== "off")) {
    // Every asked instance has CrowdSec off: a link to Settings → CrowdSec of each of them.
    return (
      <>
        <PageHeader title="CrowdSec" />
        <EmptyState
          icon={<ShieldCheck />}
          title="CrowdSec is not set up"
          description={
            list.length === 1 ? (
              <>
                Connect npme to a CrowdSec Local API in{" "}
                <Link to={listPath(list[0]._instance, "/settings#crowdsec")} className="font-medium text-accent hover:underline">
                  Settings → CrowdSec
                </Link>{" "}
                to see its bans here.
              </>
            ) : (
              <>
                Connect the instances to a CrowdSec Local API in their Settings → CrowdSec to see their bans here:{" "}
                {list.map((s, n) => (
                  <span key={s._instance ?? "local"}>
                    {n > 0 && ", "}
                    <Link to={listPath(s._instance, "/settings#crowdsec")} className="font-medium text-accent hover:underline">
                      {s._instanceName}
                    </Link>
                  </span>
                ))}
                .
              </>
            )
          }
        />
      </>
    );
  }
  return <CrowdSecContent />;
}
