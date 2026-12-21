// Pure helpers of the CrowdSec page: merge the answers of several fleet instances. Instances that pull from the same
// Local API (same lapi_key) see the same decisions, so decision-based numbers are taken once per key (the first
// instance in priority order); request counters belong to each instance and are summed.
import type { components } from "../../api/schema";
import type { InstanceRef } from "../fleet/instance";
import type { Tagged } from "../fleet/merge";

export type CSAnalytics = components["schemas"]["CrowdsecAnalyticsOutputBody"];
export type CSHistoryItem = components["schemas"]["CrowdsecHistoryItemBody"];
export type CSSeries = components["schemas"]["CrowdsecSeriesBody"];

/** Display name of an origin class of the API. */
export function originLabel(cls: string): string {
  if (cls.startsWith("lists:")) return `List ${cls.slice("lists:".length)}`;
  switch (cls) {
    case "crowdsec":
      return "CrowdSec";
    case "capi":
      return "Community blocklist";
    case "cscli":
      return "cscli";
    case "console":
      return "Console";
    case "npme":
      return "npme scanner";
    default:
      return "Other";
  }
}

/** History key of an answer; an instance without one counts alone. */
function keyOf(a: Tagged<CSAnalytics>): string {
  return a.lapi_key || `instance:${a._instance ?? "local"}`;
}

export type HostCount = {
  instance: InstanceRef;
  instanceName: string;
  host_id: string;
  count: number;
};

export type MergedAnalytics = {
  from: number;
  to: number;
  step: "hour" | "day";
  kpis: CSAnalytics["kpis"];
  bansOverTime: {
    origin_class: string;
    points: { t: number; count: number }[];
  }[];
  countries: { country: string; count: number }[];
  scenarios: { scenario: string; count: number }[];
  /** Decisions by origin class (who made them), once per Local API. */
  origins: { origin_class: string; count: number }[];
  /** Local APIs that more than one instance pulls from: their decisions are counted once, not per instance. */
  sharedLAPIs: { instances: string[] }[];
  asns: { asn: number; org: string; count: number }[];
  hosts: HostCount[];
};

const top = <T extends { count: number }>(rows: T[], n = 10) =>
  rows.sort((a, b) => b.count - a.count).slice(0, n);

/** The answers of every instance as one (see the file comment). list must be in priority order. */
export function mergeAnalytics(
  list: Tagged<CSAnalytics>[],
): MergedAnalytics | null {
  if (list.length === 0) return null;
  const seen = new Set<string>();
  const once = list.filter((a) => {
    const k = keyOf(a);
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  const kpis = {
    active_bans: 0,
    new_bans: 0,
    refused: 0,
    appsec_blocks: 0,
    captcha_solved: 0,
    captcha_failed: 0,
  };
  for (const a of once) {
    kpis.active_bans += a.kpis.active_bans;
    kpis.new_bans += a.kpis.new_bans;
  }
  const classes = new Map<string, Map<number, number>>();
  const countries = new Map<string, number>();
  const scenarios = new Map<string, number>();
  const origins = new Map<string, number>();
  const asns = new Map<number, { org: string; count: number }>();
  for (const a of once) {
    for (const s of a.bans_over_time ?? []) {
      const m = classes.get(s.origin_class) ?? new Map<number, number>();
      for (const p of s.points ?? []) m.set(p.t, (m.get(p.t) ?? 0) + p.count);
      classes.set(s.origin_class, m);
    }
    for (const c of a.countries ?? [])
      countries.set(c.country, (countries.get(c.country) ?? 0) + c.count);
    for (const s of a.scenarios ?? [])
      scenarios.set(s.scenario, (scenarios.get(s.scenario) ?? 0) + s.count);
    for (const o of a.origins ?? [])
      origins.set(o.origin_class, (origins.get(o.origin_class) ?? 0) + o.count);
    for (const x of a.asns ?? []) {
      const cur = asns.get(x.asn);
      asns.set(x.asn, {
        org: cur?.org || x.org,
        count: (cur?.count ?? 0) + x.count,
      });
    }
  }
  const hosts: HostCount[] = [];
  for (const a of list) {
    kpis.refused += a.kpis.refused;
    kpis.appsec_blocks += a.kpis.appsec_blocks;
    kpis.captcha_solved += a.kpis.captcha_solved;
    kpis.captcha_failed += a.kpis.captcha_failed;
    for (const h of a.hosts ?? [])
      hosts.push({
        instance: a._instance,
        instanceName: a._instanceName,
        host_id: h.host_id,
        count: h.count,
      });
  }
  const byKey = new Map<string, string[]>();
  for (const a of list) {
    if (!a.lapi_key) continue;
    byKey.set(a.lapi_key, [...(byKey.get(a.lapi_key) ?? []), a._instanceName]);
  }
  const sharedLAPIs = [...byKey.values()].filter((n) => n.length > 1).map((instances) => ({ instances }));
  const first = list[0];
  return {
    from: first.from,
    to: first.to,
    step: first.step,
    kpis,
    bansOverTime: [...classes.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([origin_class, m]) => ({
        origin_class,
        points: [...m.entries()]
          .sort(([a], [b]) => a - b)
          .map(([t, count]) => ({ t, count })),
      })),
    countries: top(
      [...countries.entries()].map(([country, count]) => ({ country, count })),
    ),
    scenarios: top(
      [...scenarios.entries()].map(([scenario, count]) => ({
        scenario,
        count,
      })),
    ),
    origins: top(
      [...origins.entries()].map(([origin_class, count]) => ({
        origin_class,
        count,
      })),
    ),
    sharedLAPIs,
    asns: top(
      [...asns.entries()].map(([asn, v]) => ({
        asn,
        org: v.org,
        count: v.count,
      })),
    ),
    hosts: top(hosts),
  };
}

export type HistoryRow = CSHistoryItem & {
  instances: { ref: InstanceRef; name: string }[];
};

/** History rows once per lapi_key + decision_id; the instance list names every instance that reported the row. */
export function mergeHistory(rows: Tagged<CSHistoryItem>[]): HistoryRow[] {
  const out = new Map<string, HistoryRow>();
  for (const r of rows) {
    const k = `${r.lapi_key}\u0000${r.decision_id}`;
    const inst = { ref: r._instance, name: r._instanceName };
    const cur = out.get(k);
    if (!cur) out.set(k, { ...r, instances: [inst] });
    else if (!cur.instances.some((i) => i.ref === inst.ref))
      cur.instances.push(inst);
  }
  return [...out.values()];
}
