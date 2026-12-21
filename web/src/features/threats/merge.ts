// Pure helpers of the Threats page: the answers of several fleet instances as one. Rejections, detection and the top
// lists are summed per key; the KPIs and the funnel are summed per instance (an address seen by two instances counts
// twice); the address lists show the addresses that several instances saw.
import type { components } from "../../api/schema";
import type { InstanceRef } from "../fleet/context";
import type { Tagged } from "../fleet/merge";
import { REJECTION_CLASSES } from "./labels";

export type Threats = components["schemas"]["ThreatsOutputBody"];
export type ThreatKPIs = components["schemas"]["ThreatsKPIsBody"];
export type ThreatBucket = components["schemas"]["ThreatsBucketBody"];
export type ThreatSeries = components["schemas"]["ThreatsSeriesBody"];
export type ThreatRule = components["schemas"]["ThreatsRuleBody"];
export type ThreatFunnel = components["schemas"]["ThreatsFunnelBody"];
export type ThreatHost = components["schemas"]["ThreatsHostBody"];
export type ThreatCountry = components["schemas"]["ThreatsCountryBody"];
export type ThreatTopItem = components["schemas"]["ThreatsTopItemBody"];
export type ThreatAddress = components["schemas"]["ThreatAddressBody"];
export type ThreatProfile = components["schemas"]["ThreatProfileOutputBody"];
export type ThreatProfileBlock = components["schemas"]["ThreatProfileBlockBody"];
export type ThreatProfilePoint = components["schemas"]["ThreatProfilePointBody"];
export type CSHistoryItem = components["schemas"]["CrowdsecHistoryItemBody"];

/** Length of the summed top lists. */
export const TOP = 10;

/** A top host with the instance it lives on (host IDs are per instance). */
export type ScopedHost = ThreatHost & { instance: InstanceRef; instanceName: string };

/** The funnel of every instance summed; median: the instance median with one instance, else null (medians: per instance). */
export type MergedFunnel = Omit<ThreatFunnel, "median_first_hit_to_block_seconds"> & {
  median: number | null;
  medians: { name: string; seconds: number }[];
};

/** One row of the per-instance table: refused requests, detected and blocked addresses (null beyond the raw retention). */
export type InstanceRow = { ref: InstanceRef; name: string; rejected: number; detected: number | null; blocked: number | null; raw: boolean };

export type MergedThreats = {
  from: number;
  to: number;
  step: "hour" | "day";
  /** The answers came from several instances. */
  several: boolean;
  /** Some instance answered inside its raw retention. */
  raw: boolean;
  /** Names of the instances whose answer lies beyond their raw retention (their address numbers are left out). */
  noRaw: string[];
  hidden: boolean;
  requests: number;
  kpis: ThreatKPIs;
  buckets: ThreatBucket[];
  rejections: ThreatSeries[];
  /** Distinct addresses per rule; null when no instance answered inside its raw retention. */
  detection: ThreatRule[] | null;
  funnel: MergedFunnel | null;
  funnelNote: string;
  funnelSampled: boolean;
  hosts: ScopedHost[];
  countries: ThreatCountry[];
  asns: ThreatTopItem[] | null;
  paths: ThreatTopItem[] | null;
  userAgents: ThreatTopItem[] | null;
  rules: ThreatRule[];
  instances: InstanceRow[];
};

const byCount = <T>(rows: T[], n: (x: T) => number, key: (x: T) => string) => rows.sort((a, b) => n(b) - n(a) || key(a).localeCompare(key(b)));

/** Counts per t of several point lists, sorted by t. */
function sumByT<P extends { t: number }>(lists: P[][], add: (a: P, b: P) => P): P[] {
  const m = new Map<number, P>();
  for (const l of lists) for (const p of l) m.set(p.t, m.has(p.t) ? add(m.get(p.t)!, p) : { ...p });
  return [...m.values()].sort((a, b) => a.t - b.t);
}

/** Rules summed per rule, most addresses first. */
function sumRules(lists: (ThreatRule[] | null | undefined)[]): ThreatRule[] {
  const m = new Map<string, number>();
  for (const l of lists) for (const r of l ?? []) m.set(r.rule, (m.get(r.rule) ?? 0) + r.addresses);
  return byCount(
    [...m.entries()].map(([rule, addresses]) => ({ rule, addresses })),
    (r) => r.addresses,
    (r) => r.rule,
  );
}

/** A raw top list summed per key (label of the first instance that has one); null when every list is null. */
function sumTopItems(lists: (ThreatTopItem[] | null | undefined)[]): ThreatTopItem[] | null {
  if (lists.every((l) => l === null || l === undefined)) return null;
  const m = new Map<string, ThreatTopItem>();
  for (const l of lists)
    for (const x of l ?? []) {
      const cur = m.get(x.key);
      m.set(x.key, cur ? { ...cur, label: cur.label || x.label, requests: cur.requests + x.requests } : { ...x });
    }
  return byCount(
    [...m.values()],
    (x) => x.requests,
    (x) => x.key,
  ).slice(0, TOP);
}

const sumOrNull = (vals: (number | null | undefined)[]) => (vals.some((v) => v !== null && v !== undefined) ? vals.reduce<number>((n, v) => n + (v ?? 0), 0) : null);

/**
 * The detection rate of several instances: detected / all addresses, where an instance's address count is
 * detected / rate. An instance with a rate of 0 has no detected address and adds nothing it can tell.
 */
function mergedRate(list: ThreatKPIs[]): number | null {
  let det = 0;
  let all = 0;
  let any = false;
  for (const k of list) {
    if (k.detection_rate === null || k.detected_addresses === null) continue;
    any = true;
    if (k.detection_rate > 0) {
      det += k.detected_addresses;
      all += k.detected_addresses / k.detection_rate;
    }
  }
  if (!any) return null;
  return all > 0 ? det / all : 0;
}

/** The answers of every selected instance as one (see the file comment); null without answers. */
export function mergeThreats(list: Tagged<Threats>[]): MergedThreats | null {
  if (list.length === 0) return null;
  const several = list.length > 1;
  const withRaw = list.filter((a) => a.raw);
  const requests = list.reduce((n, a) => n + a.requests, 0);
  const rejected = list.reduce((n, a) => n + a.kpis.rejected, 0);
  const kpis: ThreatKPIs = several
    ? {
        rejected,
        rejected_share: requests > 0 ? rejected / requests : 0,
        rejected_addresses: sumOrNull(list.map((a) => a.kpis.rejected_addresses)),
        detected_addresses: sumOrNull(list.map((a) => a.kpis.detected_addresses)),
        watched_now: list.reduce((n, a) => n + a.kpis.watched_now, 0),
        detection_rate: mergedRate(list.map((a) => a.kpis)),
      }
    : list[0].kpis;

  // Rejections per class, in the chart order (unknown classes of a newer instance at the end).
  const classes = new Map<string, ThreatSeries[]>();
  for (const a of list) for (const s of a.rejections ?? []) classes.set(s.class, [...(classes.get(s.class) ?? []), s]);
  const order = (c: string) => {
    const i = REJECTION_CLASSES.indexOf(c);
    return i < 0 ? REJECTION_CLASSES.length : i;
  };
  const rejections = [...classes.entries()]
    .sort(([a], [b]) => order(a) - order(b) || a.localeCompare(b))
    .map(([cls, series]) => ({
      class: cls,
      total: series.reduce((n, s) => n + s.total, 0),
      points: sumByT(
        series.map((s) => s.points ?? []),
        (x, y) => ({ t: x.t, count: x.count + y.count }),
      ),
    }));

  const buckets = sumByT(
    list.map((a) => a.buckets ?? []),
    (x, y) => ({ t: x.t, requests: x.requests + y.requests, rejected: x.rejected + y.rejected, rule_hits: x.rule_hits + y.rule_hits }),
  );

  let funnel: MergedFunnel | null = null;
  const funnels = list.filter((a) => a.funnel);
  if (funnels.length > 0) {
    const f = { detected: 0, watched: 0, blocked: 0, pushed: 0, banned: 0, came_back: 0, known_to_crowdsec_before: 0, repeat_offenders: 0 };
    const medians: { name: string; seconds: number }[] = [];
    for (const a of funnels) {
      const x = a.funnel!;
      f.detected += x.detected;
      f.watched += x.watched;
      f.blocked += x.blocked;
      f.pushed += x.pushed;
      f.banned += x.banned;
      f.came_back += x.came_back;
      f.known_to_crowdsec_before += x.known_to_crowdsec_before;
      f.repeat_offenders += x.repeat_offenders;
      if (x.median_first_hit_to_block_seconds !== null) medians.push({ name: a._instanceName, seconds: x.median_first_hit_to_block_seconds });
    }
    funnel = { ...f, median: several ? null : (funnels[0].funnel!.median_first_hit_to_block_seconds ?? null), medians: several ? medians : [] };
  }

  const countries = new Map<string, ThreatCountry>();
  for (const a of list)
    for (const c of a.top.countries ?? []) {
      const cur = countries.get(c.country);
      countries.set(
        c.country,
        cur ? { country: c.country, requests: cur.requests + c.requests, rejected: cur.rejected + c.rejected, rule_hits: cur.rule_hits + c.rule_hits } : { ...c },
      );
    }
  const hosts: ScopedHost[] = [];
  for (const a of list) for (const h of a.top.hosts ?? []) hosts.push({ ...h, instance: a._instance, instanceName: a._instanceName });

  const first = list[0];
  return {
    from: Math.min(...list.map((a) => a.from)),
    to: Math.max(...list.map((a) => a.to)),
    step: first.step,
    several,
    raw: withRaw.length > 0,
    noRaw: list.filter((a) => !a.raw).map((a) => a._instanceName),
    hidden: list.some((a) => a.hidden),
    requests,
    kpis,
    buckets,
    rejections,
    detection: withRaw.length > 0 ? sumRules(withRaw.map((a) => a.detection)) : null,
    funnel,
    funnelNote: funnel ? "" : (first.funnel_note ?? ""),
    funnelSampled: list.some((a) => a.funnel_sampled),
    hosts: byCount(
      hosts,
      (h) => h.rejected + h.rule_hits,
      (h) => `${h.instance ?? "local"}:${h.host_id}`,
    ).slice(0, TOP),
    countries: byCount(
      [...countries.values()],
      (c) => c.rejected + c.rule_hits,
      (c) => c.country,
    ).slice(0, TOP),
    asns: sumTopItems(list.map((a) => a.top.asns)),
    paths: sumTopItems(list.map((a) => a.top.paths)),
    userAgents: sumTopItems(list.map((a) => a.top.user_agents)),
    rules: sumRules(list.map((a) => a.top.rules)),
    instances: list.map((a) => ({
      ref: a._instance,
      name: a._instanceName,
      rejected: a.kpis.rejected,
      detected: a.kpis.detected_addresses,
      blocked: a.funnel ? a.funnel.blocked : null,
      raw: a.raw,
    })),
  };
}

/** An address that several instances saw: their names and its counts summed over them. */
export type SharedAddress = {
  ip: string;
  instances: { ref: InstanceRef; name: string }[];
  requests: number;
  rejected: number;
  rule_hits: number;
  first_seen: number;
  last_seen: number;
  country: string;
  asn: number;
  asn_org: string;
};

/**
 * "Addresses seen on several instances": the addresses that appear in the list-threat-addresses answers of at least two
 * instances, with the instance names and the summed counts, most refused requests plus rule hits first.
 */
export function sharedAddresses(rows: Tagged<ThreatAddress>[]): SharedAddress[] {
  const m = new Map<string, SharedAddress>();
  for (const r of rows) {
    const inst = { ref: r._instance, name: r._instanceName };
    const cur = m.get(r.ip);
    if (!cur) {
      m.set(r.ip, {
        ip: r.ip,
        instances: [inst],
        requests: r.requests,
        rejected: r.rejected,
        rule_hits: r.rule_hits,
        first_seen: r.first_seen,
        last_seen: r.last_seen,
        country: r.country,
        asn: r.asn,
        asn_org: r.asn_org,
      });
      continue;
    }
    if (!cur.instances.some((i) => i.ref === inst.ref)) cur.instances.push(inst);
    cur.requests += r.requests;
    cur.rejected += r.rejected;
    cur.rule_hits += r.rule_hits;
    cur.first_seen = cur.first_seen && r.first_seen ? Math.min(cur.first_seen, r.first_seen) : cur.first_seen || r.first_seen;
    cur.last_seen = Math.max(cur.last_seen, r.last_seen);
    cur.country ||= r.country;
    if (!cur.asn) {
      cur.asn = r.asn;
      cur.asn_org = r.asn_org;
    }
  }
  return byCount(
    [...m.values()].filter((a) => a.instances.length >= 2),
    (a) => a.rejected + a.rule_hits,
    (a) => a.ip,
  );
}

/** A block of the profile with the instance that holds it. */
export type ProfileBlock = ThreatProfileBlock & { instance: InstanceRef; instanceName: string };
/** A CrowdSec history row of the profile with every instance that reported it. */
export type ProfileDecision = CSHistoryItem & { instances: { ref: InstanceRef; name: string }[] };

export type MergedProfile = {
  ip: string;
  /** Every instance answered profile_unavailable (only truncated rows). */
  unavailable: boolean;
  from: number;
  to: number;
  step: "hour" | "day";
  requests: number;
  firstSeen: number;
  lastSeen: number;
  country: string;
  asn: number;
  asnOrg: string;
  timeline: ThreatProfilePoint[];
  blocks: ProfileBlock[];
  crowdsec: ProfileDecision[];
  returns: number;
  several: boolean;
};

const addMap = (a: Record<string, number>, b: Record<string, number>) => {
  const out = { ...a };
  for (const [k, v] of Object.entries(b)) out[k] = (out[k] ?? 0) + v;
  return out;
};

/** The profiles of one address on every selected instance as one: timelines summed per bucket, blocks and decisions listed. */
export function mergeProfiles(list: Tagged<ThreatProfile>[]): MergedProfile | null {
  if (list.length === 0) return null;
  const ok = list.filter((p) => p.note !== "profile_unavailable");
  const base = [...(ok.length > 0 ? ok : list)].sort((a, b) => b.requests - a.requests);
  const top = base.find((p) => p.country || p.asn) ?? base[0];
  const firsts = ok.map((p) => p.first_seen).filter((t) => t > 0);
  const decisions = new Map<string, ProfileDecision>();
  for (const p of ok)
    for (const d of p.crowdsec ?? []) {
      const k = `${d.lapi_key}\u0000${d.decision_id}`;
      const inst = { ref: p._instance, name: p._instanceName };
      const cur = decisions.get(k);
      if (!cur) decisions.set(k, { ...d, instances: [inst] });
      else if (!cur.instances.some((i) => i.ref === inst.ref)) cur.instances.push(inst);
    }
  return {
    ip: list[0].ip,
    unavailable: ok.length === 0,
    from: Math.min(...base.map((p) => p.from)),
    to: Math.max(...base.map((p) => p.to)),
    step: base[0].step,
    requests: ok.reduce((n, p) => n + p.requests, 0),
    firstSeen: firsts.length > 0 ? Math.min(...firsts) : 0,
    lastSeen: Math.max(0, ...ok.map((p) => p.last_seen)),
    country: top.country,
    asn: top.asn,
    asnOrg: top.asn_org,
    timeline: sumByT(
      ok.map((p) => p.timeline ?? []),
      (x, y) => ({ t: x.t, requests: x.requests + y.requests, rejected: addMap(x.rejected, y.rejected), rules: addMap(x.rules, y.rules) }),
    ),
    blocks: ok
      .flatMap((p) => (p.blocks ?? []).map((b) => ({ ...b, instance: p._instance, instanceName: p._instanceName })))
      .sort((a, b) => b.created_at - a.created_at),
    crowdsec: [...decisions.values()].sort((a, b) => a.first_seen - b.first_seen),
    returns: ok.reduce((n, p) => n + p.returns, 0),
    several: list.length > 1,
  };
}

/** "7 days" or "7–30 days": the raw retention of the instances whose answer lies beyond it; "" when not known. */
export function retentionText(days: number[]): string {
  const d = [...new Set(days)].sort((a, b) => a - b);
  if (d.length === 0) return "";
  return d.length === 1 ? `${d[0]} ${d[0] === 1 ? "day" : "days"}` : `${d[0]}–${d[d.length - 1]} days`;
}
