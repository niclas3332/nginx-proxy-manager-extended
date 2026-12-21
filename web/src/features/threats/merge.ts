// Pure helpers of the Threats page: the answers of several fleet instances as one. Request counts (rejections, buckets,
// the top lists) are summed per key; every distinct-address figure (KPIs, detection by rule, the funnel) is the union of
// the instances' keyed address hashes (owner UX round 2026-12-21, item 29), so an address seen on several instances
// counts once; the address lists show the addresses that several instances saw.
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
export type ThreatHash = components["schemas"]["ThreatsHashBody"];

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

/** One address of the fleet (by its hash): the instances that list it and what it did there (counts summed). */
export type FleetAddress = {
  hash: string;
  instances: { ref: InstanceRef; name: string }[];
  requests: number;
  refused: number;
  ruleHits: number;
  lastSeen: number;
  rules: Set<string>;
  watched: boolean;
  blocks: number;
  pushed: boolean;
  banned: boolean;
  cameBack: boolean;
  knownBefore: boolean;
};

/** The address figures of the Threats page that the hashes count once. */
export type Figure = "all" | "refused" | "detected" | "watched" | "funnelWatched" | "blocked" | "pushed" | "banned" | "cameBack" | "knownBefore" | "repeat";
const FIGURES: Figure[] = ["all", "refused", "detected", "watched", "funnelWatched", "blocked", "pushed", "banned", "cameBack", "knownBefore", "repeat"];

/**
 * An instance whose addresses could not all be matched with the other instances: older (an npme version without
 * address hashes: all its numbers are added), missing (its hash answer did not load: all its numbers are added) or cap
 * (more than 10 000 addresses: for figures, the addresses beyond its list are added).
 */
export type Unmatched = { name: string; reason: "older" | "missing" | "cap"; figures: (Figure | "rules")[] };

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
  /** Several instances: every address by its hash (instances with hashes only); null for one instance. */
  fleet: Map<string, FleetAddress> | null;
  /** Instance keys (ref ?? "local") whose answer carried hashes. */
  hashed: Set<string>;
  /** Instances whose addresses were added, not matched (see Unmatched). */
  unmatched: Unmatched[];
  /**
   * Several instances, and the address hashes for the counts' range, filters and salt are not there yet: the address
   * figures (KPIs, detection, funnel, rules) are left empty, never taken from another key.
   */
  addressPending: boolean;
};

/** The hash answers of one query key (range, filters and salt, see threatsKey). */
export type HashSets = { key: string; data: Tagged<Threats>[] };

/**
 * The hash answers to merge with the counts of countsKey (null = the counts on screen belong to an earlier key): sets
 * only when they were fetched for that same key; [] when the hash query failed (every instance is named as missing);
 * else "pending".
 */
export function currentSets(countsKey: string | null, sets: HashSets | null, failed = false): Tagged<Threats>[] | "pending" {
  if (countsKey === null) return "pending";
  if (sets && sets.key === countsKey) return sets.data;
  return failed ? [] : "pending";
}

const instKey = (ref: InstanceRef) => ref ?? "local";
const n = (v: number | null | undefined) => v ?? 0;

/** The figures one listed address counts for on its instance. */
function itemFigures(h: ThreatHash): Record<Figure, boolean> {
  const detected = (h.rules?.length ?? 0) > 0;
  return {
    all: n(h.requests) > 0 || detected,
    refused: n(h.refused_requests) > 0,
    detected,
    watched: !!h.watched,
    funnelWatched: !!h.watched && detected,
    blocked: n(h.blocks) > 0,
    pushed: !!h.pushed,
    banned: !!h.banned,
    cameBack: !!h.came_back,
    knownBefore: !!h.known_to_crowdsec_before,
    repeat: n(h.blocks) >= 2,
  };
}

/** The figures a fleet address counts for: on any instance; repeat = blocked twice or more over the fleet. */
function fleetFigures(a: FleetAddress, all: boolean): Record<Figure, boolean> {
  const detected = a.rules.size > 0;
  return {
    all,
    refused: a.refused > 0,
    detected,
    watched: a.watched,
    funnelWatched: a.watched && detected,
    blocked: a.blocks > 0,
    pushed: a.pushed,
    banned: a.banned,
    cameBack: a.cameBack,
    knownBefore: a.knownBefore,
    repeat: a.blocks >= 2,
  };
}

/** All addresses of an answer: address_hashes.addresses, else (an older npme) detected / detection rate. */
function allAddresses(a: Threats): number {
  if (a.address_hashes) return a.address_hashes.addresses;
  const k = a.kpis;
  return k.detection_rate && k.detected_addresses ? Math.round(k.detected_addresses / k.detection_rate) : 0;
}

/** The instance's own count of every figure (0 where it has none, e.g. beyond its raw retention). */
function ownFigures(a: Threats): Record<Figure, number> {
  const f = a.funnel;
  return {
    all: allAddresses(a),
    refused: n(a.kpis.rejected_addresses),
    detected: n(a.kpis.detected_addresses),
    watched: a.kpis.watched_now,
    funnelWatched: n(f?.watched),
    blocked: n(f?.blocked),
    pushed: n(f?.pushed),
    banned: n(f?.banned),
    cameBack: n(f?.came_back),
    knownBefore: n(f?.known_to_crowdsec_before),
    repeat: n(f?.repeat_offenders),
  };
}

const zero = (): Record<Figure, number> => Object.fromEntries(FIGURES.map((f) => [f, 0])) as Record<Figure, number>;

type FleetCounts = { figures: Record<Figure, number>; rules: Map<string, number>; fleet: Map<string, FleetAddress>; hashed: Set<string>; unmatched: Unmatched[] };

/**
 * Every distinct-address figure of several answers, each address counted once: the union of the hashes, plus what an
 * instance counted but did not list (more than 10 000 addresses) and the whole numbers of an instance without hashes.
 * sets: the answers with hashes (useThreatHashes, refreshed less often than list); each instance's address figures and
 * hashes come from its answer there (one consistent state), an instance missing there uses its answer in list.
 * Without sets the answers of list are used.
 */
export function fleetCounts(list: Tagged<Threats>[], sets?: Tagged<Threats>[]): FleetCounts {
  const bySet = new Map((sets ?? []).map((x) => [instKey(x._instance), x]));
  const fleet = new Map<string, FleetAddress>();
  const inAll = new Set<string>();
  const rest = zero();
  const restRules = new Map<string, number>();
  const hashed = new Set<string>();
  const unmatched: Unmatched[] = [];
  for (const counts of list) {
    const a = bySet.get(instKey(counts._instance)) ?? counts;
    const missing = sets !== undefined && !bySet.has(instKey(counts._instance));
    const own = ownFigures(a);
    const ownRules = new Map((a.detection ?? []).map((r) => [r.rule, r.addresses]));
    const hs = a.address_hashes;
    const listed = zero();
    const listedRules = new Map<string, number>();
    if (hs) {
      hashed.add(instKey(a._instance));
      for (const h of hs.items ?? []) {
        const f = itemFigures(h);
        for (const k of FIGURES) if (f[k]) listed[k]++;
        for (const r of h.rules ?? []) listedRules.set(r, (listedRules.get(r) ?? 0) + 1);
        if (f.all) inAll.add(h.hash);
        let x = fleet.get(h.hash);
        if (!x) {
          x = { hash: h.hash, instances: [], requests: 0, refused: 0, ruleHits: 0, lastSeen: 0, rules: new Set(), watched: false, blocks: 0, pushed: false, banned: false, cameBack: false, knownBefore: false };
          fleet.set(h.hash, x);
        }
        x.instances.push({ ref: a._instance, name: a._instanceName });
        x.requests += n(h.requests);
        x.refused += n(h.refused_requests);
        x.ruleHits += n(h.rule_hits);
        x.lastSeen = Math.max(x.lastSeen, n(h.last_seen));
        for (const r of h.rules ?? []) x.rules.add(r);
        x.watched ||= !!h.watched;
        x.blocks += n(h.blocks);
        x.pushed ||= !!h.pushed;
        x.banned ||= !!h.banned;
        x.cameBack ||= !!h.came_back;
        x.knownBefore ||= !!h.known_to_crowdsec_before;
      }
    }
    const over: (Figure | "rules")[] = [];
    for (const k of FIGURES) {
      const r = Math.max(0, own[k] - listed[k]);
      rest[k] += r;
      if (r > 0) over.push(k);
    }
    let ruleRest = false;
    for (const [rule, cnt] of ownRules) {
      const r = Math.max(0, cnt - (listedRules.get(rule) ?? 0));
      if (r > 0) ruleRest = true;
      restRules.set(rule, (restRules.get(rule) ?? 0) + r);
    }
    if (ruleRest) over.push("rules");
    if (missing) unmatched.push({ name: a._instanceName, reason: "missing", figures: over });
    else if (!hs) unmatched.push({ name: a._instanceName, reason: "older", figures: over });
    else if (over.length > 0) unmatched.push({ name: a._instanceName, reason: "cap", figures: over });
  }
  const figures = { ...rest };
  const rules = new Map(restRules);
  for (const x of fleet.values()) {
    const f = fleetFigures(x, inAll.has(x.hash));
    for (const k of FIGURES) if (f[k]) figures[k]++;
    for (const r of x.rules) rules.set(r, (rules.get(r) ?? 0) + 1);
  }
  return { figures, rules, fleet, hashed, unmatched };
}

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

/** Rules with their address counts, most addresses first (zero counts left out). */
function ruleList(m: Map<string, number>): ThreatRule[] {
  return byCount(
    [...m.entries()].filter(([, a]) => a > 0).map(([rule, addresses]) => ({ rule, addresses })),
    (r) => r.addresses,
    (r) => r.rule,
  );
}

/**
 * The answers of every selected instance as one (see the file comment; sets: see fleetCounts, "pending" = the hash
 * answers of this key are not there yet, see addressPending); null without answers.
 */
export function mergeThreats(list: Tagged<Threats>[], hashSets?: Tagged<Threats>[] | "pending"): MergedThreats | null {
  if (list.length === 0) return null;
  const several = list.length > 1;
  const pending = several && hashSets === "pending";
  const sets = hashSets === "pending" ? undefined : hashSets;
  const withRaw = list.filter((a) => a.raw);
  const requests = list.reduce((n, a) => n + a.requests, 0);
  const rejected = list.reduce((n, a) => n + a.kpis.rejected, 0);
  const fc = several && !pending ? fleetCounts(list, sets) : null;
  const fig = fc?.figures;
  const anyRaw = withRaw.length > 0;
  const kpis: ThreatKPIs = pending
    ? { rejected, rejected_share: requests > 0 ? rejected / requests : 0, rejected_addresses: null, detected_addresses: null, watched_now: 0, detection_rate: null }
    : fig
    ? {
        rejected,
        rejected_share: requests > 0 ? rejected / requests : 0,
        rejected_addresses: anyRaw ? fig.refused : null,
        detected_addresses: anyRaw ? fig.detected : null,
        watched_now: fig.watched,
        detection_rate: anyRaw && fig.all > 0 ? fig.detected / fig.all : null,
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
  if (funnels.length > 0 && !pending) {
    if (fig) {
      const medians: { name: string; seconds: number }[] = [];
      for (const a of funnels) {
        const m = a.funnel!.median_first_hit_to_block_seconds;
        if (m !== null) medians.push({ name: a._instanceName, seconds: m });
      }
      funnel = {
        detected: fig.detected,
        watched: fig.funnelWatched,
        blocked: fig.blocked,
        pushed: fig.pushed,
        banned: fig.banned,
        came_back: fig.cameBack,
        known_to_crowdsec_before: fig.knownBefore,
        repeat_offenders: fig.repeat,
        median: null,
        medians,
      };
    } else {
      const { median_first_hit_to_block_seconds: median, ...rest } = funnels[0].funnel!;
      funnel = { ...rest, median: median ?? null, medians: [] };
    }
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
    detection: !anyRaw || pending ? null : fc ? ruleList(fc.rules) : sumRules(withRaw.map((a) => a.detection)),
    funnel,
    funnelNote: funnel || pending ? "" : (first.funnel_note ?? ""),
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
    rules: pending ? [] : fc ? ruleList(fc.rules) : sumRules(list.map((a) => a.top.rules)),
    instances: list.map((a) => ({
      ref: a._instance,
      name: a._instanceName,
      rejected: a.kpis.rejected,
      detected: a.kpis.detected_addresses,
      blocked: a.funnel ? a.funnel.blocked : null,
      raw: a.raw,
    })),
    fleet: fc?.fleet ?? null,
    hashed: fc?.hashed ?? new Set(),
    unmatched: fc?.unmatched ?? [],
    addressPending: pending,
  };
}

/** An address that several instances saw: their names and its counts summed over them; ip "" = not known here. */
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
 * The fleet side of sharedAddresses: the fleet addresses by hash (MergedThreats.fleet), the hash of every listed address
 * (hashAddresses under the page's salt) and the instances whose answer carried hashes.
 */
export type FleetJoin = { fleet: Map<string, FleetAddress>; hashOf: Map<string, string>; hashed: Set<string> };

/**
 * "Addresses seen on several instances", most refused requests plus rule hits first. Without join: the addresses that
 * appear in the list-threat-addresses answers of at least two instances, counts summed. With join: every fleet address
 * (by hash) that was refused, hit a rule or was blocked and that at least two instances list, counts summed over them;
 * the address text comes from the address lists (ip "" when no list holds it); an instance without hashes (an older
 * npme) joins through its address list.
 */
export function sharedAddresses(rows: Tagged<ThreatAddress>[], join?: FleetJoin): SharedAddress[] {
  const m = new Map<string, SharedAddress>();
  const add = (key: string, r: Tagged<ThreatAddress>) => {
    const inst = { ref: r._instance, name: r._instanceName };
    const cur = m.get(key);
    if (!cur) {
      m.set(key, {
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
      return;
    }
    if (!cur.instances.some((i) => i.ref === inst.ref)) cur.instances.push(inst);
    cur.requests += r.requests;
    cur.rejected += r.rejected;
    cur.rule_hits += r.rule_hits;
    cur.first_seen = cur.first_seen && r.first_seen ? Math.min(cur.first_seen, r.first_seen) : cur.first_seen || r.first_seen;
    cur.last_seen = Math.max(cur.last_seen, r.last_seen);
    cur.ip ||= r.ip;
    cur.country ||= r.country;
    if (!cur.asn) {
      cur.asn = r.asn;
      cur.asn_org = r.asn_org;
    }
  };
  if (!join) {
    for (const r of rows) add(r.ip, r);
  } else {
    for (const x of join.fleet.values()) {
      if (x.refused + x.ruleHits === 0 && x.rules.size === 0 && x.blocks === 0) continue;
      m.set(x.hash, {
        ip: "",
        instances: [...x.instances],
        requests: x.requests,
        rejected: x.refused,
        rule_hits: x.ruleHits,
        first_seen: 0,
        last_seen: x.lastSeen,
        country: "",
        asn: 0,
        asn_org: "",
      });
    }
    for (const r of rows) {
      const h = join.hashOf.get(r.ip);
      const cur = h ? m.get(h) : undefined;
      if (join.hashed.has(r._instance ?? "local")) {
        // its counts are in the hash already: only the address text, country, network and first request
        if (!cur) continue;
        cur.ip ||= r.ip;
        cur.country ||= r.country;
        cur.first_seen = cur.first_seen && r.first_seen ? Math.min(cur.first_seen, r.first_seen) : cur.first_seen || r.first_seen;
        if (!cur.asn) {
          cur.asn = r.asn;
          cur.asn_org = r.asn_org;
        }
        continue;
      }
      add(h ?? `ip:${r.ip}`, r);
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
  /** Number of instances that answered (a decision on every one of them shows "All instances"). */
  instanceCount: number;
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
    instanceCount: list.length,
  };
}

/** "7 days" or "7–30 days": the raw retention of the instances whose answer lies beyond it; "" when not known. */
export function retentionText(days: number[]): string {
  const d = [...new Set(days)].sort((a, b) => a - b);
  if (d.length === 0) return "";
  return d.length === 1 ? `${d[0]} ${d[0] === 1 ? "day" : "days"}` : `${d[0]}–${d[d.length - 1]} days`;
}
