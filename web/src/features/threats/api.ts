import { qk } from "../../api/keys";
import { analyticsRetry } from "../../lib/problem";
import type { InstanceRef } from "../fleet/context";
import { useLiveFleet, type Selection } from "../fleet/lists";
import { HINT_PARAM } from "../fleet/selection";
import { apiParams, filterSelection, toSearch, withCond, withFilter, type AnalyticsParams, type AnalyticsState } from "../analytics/state";
import type { Cond } from "../analytics/conds";
import type { ThreatAddress, ThreatProfile, Threats } from "./merge";

// Threats page queries (get-threats, list-threat-addresses, get-threat-address): one call per selected instance
// through get-fleet-live on a controller, the plain path otherwise. Every query needs logs:read and analytics:read on
// all resources.

/** Ranges of the Threats page and the address profile: 24 h and 7 d in hour buckets, 30 d in day buckets (UTC). */
export type ThreatRange = "24h" | "7d" | "30d";
export const THREAT_RANGES: ThreatRange[] = ["24h", "7d", "30d"];
export const threatRangeNames: Record<ThreatRange, string> = { "24h": "24 hours", "7d": "7 days", "30d": "30 days" };

/** The Threats range of an analytics state: its range when it is one of 24h, 7d, 30d, else 24h. */
export function threatRange(s: AnalyticsState): ThreatRange {
  return (THREAT_RANGES as string[]).includes(s.range) ? (s.range as ThreatRange) : "24h";
}

/** The query of get-threats and list-threat-addresses: the analytics filters of s (without from and to) and the range. */
export function threatParams(s: AnalyticsState): AnalyticsParams {
  const p = apiParams(s, 0);
  delete p.from;
  delete p.to;
  p.range = threatRange(s);
  return p;
}

const pickOne = <T>(b: unknown): T[] => [b as T];
const common = { retry: analyticsRetry, keepPrevious: true, refetchInterval: 60_000 };

/** get-threats of the selected instances (a host filter narrows to its instance): counts and series, every minute. */
export function useThreats(s: AnalyticsState, enabled: boolean) {
  const query = threatParams(s);
  return useLiveFleet<Threats>("get-threats", query, pickOne<Threats>, { key: qk.analyticsQuery("threats", query), selection: filterSelection(s.filters), enabled, ...common });
}

/** The key of the Threats answers for s and salt: range, filters and salt (see currentSets). */
export function threatsKey(s: AnalyticsState, salt: string): string {
  return JSON.stringify([threatParams(s), salt]);
}

/** How often the address hashes are asked again (also their stale time; the controller keeps them as long). */
export const HASH_INTERVAL = 5 * 60_000;

/**
 * get-threats with salt (hex, see newSalt) under All: the answers carry the keyed address hashes (up to about 1.5 MB
 * per instance), so the page counts an address seen on several instances once. Asked once per range or filter change,
 * then at most every 5 minutes; the controller's live cache serves the same salt within that time.
 */
export function useThreatHashes(s: AnalyticsState, enabled: boolean, salt: string) {
  const query: AnalyticsParams = { ...threatParams(s), salt };
  return useLiveFleet<Threats>("get-threats", query, pickOne<Threats>, {
    key: qk.analyticsQuery("threat-hashes", query),
    selection: filterSelection(s.filters),
    enabled,
    retry: analyticsRetry,
    keepPrevious: true,
    refetchInterval: HASH_INTERVAL,
    staleTime: HASH_INTERVAL,
  });
}

/** Most addresses the address table asks per instance. */
export const ADDRESS_LIMIT = 200;

/** list-threat-addresses of the selected instances. */
export function useThreatAddresses(s: AnalyticsState, enabled: boolean) {
  const query = { ...threatParams(s), limit: String(ADDRESS_LIMIT) };
  return useLiveFleet<ThreatAddress>("list-threat-addresses", query, (b) => (b as { items?: ThreatAddress[] | null }).items ?? [], {
    key: qk.analyticsQuery("threat-addresses", query),
    selection: filterSelection(s.filters),
    enabled,
    ...common,
  });
}

/** get-threat-address of ip in range; selection: the instance to ask (undefined = the page's selection). */
export function useThreatProfile(ip: string, range: ThreatRange, selection: Selection | undefined, enabled: boolean) {
  const query = { ip, range };
  return useLiveFleet<ThreatProfile>("get-threat-address", query, pickOne<ThreatProfile>, {
    key: qk.analyticsQuery("threat-address", query),
    selection,
    enabled,
    ...common,
  });
}

/** The selection of a row's instance: null = this instance (local), an ID, undefined = the page's selection. */
export function selectionOf(instance: InstanceRef | undefined): Selection | undefined {
  if (instance === undefined) return undefined;
  return instance === null ? "local" : instance;
}

/**
 * Page path of the profile of an address: /threats/address/<ip> under All, so it shows the address on every instance
 * (owner UX round 2026-12-21, item 20: never only the instance of a row, which may hold just a fleet copy of a block).
 */
export function profileHref(ip: string): string {
  return `/threats/address/${encodeURIComponent(ip)}`;
}

/** Conditions of every refused request and of every request with a rule hit. */
export const REFUSED: Cond = { field: "blocked", op: "not", values: ["none"] };
export const RULE_HIT: Cond = { field: "rule", op: "not", values: ["none"] };

/**
 * Link to the analytics request list with the filters of s, the range r and the extra conditions and host filter
 * (scoped host key, see rowHostKey). instance: the instance the link is about, as the hint ?on= ("all" or absent = none;
 * the selection never changes).
 */
export function requestsHref(s: AnalyticsState, r: ThreatRange, extra: { conds?: Cond[]; host?: string } = {}, instance?: Selection): string {
  let next: AnalyticsState = { ...s, range: r, from: undefined, to: undefined, compare: false, group: "none", metric: "requests" };
  for (const c of extra.conds ?? []) next = withCond(next, c);
  if (extra.host) next = withFilter(next, "host", extra.host);
  const sp = toSearch(next);
  if (instance && instance !== "all") sp.set(HINT_PARAM, instance);
  const q = sp.toString();
  return `/analytics/requests${q ? `?${q}` : ""}`;
}
