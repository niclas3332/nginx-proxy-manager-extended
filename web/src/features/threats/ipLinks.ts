// The links of one address to every view of it (owner UX round 2026-12-21, items 2 and 20): its profile, its
// requests in Analytics, the live view, Blocked IPs and the CrowdSec decisions, each filtered to the address. Traffic
// links never jump to an instance that only holds a fleet copy of a block (no traffic there): they use All unless
// the caller names the instance the traffic is on (the block's origin, a row of one instance's requests).
import { DAY_MS, DEFAULT_STATE, toSearch, withCond, type AnalyticsState, type RangeKey } from "../analytics/state";
import { listPath, type InstanceRef } from "../fleet/instance";

export type IPLinkOptions = {
  /** The instance whose traffic the links show (null = this one); undefined = All. Never a fleet copy's instance. */
  traffic?: InstanceRef;
  /** The instance whose blocks and decisions the list links show; undefined = All. */
  list?: InstanceRef;
  /** Start of the event the links are about (a block, a decision; unix ms): the requests range reaches back to it. */
  since?: number;
};

export type IPLinks = {
  /** /threats/address/<ip> (the profile asks every instance under All). */
  profile: string;
  /** Analytics → Requests filtered to the address, over a range that covers since (default 7 days). */
  requests: string;
  /** Analytics → Live filtered to the address. */
  live: string;
  /** Blocked IPs with the address checked and the lists searched for it. */
  blocked: string;
  /** CrowdSec with the decisions searched for the address. */
  crowdsec: string;
};

const HOUR_MS = 3_600_000;
const presets: [RangeKey, number][] = [
  ["24h", DAY_MS],
  ["7d", 7 * DAY_MS],
  ["30d", 30 * DAY_MS],
  ["90d", 90 * DAY_MS],
];

/**
 * The range of the requests link: the smallest preset that reaches an hour before since, a custom range from then
 * on beyond 90 days, 7 days without since.
 */
export function rangeSince(since: number | undefined, now: number): Pick<AnalyticsState, "range" | "from" | "to"> {
  if (!since || since <= 0) return { range: "7d" };
  const back = now - since + HOUR_MS;
  for (const [k, span] of presets) if (back <= span) return { range: k };
  return { range: "custom", from: since - HOUR_MS, to: now };
}

function withInstance(path: string, sp: URLSearchParams, instance: InstanceRef | undefined): string {
  const q = sp.toString();
  return listPath(instance, q ? `${path}?${q}` : path);
}

/** The links of ip (see IPLinks). now: the time the requests range ends (tests pass it). */
export function ipLinks(ip: string, opts: IPLinkOptions = {}, now: number = Date.now()): IPLinks {
  const base: AnalyticsState = withCond({ ...DEFAULT_STATE, traffic: "all" }, { field: "ip", op: "is", values: [ip] });
  const requests = toSearch({ ...base, ...rangeSince(opts.since, now) });
  const live = toSearch(base);
  const encoded = encodeURIComponent(ip);
  const profile = `/threats/address/${encoded}`;
  return {
    profile: opts.traffic === undefined ? profile : listPath(opts.traffic, profile),
    requests: withInstance("/analytics/requests", requests, opts.traffic),
    live: withInstance("/analytics/live", live, opts.traffic),
    blocked: withInstance("/blocked-ips", new URLSearchParams({ ip, q: ip }), opts.list),
    crowdsec: withInstance("/crowdsec", new URLSearchParams({ q: ip }), opts.list),
  };
}
