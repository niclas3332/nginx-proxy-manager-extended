// The honeypot statistics (get-honeypot-stats, owner UX round 2026-12-21, item 27): the totals of one instance and
// the fleet totals under All, where an address seen on several instances counts once (by its hash).
import type { components } from "../../api/schema";

export type HoneypotStats = components["schemas"]["HoneypotStatsOutputBody"];
export type HoneypotHost = components["schemas"]["HoneypotStatBody"];
type Hash = components["schemas"]["HoneypotHashBody"];

export type CountryCount = { country: string; addresses: number };

/**
 * Totals of one instance or of the fleet. blocked, hitRealBefore and saved include the copies of other instances'
 * honeypot blocks (fleetBlocked of them; under All a copy is the same address as the block it copies, so it counts
 * once). approx: an instance had more addresses than its answer lists (or more pairs than it read), so the fleet counts
 * of that instance are its own numbers added, not deduplicated.
 */
export type HoneypotTotals = {
  hits: number;
  addresses: number;
  blocked: number;
  hitRealBefore: number;
  saved: number;
  fleetBlocked: number;
  countries: CountryCount[];
  approx: boolean;
};

const TOP = 5;

/**
 * A random 16-byte salt (hex) for one statistics query: every instance gets the same one, so their address hashes
 * match each other, and nobody without it can reverse a hash (an unsalted hash of an IPv4 address can be brute-forced).
 */
export function newSalt(): string {
  const b = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

/** The totals of one instance's answer. */
export function instanceTotals(s: HoneypotStats): HoneypotTotals {
  const t = s.total;
  return {
    hits: t.hits,
    addresses: t.addresses,
    blocked: t.blocked + s.fleet_blocked,
    hitRealBefore: t.hit_real_before + s.fleet_hit_real_before,
    saved: t.saved_requests + s.fleet_saved_requests,
    fleetBlocked: s.fleet_blocked,
    countries: (t.countries ?? []).slice(0, TOP),
    approx: false,
  };
}

/** Countries by count, largest first, then by code; at most TOP. */
function topCountries(m: Map<string, number>): CountryCount[] {
  return [...m]
    .map(([country, addresses]) => ({ country, addresses }))
    .sort((a, b) => b.addresses - a.addresses || a.country.localeCompare(b.country))
    .slice(0, TOP);
}

/**
 * The fleet totals of several instances' answers: hits and saved requests are summed (they are requests of one
 * instance each); caught, blocked and "hit real hosts before" addresses are the union of the address hashes, plus what
 * an instance counted but did not list (more than 10 000 addresses, or a blocked range); countries come from the
 * caught hashes (an address takes the first country an instance knows).
 */
export function mergeTotals(list: HoneypotStats[]): HoneypotTotals {
  if (list.length === 1) return instanceTotals(list[0]);
  const caught = new Map<string, string>();
  const blocked = new Set<string>();
  const before = new Set<string>();
  const out: HoneypotTotals = { hits: 0, addresses: 0, blocked: 0, hitRealBefore: 0, saved: 0, fleetBlocked: 0, countries: [], approx: false };
  let restCaught = 0;
  let restBlocked = 0;
  let restBefore = 0;
  for (const s of list) {
    const own = instanceTotals(s);
    out.hits += own.hits;
    out.saved += own.saved;
    const hashes: Hash[] = s.address_hashes ?? [];
    let c = 0;
    let b = 0;
    let r = 0;
    for (const h of hashes) {
      if (h.caught) {
        c++;
        if (!caught.get(h.hash)) caught.set(h.hash, h.country);
      }
      if (h.blocked || h.fleet) {
        b++;
        blocked.add(h.hash);
        if (h.hit_real_before) {
          r++;
          before.add(h.hash);
        }
      }
    }
    restCaught += Math.max(0, own.addresses - c);
    restBlocked += Math.max(0, own.blocked - b);
    restBefore += Math.max(0, own.hitRealBefore - r);
    if (s.address_hashes_more || s.sampled) out.approx = true;
  }
  out.addresses = caught.size + restCaught;
  out.blocked = blocked.size + restBlocked;
  out.hitRealBefore = before.size + restBefore;
  // A fleet copy is the same address as the block it copies: under All it is one blocked address, not an extra one.
  out.fleetBlocked = 0;
  const countries = new Map<string, number>();
  for (const country of caught.values()) countries.set(country, (countries.get(country) ?? 0) + 1);
  out.countries = topCountries(countries);
  return out;
}

/** Seconds from the creation of a honeypot host to its first hit; null without a first hit. */
export function timeToFirstHit(h: Pick<HoneypotHost, "created_at" | "first_hit_at">): number | null {
  if (!h.first_hit_at) return null;
  return Math.max(0, Math.round((h.first_hit_at - h.created_at) / 1000));
}

/** Median of the times to the first hit of the hosts that have one; null when none has. */
export function medianTimeToFirstHit(hosts: Pick<HoneypotHost, "created_at" | "first_hit_at">[]): number | null {
  const v = hosts
    .map(timeToFirstHit)
    .filter((x): x is number => x !== null)
    .sort((a, b) => a - b);
  if (v.length === 0) return null;
  const m = Math.floor(v.length / 2);
  return v.length % 2 ? v[m] : Math.round((v[m - 1] + v[m]) / 2);
}
