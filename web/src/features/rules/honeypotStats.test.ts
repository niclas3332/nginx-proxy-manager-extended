import { describe, expect, it } from "vitest";
import { medianTimeToFirstHit, mergeTotals, type HoneypotStats } from "./honeypotStats";

const numbers = (n: Partial<HoneypotStats["total"]>): HoneypotStats["total"] => ({
  hits: 0,
  addresses: 0,
  blocked: 0,
  hit_real_before: 0,
  saved_requests: 0,
  countries: [],
  ...n,
});

function stats(s: Partial<HoneypotStats>): HoneypotStats {
  return {
    range: "24h",
    from: 0,
    to: 0,
    partial: false,
    hosts: [],
    total: numbers({}),
    fleet_blocked: 0,
    fleet_hit_real_before: 0,
    fleet_saved_requests: 0,
    address_hashes: [],
    address_hashes_more: false,
    sampled: false,
    blocks_sampled: false,
    ...s,
  };
}

const hash = (h: string, f: Partial<NonNullable<HoneypotStats["address_hashes"]>[number]> = {}) => ({
  hash: h,
  country: "",
  caught: false,
  blocked: false,
  fleet: false,
  hit_real_before: false,
  ...f,
});

describe("mergeTotals", () => {
  it("counts an address seen on several instances once and sums the requests", () => {
    // A: caught and blocked on the first instance (it visited a real host there before), a fleet copy on the second,
    // which saw it on a real host too; B: caught on both; C: a blocked range on the second (not listed).
    const one = stats({
      total: numbers({ hits: 5, addresses: 2, blocked: 1, hit_real_before: 1, saved_requests: 3 }),
      address_hashes: [hash("a", { caught: true, blocked: true, hit_real_before: true, country: "DE" }), hash("b", { caught: true, country: "US" })],
    });
    const two = stats({
      total: numbers({ hits: 2, addresses: 1, blocked: 1, saved_requests: 0 }),
      fleet_blocked: 1,
      fleet_hit_real_before: 1,
      fleet_saved_requests: 4,
      address_hashes: [hash("b", { caught: true }), hash("a", { fleet: true, hit_real_before: true })],
    });
    const t = mergeTotals([one, two]);
    expect(t).toMatchObject({ hits: 7, addresses: 2, blocked: 2, hitRealBefore: 1, saved: 7, approx: false });
    expect(t.countries).toEqual([
      { country: "DE", addresses: 1 },
      { country: "US", addresses: 1 },
    ]);
  });

  it("adds the addresses an instance did not list and marks the totals approximate", () => {
    const big = stats({ total: numbers({ hits: 20000, addresses: 10002 }), address_hashes: [hash("x", { caught: true })], address_hashes_more: true });
    const t = mergeTotals([big, stats({ total: numbers({ hits: 1, addresses: 1 }), address_hashes: [hash("x", { caught: true })] })]);
    expect(t.addresses).toBe(10002);
    expect(t.approx).toBe(true);
  });
});

describe("medianTimeToFirstHit", () => {
  it("takes the hosts with a first hit only", () => {
    expect(medianTimeToFirstHit([{ created_at: 0, first_hit_at: 60_000 }, { created_at: 0, first_hit_at: 0 }, { created_at: 0, first_hit_at: 180_000 }])).toBe(120);
    expect(medianTimeToFirstHit([{ created_at: 0, first_hit_at: 0 }])).toBeNull();
  });
});
