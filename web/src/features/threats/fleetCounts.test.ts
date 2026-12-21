import { describe, expect, it } from "vitest";
import { hashAddresses } from "./addrHash";
import { currentSets, mergeThreats, sharedAddresses, type ThreatAddress, type ThreatHash, type Threats } from "./merge";

// Under All every distinct-address figure is the union of the instances' keyed address hashes (owner UX round
// 2026-12-21, item 29); an instance without hashes (older npme) or over the cap adds its numbers.

const tag = <T>(x: T, ref: string | null, name: string) => ({ ...x, _instance: ref, _instanceName: name });

type Own = { refused: number; detected: number; watched: number; all: number; blocked: number; pushed?: number; banned?: number; repeat?: number; rules?: Record<string, number> };

function answer(own: Own, items?: ThreatHash[], more = false): Threats {
  return {
    range: "24h",
    from: 0,
    to: 1,
    step: "hour",
    source: "rollup",
    raw: true,
    requests: 100,
    kpis: { rejected: 10, rejected_share: 0.1, rejected_addresses: own.refused, detected_addresses: own.detected, watched_now: own.watched, detection_rate: own.detected / own.all },
    buckets: [],
    rejections: [],
    detection: Object.entries(own.rules ?? {}).map(([rule, addresses]) => ({ rule, addresses })),
    funnel: {
      detected: own.detected,
      watched: 0,
      blocked: own.blocked,
      pushed: own.pushed ?? 0,
      banned: own.banned ?? 0,
      came_back: 0,
      known_to_crowdsec_before: 0,
      median_first_hit_to_block_seconds: null,
      repeat_offenders: own.repeat ?? 0,
    },
    funnel_sampled: false,
    top: { hosts: [], countries: [], asns: [], paths: [], user_agents: [], rules: [] },
    ...(items ? { address_hashes: { addresses: own.all, items, more } } : {}),
  };
}

// A: x (refused, attack path, blocked, pushed), y (a visitor), w (watched only)
const a = answer({ refused: 1, detected: 1, watched: 1, all: 2, blocked: 1, pushed: 1, rules: { attack_paths: 1 } }, [
  { hash: "x", requests: 3, refused_requests: 2, rule_hits: 1, last_seen: 50, rules: ["attack_paths"], blocks: 1, pushed: true },
  { hash: "y", requests: 4 },
  { hash: "w", watched: true },
]);
// B: x again (attack path, blocked, banned), z (refused)
const b = answer({ refused: 1, detected: 1, watched: 0, all: 2, blocked: 1, banned: 1, rules: { attack_paths: 1 } }, [
  { hash: "x", requests: 2, rule_hits: 2, last_seen: 90, rules: ["attack_paths"], blocks: 1, banned: true },
  { hash: "z", requests: 1, refused_requests: 1, last_seen: 10 },
]);

describe("mergeThreats with address hashes", () => {
  it("counts an address seen on two instances once and a repeat block over the fleet", () => {
    const m = mergeThreats([tag(a, null, "A"), tag(b, "b", "B")])!;
    expect(m.kpis.rejected).toBe(20); // requests stay summed
    expect(m.kpis.rejected_addresses).toBe(2); // x, z
    expect(m.kpis.detected_addresses).toBe(1); // x
    expect(m.kpis.watched_now).toBe(1);
    expect(m.kpis.detection_rate).toBe(1 / 3); // x of x, y, z
    expect(m.detection).toEqual([{ rule: "attack_paths", addresses: 1 }]);
    expect(m.rules).toEqual([{ rule: "attack_paths", addresses: 1 }]);
    const f = m.funnel!;
    expect([f.detected, f.blocked, f.pushed, f.banned, f.repeat_offenders]).toEqual([1, 1, 1, 1, 1]);
    expect(m.unmatched).toEqual([]);
    expect(m.instances.map((i) => [i.name, i.detected, i.blocked])).toEqual([
      ["A", 1, 1],
      ["B", 1, 1],
    ]);
  });

  it("adds the numbers of an older instance and the rest of an instance over the cap, and names them", () => {
    const older = answer({ refused: 3, detected: 2, watched: 1, all: 4, blocked: 1, rules: { attack_paths: 2 } });
    const capped = answer({ refused: 5, detected: 0, watched: 0, all: 9, blocked: 0 }, [{ hash: "x", requests: 1, refused_requests: 1 }], true);
    const m = mergeThreats([tag(a, null, "A"), tag(b, "b", "B"), tag(older, "c", "C"), tag(capped, "d", "D")])!;
    expect(m.kpis.rejected_addresses).toBe(2 + 3 + 4); // x, z + C + D's 4 unlisted
    expect(m.kpis.detected_addresses).toBe(1 + 2);
    expect(m.kpis.watched_now).toBe(1 + 1);
    expect(m.detection).toEqual([{ rule: "attack_paths", addresses: 3 }]);
    expect(m.funnel!.blocked).toBe(1 + 1);
    expect(m.unmatched.map((u) => [u.name, u.reason])).toEqual([
      ["C", "older"],
      ["D", "cap"],
    ]);
    expect(m.unmatched[1].figures).toEqual(["all", "refused"]);
  });
});

describe("mergeThreats with separate hash sets", () => {
  it("takes the address figures from the sets, the request counts from the fresher answers, and names an instance missing there", () => {
    const fresh = (x: Threats): Threats => ({ ...x, address_hashes: undefined, kpis: { ...x.kpis, rejected: 99, rejected_addresses: 50 } });
    const m = mergeThreats([tag(fresh(a), null, "A"), tag(fresh(b), "b", "B")], [tag(a, null, "A"), tag(b, "b", "B")])!;
    expect(m.kpis.rejected).toBe(198);
    expect(m.kpis.rejected_addresses).toBe(2);
    expect(m.unmatched).toEqual([]);
    const only = mergeThreats([tag(fresh(a), null, "A"), tag(fresh(b), "b", "B")], [tag(a, null, "A")])!;
    expect(only.unmatched.map((u) => [u.name, u.reason])).toEqual([["B", "missing"]]);
    expect(only.kpis.rejected_addresses).toBe(1 + 50); // x from A's hashes + B's own count, added
  });
});

describe("hash sets of another key", () => {
  const sets = [tag(a, null, "A"), tag(b, "b", "B")];
  const fresh = [tag({ ...a, address_hashes: undefined }, null, "A"), tag({ ...b, address_hashes: undefined }, "b", "B")];

  it("uses sets only for the counts' own key (range, filters, salt)", () => {
    expect(currentSets("k7d", { key: "k7d", data: sets })).toBe(sets);
    expect(currentSets("k7d", { key: "k24h", data: sets })).toBe("pending");
    expect(currentSets("k7d", null)).toBe("pending");
    expect(currentSets(null, { key: "k7d", data: sets })).toBe("pending"); // the counts on screen are of an earlier key
    expect(currentSets("k7d", null, true)).toEqual([]);
  });

  it("leaves every address figure empty while pending, never numbers of another key; request counts stay", () => {
    const m = mergeThreats(fresh, currentSets("k7d", { key: "k24h", data: sets }))!;
    expect(m.addressPending).toBe(true);
    expect(m.kpis.rejected).toBe(20);
    expect([m.kpis.rejected_addresses, m.kpis.detected_addresses, m.kpis.detection_rate]).toEqual([null, null, null]);
    expect(m.detection).toBeNull();
    expect(m.funnel).toBeNull();
    expect(m.rules).toEqual([]);
    expect(m.fleet).toBeNull();
    expect(m.unmatched).toEqual([]);
    expect(mergeThreats(fresh, currentSets("k7d", { key: "k7d", data: sets }))!.addressPending).toBe(false);
    // one instance needs no hashes: its own numbers
    expect(mergeThreats([fresh[0]], "pending")!.kpis.rejected_addresses).toBe(1);
  });
});

describe("sharedAddresses with the fleet hashes", () => {
  const row = (ip: string, rejected: number): ThreatAddress => ({ ip, requests: rejected, rejected, rule_hits: 0, first_seen: 5, last_seen: 9, country: "DE", asn: 64500, asn_org: "Example" });

  it("finds an address one instance lists and another only hashes, counts from the hashes", () => {
    const m = mergeThreats([tag(a, null, "A"), tag(b, "b", "B")])!;
    // only A lists x's address; B has x outside its address list
    const rows = [tag(row("203.0.113.9", 2), null, "A")];
    const list = sharedAddresses(rows, { fleet: m.fleet!, hashOf: new Map([["203.0.113.9", "x"]]), hashed: m.hashed });
    expect(list).toHaveLength(1);
    expect(list[0].ip).toBe("203.0.113.9");
    expect(list[0].instances.map((i) => i.name)).toEqual(["A", "B"]);
    expect([list[0].requests, list[0].rejected, list[0].rule_hits, list[0].last_seen, list[0].country]).toEqual([5, 2, 3, 90, "DE"]);
    // without its address text the shared address stays in the count with an empty ip
    expect(sharedAddresses([], { fleet: m.fleet!, hashOf: new Map(), hashed: m.hashed }).map((x) => x.ip)).toEqual([""]);
  });
});

describe("hashAddresses", () => {
  it("gives the hash the instances give (HMAC-SHA256 under the salt, first 8 bytes)", async () => {
    const m = await hashAddresses("00112233445566778899aabbccddeeff", ["203.0.113.9"]);
    expect(m.get("203.0.113.9")).toBe("c109f598ecbe8b2e");
  });
});
