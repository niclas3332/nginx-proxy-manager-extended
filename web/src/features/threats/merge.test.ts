import { describe, expect, it } from "vitest";
import { mergeThreats, sharedAddresses, type ThreatAddress, type Threats } from "./merge";

const H = 3_600_000;

function threats(over: Partial<Threats> = {}): Threats {
  return {
    range: "24h",
    from: 0,
    to: 2 * H,
    step: "hour",
    source: "rollup",
    raw: true,
    requests: 100,
    kpis: { rejected: 10, rejected_share: 0.1, rejected_addresses: 3, detected_addresses: 2, watched_now: 1, detection_rate: 0.5 },
    buckets: [
      { t: 0, requests: 60, rejected: 6, rule_hits: 1 },
      { t: H, requests: 40, rejected: 4, rule_hits: 0 },
    ],
    rejections: [
      {
        class: "scanner",
        total: 7,
        points: [
          { t: 0, count: 5 },
          { t: H, count: 2 },
        ],
      },
      {
        class: "ua",
        total: 3,
        points: [
          { t: 0, count: 1 },
          { t: H, count: 2 },
        ],
      },
    ],
    detection: [{ rule: "attack_paths", addresses: 2 }],
    funnel: { detected: 2, watched: 1, blocked: 1, pushed: 1, banned: 1, came_back: 0, known_to_crowdsec_before: 0, median_first_hit_to_block_seconds: 60, repeat_offenders: 0 },
    funnel_sampled: false,
    top: { hosts: [], countries: [], asns: [], paths: [], user_agents: [], rules: [{ rule: "attack_paths", addresses: 2 }] },
    ...over,
  };
}

const tag = <T>(x: T, ref: string | null, name: string) => ({ ...x, _instance: ref, _instanceName: name });

describe("mergeThreats", () => {
  it("sums the rejections per class and bucket, the KPIs and the funnel per instance", () => {
    const b = threats({
      rejections: [
        {
          class: "scanner",
          total: 4,
          points: [
            { t: 0, count: 1 },
            { t: H, count: 3 },
          ],
        },
        { class: "crowdsec", total: 2, points: [{ t: H, count: 2 }] },
      ],
    });
    const m = mergeThreats([tag(threats(), null, "A"), tag(b, "b", "B")])!;
    expect(m.rejections.map((s) => [s.class, s.total])).toEqual([
      ["scanner", 11],
      ["crowdsec", 2],
      ["ua", 3],
    ]);
    expect(m.rejections[0].points).toEqual([
      { t: 0, count: 6 },
      { t: H, count: 5 },
    ]);
    expect(m.kpis.rejected).toBe(20);
    expect(m.kpis.rejected_share).toBe(0.1);
    expect(m.kpis.detected_addresses).toBe(4);
    expect(m.detection).toEqual([{ rule: "attack_paths", addresses: 4 }]);
    expect(m.funnel?.blocked).toBe(2);
    expect(m.funnel?.median).toBeNull();
    expect(m.funnel?.medians.map((x) => x.name)).toEqual(["A", "B"]);
    expect(m.instances.map((i) => [i.name, i.rejected, i.detected, i.blocked])).toEqual([
      ["A", 10, 2, 1],
      ["B", 10, 2, 1],
    ]);
  });
});

function addr(ip: string, rejected: number): ThreatAddress {
  return { ip, requests: rejected + 1, rejected, rule_hits: 0, first_seen: 1000, last_seen: 2000, country: "DE", asn: 64500, asn_org: "Example" };
}

describe("sharedAddresses", () => {
  it("lists an address seen on two instances once with both names and summed counts", () => {
    const list = sharedAddresses([tag(addr("203.0.113.9", 3), null, "A"), tag(addr("203.0.113.9", 4), "b", "B"), tag(addr("198.51.100.7", 9), "b", "B")]);
    expect(list).toHaveLength(1);
    expect(list[0].ip).toBe("203.0.113.9");
    expect(list[0].instances.map((i) => i.name)).toEqual(["A", "B"]);
    expect(list[0].rejected).toBe(7);
    expect(list[0].requests).toBe(9);
  });

  it("leaves out an address seen on one instance only", () => {
    expect(sharedAddresses([tag(addr("198.51.100.7", 9), "b", "B"), tag(addr("203.0.113.9", 1), null, "A")])).toEqual([]);
  });
});
