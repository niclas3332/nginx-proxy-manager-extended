import { describe, expect, it } from "vitest";
import {
  mergeAnalytics,
  mergeHistory,
  type CSAnalytics,
  type CSHistoryItem,
} from "./merge";

function analytics(
  key: string,
  over: Partial<CSAnalytics["kpis"]> = {},
): CSAnalytics {
  return {
    lapi: "http://lapi",
    lapi_key: key,
    from: 0,
    to: 3_600_000,
    step: "hour",
    kpis: {
      active_bans: 10,
      new_bans: 4,
      refused: 100,
      appsec_blocks: 2,
      captcha_solved: 1,
      captcha_failed: 1,
      ...over,
    },
    bans_over_time: [{ origin_class: "capi", points: [{ t: 0, count: 4 }] }],
    countries: [{ country: "DE", count: 6 }],
    scenarios: [{ scenario: "crowdsecurity/ssh-bf", count: 6 }],
    origins: [{ origin_class: "capi", count: 6 }],
    asns: [{ asn: 64500, org: "Example", count: 6 }],
    hosts: [{ host_id: "h1", count: 100 }],
  };
}

const tag = (a: CSAnalytics, ref: string | null, name: string) => ({
  ...a,
  _instance: ref,
  _instanceName: name,
});

describe("mergeAnalytics", () => {
  it("counts bans once for instances with the same lapi_key and sums refused", () => {
    const m = mergeAnalytics([
      tag(analytics("k1"), null, "A"),
      tag(analytics("k1"), "b", "B"),
    ])!;
    expect(m.kpis.active_bans).toBe(10);
    expect(m.kpis.new_bans).toBe(4);
    expect(m.kpis.refused).toBe(200);
    expect(m.kpis.appsec_blocks).toBe(4);
    expect(m.bansOverTime[0].points).toEqual([{ t: 0, count: 4 }]);
    expect(m.countries).toEqual([{ country: "DE", count: 6 }]);
    expect(m.hosts.map((h) => h.instanceName)).toEqual(["A", "B"]);
    expect(m.origins).toEqual([{ origin_class: "capi", count: 6 }]);
    expect(m.sharedLAPIs).toEqual([{ instances: ["A", "B"] }]);
  });
  it("adds the decisions of instances with different lapi_keys", () => {
    const m = mergeAnalytics([
      tag(analytics("k1"), null, "A"),
      tag(analytics("k2"), "b", "B"),
    ])!;
    expect(m.kpis.active_bans).toBe(20);
    expect(m.kpis.refused).toBe(200);
    expect(m.bansOverTime[0].points).toEqual([{ t: 0, count: 8 }]);
    expect(m.countries).toEqual([{ country: "DE", count: 12 }]);
    expect(m.origins).toEqual([{ origin_class: "capi", count: 12 }]);
    expect(m.sharedLAPIs).toEqual([]);
  });
  it("returns null without answers", () => {
    expect(mergeAnalytics([])).toBeNull();
  });
});

describe("mergeHistory", () => {
  const row = (lapi_key: string, decision_id: number): CSHistoryItem =>
    ({
      id: 1,
      decision_id,
      lapi_key,
      value: "203.0.113.9",
      active: true,
    }) as CSHistoryItem;
  it("lists a row of the same key and decision once with every instance", () => {
    const rows = mergeHistory([
      { ...row("k1", 7), _instance: null, _instanceName: "A" },
      { ...row("k1", 7), _instance: "b", _instanceName: "B" },
      { ...row("k2", 7), _instance: "c", _instanceName: "C" },
    ]);
    expect(rows).toHaveLength(2);
    expect(rows[0].instances.map((i) => i.name)).toEqual(["A", "B"]);
  });
});
