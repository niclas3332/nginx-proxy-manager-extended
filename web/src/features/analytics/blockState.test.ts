import { describe, expect, it } from "vitest";
import { blockIndex, lookupBody, MAX_LOOKUP } from "./blockState";

describe("block-state lookup", () => {
  it("asks at most 500 distinct addresses, de-duplicated, empty and invalid ones skipped", () => {
    const rows = [
      { ip: "203.0.113.9" },
      { ip: "203.0.113.9" },
      { ip: "" },
      { ip: "not an ip" },
      { ip: "203.0.113.0/24" }, // a truncated address is not an address
      { ip: "2001:db8::1", user_agent: "zgrab/0.x" },
      { user_agent: "zgrab/0.x" },
      { user_agent: "x".repeat(1025) },
    ];
    expect(lookupBody(rows)).toEqual({ ips: ["2001:db8::1", "203.0.113.9"], user_agents: ["zgrab/0.x"] });
    const many = Array.from({ length: 700 }, (_, i) => ({ ip: `10.0.${Math.floor(i / 250)}.${i % 250}` }));
    const body = lookupBody([...many, ...many]);
    expect(body.ips).toHaveLength(MAX_LOOKUP);
    expect(new Set(body.ips).size).toBe(MAX_LOOKUP);
  });

  it("under All each row reads the answer of its own instance", () => {
    const idx = blockIndex([
      { ref: null, body: { ips: [{ ip: "203.0.113.9", state: "none" }], user_agents: [] } },
      {
        ref: "b",
        body: {
          ips: [{ ip: "203.0.113.9", state: "blocked", sources: [{ kind: "scanner", reason: "rule:attack_paths", id: "1", until: 0, ended_at: 0 }] }],
          user_agents: [{ ua: "zgrab/0.x", pattern: "zgrab", ban: false, builtin: true }],
        },
      },
    ]);
    expect(idx.ip({ ip: "203.0.113.9", _instance: null })?.state).toBe("none");
    expect(idx.ip({ ip: "203.0.113.9", _instance: "b" })?.state).toBe("blocked");
    expect(idx.ip({ ip: "203.0.113.9", _instance: "c" })).toBeUndefined();
    // A row without an instance (a summed top list) takes the strongest answer.
    expect(idx.ip({ ip: "203.0.113.9" })?.state).toBe("blocked");
    expect(idx.ua({ user_agent: "zgrab/0.x", _instance: null })).toBeUndefined();
    expect(idx.ua({ user_agent: "zgrab/0.x", _instance: "b" })?.pattern).toBe("zgrab");
  });
});
