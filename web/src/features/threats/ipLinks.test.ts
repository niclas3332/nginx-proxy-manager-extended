import { describe, expect, it } from "vitest";
import { DAY_MS } from "../analytics/state";
import { ipLinks, rangeSince } from "./ipLinks";

const now = Date.UTC(2026, 11, 21, 12, 0);

describe("rangeSince", () => {
  it("picks the smallest range that reaches back to the start, else a custom range", () => {
    expect(rangeSince(undefined, now)).toEqual({ range: "7d" });
    expect(rangeSince(now - 3_600_000, now)).toEqual({ range: "24h" });
    expect(rangeSince(now - 2 * DAY_MS, now)).toEqual({ range: "7d" });
    expect(rangeSince(now - 20 * DAY_MS, now)).toEqual({ range: "30d" });
    expect(rangeSince(now - 200 * DAY_MS, now)).toMatchObject({ range: "custom", to: now });
  });
});

describe("ipLinks", () => {
  it("filters every view to the address and keeps traffic on All by default", () => {
    const l = ipLinks("203.0.113.9", { since: now - 2 * DAY_MS }, now);
    expect(l.profile).toBe("/threats/address/203.0.113.9");
    expect(l.requests).toContain("/analytics/requests?range=7d&filter=");
    expect(l.requests).toContain("203.0.113.9");
    expect(l.requests).not.toContain("instance=");
    expect(l.live.startsWith("/analytics/live?filter=")).toBe(true);
    expect(l.blocked).toBe("/blocked-ips?ip=203.0.113.9&q=203.0.113.9");
    expect(l.crowdsec).toBe("/crowdsec?q=203.0.113.9");
  });

  it("names the instance of the traffic only when the caller gives it", () => {
    const l = ipLinks("2001:db8::1", { traffic: "abc" }, now);
    expect(l.requests).toContain("instance=abc");
    expect(l.live).toContain("instance=abc");
    expect(l.blocked).not.toContain("instance=");
  });
});
