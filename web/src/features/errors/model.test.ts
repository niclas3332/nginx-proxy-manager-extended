import { describe, expect, it } from "vitest";
import { errorSearch, formatRate, parseErrorSearch, rawFiltersForGroup, timerMayMoveRange, type ErrorGroup } from "./model";

const group = (g: Partial<ErrorGroup>): ErrorGroup => ({
  host_id: "",
  domain: "",
  path: "",
  status: 0,
  cause: "",
  cause_name: "",
  count: 3,
  first_seen: "2026-12-17T10:00:00Z",
  last_seen: "2026-12-17T10:05:00Z",
  message: "",
  ...g,
});

describe("parseErrorSearch", () => {
  it("round-trips through errorSearch", () => {
    const f = parseErrorSearch(new URLSearchParams("?range=7d&cause=dns_failed&status=502"));
    expect(f).toEqual({ range: "7d", cause: "dns_failed", status: 502 });
    expect(errorSearch(f).toString()).toBe("range=7d&cause=dns_failed&status=502");
  });
  it("drops unknown values", () => {
    expect(parseErrorSearch(new URLSearchParams("range=5y&status=99&source=x"))).toEqual({ range: "24h" });
  });
});

describe("rawFiltersForGroup", () => {
  it("sets the fields of the group and keeps the range", () => {
    const g = group({ host_id: "h1", path: "/api", status: 502, cause: "upstream_refused" });
    expect(rawFiltersForGroup(g, { range: "7d" })).toEqual({ range: "7d", host: "h1", path: "/api", status: 502, cause: "upstream_refused" });
  });
  it("leaves out fields the group does not have", () => {
    expect(rawFiltersForGroup(group({ cause: "dns_failed" }), { range: "1h" })).toEqual({ range: "1h", cause: "dns_failed" });
  });
});

describe("timerMayMoveRange", () => {
  it("keeps the range while the Raw tab holds more than one page", () => {
    expect(timerMayMoveRange("raw", 1)).toBe(true);
    expect(timerMayMoveRange("raw", 2)).toBe(false);
    expect(timerMayMoveRange("groups", 3)).toBe(true);
  });
});

describe("formatRate", () => {
  it("formats percent", () => {
    expect(formatRate(30)).toBe("30 %");
    expect(formatRate(0.5)).toBe("0.5 %");
    expect(formatRate(0.04)).toBe("< 0.1 %");
    expect(formatRate(0)).toBe("0 %");
  });
});
