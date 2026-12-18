import { describe, expect, it } from "vitest";
import { errorRange, errorSearch, formatRate, parseErrorSearch, rawFiltersForGroup, timerMayMoveRange, type ErrorGroup } from "./model";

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
  it("keeps a path with a control character, encoded", () => {
    expect(parseErrorSearch(new URLSearchParams({ path: "/a\nb" })).path).toBe("/a%0Ab");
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

describe("errorRange", () => {
  const now = Date.UTC(2026, 11, 17, 10, 30, 20);
  const day = 24 * 60 * 60 * 1000;
  it("clips to the raw retention with 60 minutes of margin", () => {
    // A list with loaded pages keeps its range while the server's raw start moves on: an hour of reading still fits.
    const r = errorRange({ range: "30d" }, now, 30);
    expect(r.clipped).toBe(true);
    expect(r.from).toBe(Date.UTC(2026, 10, 17, 11, 30));
    expect(r.from - (now + 59 * 60 * 1000 - 30 * day)).toBeGreaterThan(0);
  });
  it("keeps a range that starts later", () => {
    const r = errorRange({ range: "7d" }, now, 30);
    expect(r.clipped).toBe(false);
    expect(r.to - r.from).toBe(7 * day);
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
