import { describe, expect, it } from "vitest";
import { errorParams, errorRange, errorSearch, formatRate, hostKey, hostSelection, mergeGroups, parseErrorSearch, parseHostFilter, rawFiltersForGroup, timerMayMoveRange, type ErrorGroup } from "./model";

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

describe("mergeGroups", () => {
  const tagged = (g: Partial<ErrorGroup>, ref: string | null, name: string) => ({ ...group(g), _instance: ref, _instanceName: name });
  it("keeps the same cause on same-named hosts of two instances as two rows, labelled with the instance", () => {
    const names = new Map([
      ["h1", "web"],
      ["i2:h1", "web"],
    ]);
    const rows = mergeGroups(
      [tagged({ host_id: "h1", cause: "dns_failed", count: 3 }, null, "Home"), tagged({ host_id: "h1", cause: "dns_failed", count: 7 }, "i2", "Berlin")],
      names,
      true,
    );
    expect(rows.map((r) => [r.host_label, r.count, r._instance])).toEqual([
      ["web · Berlin", 7, "i2"],
      ["web · Home", 3, null],
    ]);
  });
  it("adds no instance name with one instance and shows the ID of an unknown host", () => {
    const rows = mergeGroups([tagged({ host_id: "gone", count: 1 }, null, "Home"), tagged({ host_id: "_", count: 2 }, null, "Home")], new Map(), false);
    expect(rows.map((r) => r.host_label)).toEqual(["Default server (unknown domain) or no host", "gone"]);
  });
});

describe("host filter", () => {
  it("keys a host of this instance by its ID and another instance's host with the instance", () => {
    expect(hostKey(null, "h1")).toBe("h1");
    expect(hostKey("i2", "h1")).toBe("i2:h1");
    expect(hostKey("i2", "_")).toBe("_");
  });
  it("names the instance of the host", () => {
    expect(parseHostFilter("i2:h1")).toEqual({ instance: "i2", id: "h1" });
    expect(parseHostFilter("h1")).toEqual({ instance: null, id: "h1" });
    expect(parseHostFilter("_")).toEqual({ instance: undefined, id: "_" });
    expect(hostSelection("i2:h1")).toBe("i2");
    expect(hostSelection("h1")).toBe("local");
    expect(hostSelection(undefined)).toBeUndefined();
  });
  it("sends only the host ID to the API", () => {
    expect(errorParams({ range: "24h", host: "i2:h1" }, 0).host).toBe("h1");
  });
  it("scopes the host of a group by its instance", () => {
    expect(rawFiltersForGroup(group({ host_id: "h1" }), { range: "24h" }, "i2").host).toBe("i2:h1");
  });
});
