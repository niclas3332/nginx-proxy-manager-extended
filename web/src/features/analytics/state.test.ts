import { describe, expect, it } from "vitest";
import { apiParams, excludeValue, filterSelection, parseScopedId, DEFAULT_STATE, parseState, resolveRange, toSearch, toggleIs, withCond, withoutCond, type AnalyticsState } from "./state";

const parse = (q: string) => parseState(new URLSearchParams(q));

describe("analytics URL state", () => {
  it("empty params give the defaults", () => {
    expect(parse("")).toEqual(DEFAULT_STATE);
  });

  it("bad values fall back to the defaults of those parts", () => {
    const s = parse("range=abc&from=NaN&status_class=9&bots=x&foo=1&domain=example.com");
    expect(s).toEqual({ ...DEFAULT_STATE, conds: [{ field: "domain", op: "is", values: ["example.com"] }] });
  });

  it("invalid IP filters are dropped, valid ones kept", () => {
    for (const ip of ["1:2", ":::", "1::2::3", "999.1.1.1", "203.0.113.0/33", "2001:db8::/129", "10.0.0.1/24", "2001:db8::1/64"]) {
      expect(parse(`ip=${encodeURIComponent(ip)}`).conds).toEqual([]);
    }
    for (const ip of ["203.0.113.5", "203.0.113.0/24", "2001:db8::1", "2001:db8::/48", "::", "10.0.0.0/24", "2001:db8::/64", "::ffff:10.0.0.0/120"]) {
      expect(parse(`ip=${encodeURIComponent(ip)}`).conds[0]?.values).toEqual([ip]);
    }
  });

  it("a custom range with from >= to becomes 24h", () => {
    expect(parse("range=custom&from=2000&to=1000").range).toBe("24h");
    expect(parse("range=custom&from=1000&to=1000")).toEqual(DEFAULT_STATE);
  });

  it("toSearch and parseState round trip a full state", () => {
    const full: AnalyticsState = {
      range: "custom",
      from: 1_765_800_000_000,
      to: 1_765_900_000_000,
      compare: true,
      bots: "only",
      group: "status_class",
      metric: "avg_response_ms",
      filters: { host: "0190a1b2-0000-7000-8000-000000000001" },
      conds: [
        { field: "domain", op: "is", values: ["example.com"] },
        { field: "country", op: "not", values: ["DE", "FR"] },
        { field: "status", op: "between", values: ["400", "499"] },
        { field: "path", op: "prefix", values: ["/a b?", "/x,y\\z"] },
        { field: "ip", op: "is", values: ["203.0.113.0/24"] },
      ],
      traffic: "all",
    };
    expect(parseState(toSearch(full))).toEqual(full);
  });

  it("relative ranges end on a whole minute", () => {
    const now = 1_765_929_612_345;
    const r = resolveRange({ ...DEFAULT_STATE, range: "24h" }, now);
    expect(r.to % 60_000).toBe(0);
    expect(r.to).toBeGreaterThan(now); // the current minute is included
    expect(r.to - r.from).toBe(86_400_000);
  });

  it("withCond then withoutCond returns the original", () => {
    const s = parse("range=7d&domain=example.com");
    expect(withoutCond(withCond(s, { field: "path", op: "is", values: ["/x"] }), 1)).toEqual(s);
  });

  it("apiParams never contains empty values", () => {
    const s: AnalyticsState = { ...DEFAULT_STATE, filters: { host: "" }, conds: [{ field: "path", op: "is", values: ["/x"] }] };
    const p = apiParams(s, 1_765_929_612_345);
    expect(Object.values(p).every((v) => v !== "")).toBe(true);
    expect(p.filter).toEqual(["path:is:/x"]);
    expect("host" in p).toBe(false);
    expect("traffic" in p).toBe(false);
  });

  it("a legacy filter and filter= of the same field both apply", () => {
    const s = parse(`path=/x&filter=${encodeURIComponent("path:prefix:/api")}`);
    expect(s.conds.map((c) => c.op)).toEqual(["is", "prefix"]);
    expect(apiParams(s, 0).filter).toEqual(["path:is:/x", "path:prefix:/api"]);
  });

  it("a table click replaces the is condition of its field; exclude extends the not condition", () => {
    let s = toggleIs(DEFAULT_STATE, "country", "DE");
    s = toggleIs(s, "country", "FR");
    expect(s.conds).toEqual([{ field: "country", op: "is", values: ["FR"] }]);
    expect(toggleIs(s, "country", "FR").conds).toEqual([]);
    s = excludeValue(excludeValue(s, "path", "/a"), "path", "/b");
    expect(s.conds[1]).toEqual({ field: "path", op: "not", values: ["/a", "/b"] });
    expect(excludeValue(s, "country", "FR").conds).toEqual([s.conds[1], { field: "country", op: "not", values: ["FR"] }]);
  });
});

describe("scoped host filter", () => {
  it("parseScopedId splits the instance from the ID", () => {
    expect(parseScopedId("inst-1:host-9")).toEqual({ instance: "inst-1", id: "host-9" });
    expect(parseScopedId("local:host-9")).toEqual({ instance: null, id: "host-9" });
    expect(parseScopedId("host-9")).toEqual({ instance: null, id: "host-9" });
    expect(parseScopedId("_")).toEqual({ instance: null, id: "_" });
  });

  it("the API gets the plain host ID, the filter names the instance", () => {
    const s = { ...DEFAULT_STATE, filters: { host: "inst-1:host-9" } };
    expect(apiParams(s, 0).host).toBe("host-9");
    expect(filterSelection(s.filters)).toBe("inst-1");
    expect(filterSelection({ host: "local:host-9" })).toBe("local");
    expect(filterSelection({ host: "_" })).toBeUndefined();
    expect(filterSelection({})).toBeUndefined();
  });
});
