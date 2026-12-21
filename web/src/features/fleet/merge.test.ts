import { describe, expect, test } from "vitest";
import { dedupeDomains, mergeTagged, nextCursors, pageSources, rowKey, sumErrorSeries, sumSeries, sumSummary, sumTop, sumValues, visibleMerged } from "./merge";

describe("visibleMerged", () => {
  test("holds items older than a source that has more", () => {
    const out = visibleMerged(
      [
        { ref: null, items: [{ t: 9 }, { t: 5 }], hasMore: true },
        { ref: "b", items: [{ t: 8 }, { t: 2 }], hasMore: false },
      ],
      (x) => x.t,
    );
    expect(out.map((x) => x.t)).toEqual([9, 8, 5]);
    expect(out.map((x) => x._instance)).toEqual([null, "b", null]);
  });
  test("shows everything when no source has more", () => {
    const out = visibleMerged(
      [
        { ref: null, name: "here", items: [{ t: 3 }], hasMore: false },
        { ref: "b", name: "b1", items: [{ t: 4 }, { t: 1 }], hasMore: false },
      ],
      (x) => x.t,
    );
    expect(out.map((x) => [x.t, x._instanceName])).toEqual([
      [4, "b1"],
      [3, "here"],
      [1, "b1"],
    ]);
  });
});

describe("sums", () => {
  test("sumSummary weights error rate and response time by requests", () => {
    const s = sumSummary([
      { requests: 100, error_rate: 0.1, avg_response_ms: 10, visitors: 5, bytes_in: 1, bytes_out: 2 },
      { requests: 300, error_rate: 0, avg_response_ms: 30, visitors: null, bytes_in: 1, bytes_out: 2 },
    ] as never);
    expect([s.requests, s.error_rate, s.avg_response_ms, s.visitors]).toEqual([400, 0.025, 25, null]);
    expect([s.bytes_in, s.bytes_out]).toEqual([2, 4]);
  });
  test("sumSummary adds visitors when every instance knows them", () => {
    const s = sumSummary([
      { requests: 0, error_rate: 0, avg_response_ms: 0, visitors: 5, bytes_in: 0, bytes_out: 0, from: 10, to: 20 },
      { requests: 0, error_rate: 0, avg_response_ms: 0, visitors: 7, bytes_in: 0, bytes_out: 0, from: 5, to: 30 },
    ]);
    expect([s.visitors, s.error_rate, s.avg_response_ms, s.from, s.to]).toEqual([12, 0, 0, 5, 30]);
  });
  test("sumTop adds up per key", () => {
    const out = sumTop([
      [{ key: "a", label: "A", requests: 3, visitors: 1, avg_response_ms: 10 }],
      [
        { key: "a", label: "A", requests: 2, visitors: 2, avg_response_ms: 20 },
        { key: "b", label: "B", requests: 1, visitors: null, avg_response_ms: null },
      ],
    ]);
    expect(out.map((x) => [x.key, x.requests, x.visitors, x.avg_response_ms])).toEqual([
      ["a", 5, 3, 14],
      ["b", 1, null, null],
    ]);
  });
  test("sumSeries adds points of the same series and time; host keys get the instance", () => {
    const point = (t: number, requests: number, avg: number) => ({
      t,
      requests,
      timed_requests: requests,
      avg_response_ms: avg,
      bytes_out: 1,
      errors: 0,
    });
    const body = (group_by: string, series: { key: string; points: ReturnType<typeof point>[] }[]) => ({
      from: 0,
      to: 120,
      step: "minute",
      group_by,
      series,
    });
    const all = sumSeries([
      { ref: null, name: "here", body: body("none", [{ key: "all", points: [point(0, 1, 10), point(60, 2, 10)] }]) },
      { ref: "b", name: "b1", body: body("none", [{ key: "all", points: [point(60, 2, 30)] }]) },
    ]);
    expect(all.series?.map((s) => s.key)).toEqual(["all"]);
    expect(all.series?.[0].points?.map((p) => [p.t, p.requests, p.avg_response_ms, p.bytes_out])).toEqual([
      [0, 1, 10, 1],
      [60, 4, 20, 2],
    ]);
    const hosts = sumSeries([
      { ref: null, name: "here", body: body("host", [{ key: "h1", points: [point(0, 1, 10)] }]) },
      { ref: "b", name: "b1", body: body("host", [{ key: "h1", points: [point(0, 5, 10)] }, { key: "other", points: [point(0, 1, 1)] }]) },
    ]);
    expect(hosts.series?.map((s) => s.key)).toEqual(["b:h1", "local:h1", "other"]);
  });
  test("sumErrorSeries adds counts per cause and time", () => {
    const out = sumErrorSeries([
      { step: "minute", series: [{ cause: "timeout", cause_name: "Timeout", points: [{ t: 0, count: 2 }] }] },
      { step: "minute", series: [{ cause: "timeout", cause_name: "Timeout", points: [{ t: 0, count: 1 }, { t: 60, count: 4 }] }] },
    ]);
    expect(out.series?.map((s) => [s.cause, s.points?.map((p) => [p.t, p.count])])).toEqual([
      ["timeout", [
        [0, 3],
        [60, 4],
      ]],
    ]);
  });
});

describe("mergeTagged", () => {
  test("keeps duplicates of two instances", () => {
    const out = mergeTagged([
      { ref: null, name: "here", items: [{ id: "x" }] },
      { ref: "b", name: "b1", items: [{ id: "x" }] },
    ]);
    expect(out.length).toBe(2);
    expect(out.map(rowKey)).toEqual(["local:x", "b:x"]);
    expect(out.map((x) => x._instanceName)).toEqual(["here", "b1"]);
  });
});

describe("paging", () => {
  const entry = (id: string, ts: number[], next: string, ok = true) => ({
    id,
    name: id,
    state: "online" as const,
    ok,
    items: ts.map((t) => ({ t })),
    next,
  });
  test("asks only the instances whose rows are all shown", () => {
    const sources = pageSources([[entry("local", [9, 5], "c1"), entry("b", [8, 7], "c2"), entry("c", [6], "")]]);
    expect(nextCursors(sources, (x) => x.t)).toEqual({ b: "c2" });
    expect(visibleMerged(sources, (x) => x.t).map((x) => x.t)).toEqual([9, 8, 7]);
  });
  test("joins pages and keeps the cursor of an instance that failed", () => {
    const sources = pageSources([
      [entry("local", [9], "c1"), entry("b", [8], "c2")],
      [entry("local", [], "", false), entry("b", [4], "")],
    ]);
    expect(sources.map((s) => [s.id, s.ref, s.items.map((x) => x.t), s.hasMore, s.cursor])).toEqual([
      ["local", null, [9], true, "c1"],
      ["b", "b", [8, 4], false, ""],
    ]);
    expect(nextCursors(sources, (x) => x.t)).toEqual({ local: "c1" });
    expect(nextCursors(pageSources([[entry("b", [1], "")]]), (x) => x.t)).toBeUndefined();
  });
});

describe("sumValues", () => {
  test("sums requests per key over the instances, most first", () => {
    const out = sumValues([
      [
        { key: "/a", label: "/a", requests: 3 },
        { key: "/b", label: "/b", requests: 2 },
      ],
      null,
      [
        { key: "/b", label: "/b", requests: 5 },
        { key: "/c", label: "/c", requests: 1 },
      ],
    ]);
    expect(out).toEqual([
      { key: "/b", label: "/b", requests: 7 },
      { key: "/a", label: "/a", requests: 3 },
      { key: "/c", label: "/c", requests: 1 },
    ]);
  });
});

describe("dedupeDomains", () => {
  const item = (domain: string, expires_at: string, ref: string | null, name: string) => ({
    domain,
    expires_at,
    days_left: 10,
    state: "ok" as const,
    hosts: [{ id: "h", domains: [domain] }],
    _instance: ref,
    _instanceName: name,
  });
  test("one entry per domain with every instance, the earliest expiry wins", () => {
    const out = dedupeDomains([
      item("example.com", "2027-03-01T00:00:00Z", null, "here"),
      item("other.org", "2027-01-01T00:00:00Z", null, "here"),
      item("Example.com", "2027-02-01T00:00:00Z", "b", "b1"),
    ]);
    expect(out.map((d) => d.domain.toLowerCase())).toEqual(["other.org", "example.com"]);
    const ex = out[1];
    expect(ex.instances.map((i) => i.name)).toEqual(["here", "b1"]);
    expect(ex.expires_at).toBe("2027-02-01T00:00:00Z");
    expect(ex._instance).toBe("b");
  });
});
