import { describe, expect, test } from "vitest";
import { applyTable, compareValues, emptyTableState, filterOptions, groupRows, matchesQuery, nextSort, readTableState, sortRows, writeTableState, type FilterDef } from "./dataTable";

type Row = { name: string; hits: number | null; tags: string[]; kind: string };

const rows: Row[] = [
  { name: "host10", hits: 5, tags: ["a"], kind: "proxy" },
  { name: "host2", hits: null, tags: ["a", "b"], kind: "site" },
  { name: "Alpha", hits: 12, tags: [], kind: "proxy" },
];

describe("sort", () => {
  test("texts sort naturally and case-insensitively", () => {
    expect(sortRows(rows, { key: "name", dir: "asc" }, { name: (r) => r.name }).map((r) => r.name)).toEqual(["Alpha", "host2", "host10"]);
  });
  test("empty values stay last in both directions", () => {
    const sorts = { hits: (r: Row) => r.hits };
    expect(sortRows(rows, { key: "hits", dir: "asc" }, sorts).map((r) => r.hits)).toEqual([5, 12, null]);
    expect(sortRows(rows, { key: "hits", dir: "desc" }, sorts).map((r) => r.hits)).toEqual([12, 5, null]);
  });
  test("a click starts in the column's first direction and flips on the same column", () => {
    const sorts = { name: (r: Row) => r.name, hits: { value: (r: Row) => r.hits, desc: true } };
    expect(nextSort(null, "hits", sorts)).toEqual({ key: "hits", dir: "desc" });
    expect(nextSort({ key: "hits", dir: "desc" }, "hits", sorts)).toEqual({ key: "hits", dir: "asc" });
    expect(nextSort({ key: "hits", dir: "desc" }, "name", sorts)).toEqual({ key: "name", dir: "asc" });
    expect(nextSort(null, "unknown", sorts)).toBeNull();
  });
  test("compareValues orders numbers, dates and booleans", () => {
    expect(compareValues(2, 10)).toBeLessThan(0);
    expect(compareValues(new Date(5), new Date(1))).toBeGreaterThan(0);
    expect(compareValues(false, true)).toBeLessThan(0);
    expect(compareValues("", "a")).toBeGreaterThan(0);
  });
});

describe("search", () => {
  test("every word must be in some field", () => {
    expect(matchesQuery(["203.0.113.9", "Rule: scanner"], "113 scan")).toBe(true);
    expect(matchesQuery(["203.0.113.9", "Rule: scanner"], "113 honeypot")).toBe(false);
    expect(matchesQuery([null, ["x", null], 42], "42")).toBe(true);
    expect(matchesQuery([], "  ")).toBe(true);
  });
});

describe("filters", () => {
  const kind: FilterDef<Row> = { key: "kind", label: "Kind", value: (r) => r.kind };
  const tag: FilterDef<Row> = { key: "tag", label: "Tag", value: (r) => r.tags, kind: "chips" };
  test("a row matches when one of its values is chosen; counts ignore the filter itself", () => {
    const out = applyTable(rows, { filters: [kind, tag] }, { ...emptyTableState, filters: { tag: ["b"] } });
    expect(out.rows.map((r) => r.name)).toEqual(["host2"]);
    // Kind counts follow the tag filter; tag counts do not follow themselves.
    expect(out.options.kind).toEqual([{ value: "site", label: "site", count: 1 }]);
    expect(out.options.tag.map((o) => [o.value, o.count])).toEqual([
      ["a", 2],
      ["b", 1],
    ]);
  });
  test("fixed options keep their order and a chosen value without rows stays listed", () => {
    const fixed: FilterDef<Row> = { ...kind, options: [{ value: "site", label: "Site" }, { value: "proxy", label: "Proxy" }] };
    expect(filterOptions(rows, fixed, [fixed], {}).map((o) => [o.label, o.count])).toEqual([
      ["Site", 1],
      ["Proxy", 2],
    ]);
    expect(filterOptions(rows, kind, [kind], { kind: ["dead"] }).map((o) => o.value)).toEqual(["dead", "proxy", "site"]);
  });
  test("search, filter and sort together", () => {
    const out = applyTable(
      rows,
      { search: (r) => [r.name], filters: [kind], sorts: { hits: (r) => r.hits } },
      { query: "host", filters: { kind: ["proxy"] }, sort: { key: "hits", dir: "desc" }, group: null },
    );
    expect(out.rows.map((r) => r.name)).toEqual(["host10"]);
    expect(out.groups).toBeNull();
  });
});

describe("groups", () => {
  test("groups are sorted by name with the last names at the end; rows keep their order", () => {
    const g = groupRows(rows, { key: "kind", label: "Group by kind", value: (r) => (r.kind === "site" ? "Other" : r.kind), last: ["Other"] });
    expect(g.map((x) => [x.name, x.items.map((r) => r.name)])).toEqual([
      ["proxy", ["host10", "Alpha"]],
      ["Other", ["host2"]],
    ]);
  });
  test("applyTable groups the sorted rows of the chosen grouping", () => {
    const out = applyTable(
      rows,
      { sorts: { name: (r) => r.name }, groups: [{ key: "kind", label: "Group by kind", value: (r) => ({ key: r.kind, name: r.kind.toUpperCase() }) }] },
      { ...emptyTableState, sort: { key: "name", dir: "asc" }, group: "kind" },
    );
    expect(out.groups?.map((x) => [x.key, x.name, x.items.map((r) => r.name)])).toEqual([
      ["proxy", "PROXY", ["Alpha", "host10"]],
      ["site", "SITE", ["host2"]],
    ]);
  });
});

describe("URL state", () => {
  const start = { ...emptyTableState, sort: { key: "created", dir: "desc" as const } };
  test("a start state adds nothing; other parameters stay", () => {
    const p = writeTableState(new URLSearchParams("instance=b"), "", start, start);
    expect(p.toString()).toBe("instance=b");
  });
  test("round trip of search, filters, sort and grouping", () => {
    const state = { query: "203.0", filters: { source: ["fleet", "manual"], reason: [] }, sort: { key: "hits", dir: "asc" as const }, group: "reason" };
    const p = writeTableState(new URLSearchParams("instance=b&b.q=x"), "b.", state, start);
    expect(p.get("instance")).toBe("b");
    expect(p.getAll("b.f.source")).toEqual(["fleet", "manual"]);
    const back = readTableState(p, "b.", start);
    expect(back).toEqual({ ...state, filters: { source: ["fleet", "manual"] } });
  });
  test("start filters (deep links) stay until changed; clearing them is kept", () => {
    const linked = { ...start, filters: { kind: ["proxy"] } };
    expect(readTableState(new URLSearchParams(), "", linked).filters).toEqual({ kind: ["proxy"] });
    const p = writeTableState(new URLSearchParams(), "", { ...linked, filters: { kind: [] } }, linked);
    expect(p.toString()).toBe("f.kind=");
    expect(readTableState(p, "", linked).filters).toEqual({ kind: [] });
  });
  test("no sort and no grouping are kept when the start state has them", () => {
    const withGroup = { ...start, group: "state" };
    const p = writeTableState(new URLSearchParams(), "", { ...withGroup, sort: null, group: null }, withGroup);
    expect(p.get("sort")).toBe("none");
    expect(p.get("group")).toBe("none");
    expect(readTableState(p, "", withGroup)).toMatchObject({ sort: null, group: null });
  });
});
