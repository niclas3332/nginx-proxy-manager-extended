import { describe, expect, test } from "vitest";
import { answeredInstances, distinctLabels, groupByFleet, instanceHint, instancesLabel, instanceTotal, sumOf } from "./fleetGroup";
import type { Tagged } from "./merge";

type Block = { id: string; ip: string; reason: string; hits: number };

const tag = (b: Block, ref: string | null, name: string): Tagged<Block> => ({ ...b, _instance: ref, _instanceName: name });
const of = [
  { ref: null, name: "ctl" },
  { ref: "b", name: "web" },
  { ref: "c", name: "mail" },
];
const rows = [
  tag({ id: "1", ip: "203.0.113.9", reason: "manual", hits: 2 }, null, "ctl"),
  tag({ id: "2", ip: "198.51.100.1", reason: "auto", hits: 1 }, null, "ctl"),
  tag({ id: "3", ip: "203.0.113.9", reason: "manual", hits: 3 }, "b", "web"),
  tag({ id: "4", ip: "203.0.113.9", reason: "manual", hits: 0 }, "c", "mail"),
  tag({ id: "5", ip: "198.51.100.1", reason: "auto", hits: 4 }, "c", "mail"),
  tag({ id: "6", ip: "198.51.100.1", reason: "manual", hits: 1 }, "b", "web"),
];
const key = (r: Block) => `${r.ip}|${r.reason}`;

describe("groupByFleet", () => {
  test("same entries of several instances become one entry in first-row order", () => {
    const g = groupByFleet(rows, key, of);
    expect(g.map((e) => [e.key, e.rows.map((r) => r.id), e.all])).toEqual([
      ["203.0.113.9|manual", ["1", "3", "4"], true],
      ["198.51.100.1|auto", ["2", "5"], false],
      ["198.51.100.1|manual", ["6"], false],
    ]);
    expect(g[0].row.id).toBe("1");
    expect(sumOf(g[0], (r) => r.hits)).toBe(5);
  });
  test("labels: All instances, N of M, or the one instance's name", () => {
    const g = groupByFleet(rows, key, of);
    expect(g.map((e) => instancesLabel(e, 3))).toEqual(["All instances", "2 of 3", "web"]);
  });
  test("per instance every row is its own entry with a unique key", () => {
    const g = groupByFleet(rows, key, of, true);
    expect(g).toHaveLength(6);
    expect(new Set(g.map((e) => e.key)).size).toBe(6);
    expect(g.every((e) => e.rows.length === 1 && !e.all)).toBe(true);
  });
  test("two equal rows of one instance go into separate entries", () => {
    const twice = [rows[0], { ...rows[0], id: "9" }, rows[2]];
    const g = groupByFleet(twice, key, of);
    expect(g.map((e) => e.rows.map((r) => r.id))).toEqual([["1", "3"], ["9"]]);
    expect(new Set(g.map((e) => e.key)).size).toBe(2);
  });
  test("one instance alone is never 'All instances'", () => {
    const one = [rows[0]];
    const g = groupByFleet(one, key, [{ ref: null, name: "ctl" }]);
    expect(g[0].all).toBe(false);
    expect(instancesLabel(g[0], 1)).toBe("ctl");
  });
  test("instances with rows count even when the list did not name them", () => {
    expect(instanceTotal(rows, [{ ref: null, name: "ctl" }])).toBe(3);
  });
});

describe("answeredInstances", () => {
  test("drops instances without an answer; no fleet = this instance", () => {
    expect(
      answeredInstances(
        [
          { ref: null, id: "local", name: "ctl", state: "online" },
          { ref: "b", id: "b", name: "web", state: "offline", error: "not_fetched" },
          { ref: "c", id: "c", name: "mail", state: "pending" },
        ],
        "ctl",
      ),
    ).toEqual([{ ref: null, name: "ctl" }]);
    expect(answeredInstances(null, "here")).toEqual([{ ref: null, name: "here" }]);
  });
});

describe("distinctLabels", () => {
  test("only colliding names get their hint", () => {
    const m = distinctLabels([
      { key: "local", name: "npme", hint: "this controller" },
      { key: "a", name: "npme", hint: "npme.example.net" },
      { key: "b", name: "web", hint: "web.example.net" },
    ]);
    expect([...m.values()]).toEqual(["npme (this controller)", "npme (npme.example.net)", "web"]);
    expect(instanceHint("https://npme.example.net:8443/", "x")).toBe("npme.example.net:8443");
    expect(instanceHint("", "0193abcd-ef")).toBe("0193abcd");
  });
});
