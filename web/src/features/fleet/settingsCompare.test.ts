import { describe, expect, test } from "vitest";
import { applyTargets, compareField } from "./settingsCompare";

const rows = [
  { _instance: null, _instanceName: "here", keep: 7 },
  { _instance: "b", _instanceName: "b1", keep: 7 },
  { _instance: "c", _instanceName: "c1", keep: 14 },
];

describe("compareField", () => {
  test("one value when every instance has it", () => {
    expect(compareField(rows.slice(0, 2), (s) => String(s.keep))).toEqual({ same: true, value: "7" });
  });
  test("per instance when the values differ", () => {
    const c = compareField(rows, (s) => String(s.keep));
    expect(c.same).toBe(false);
    if (!c.same) expect(c.values.map((v) => [v.name, v.value])).toEqual([["here", "7"], ["b1", "7"], ["c1", "14"]]);
  });
});

describe("applyTargets", () => {
  test("skips the source, offline instances and instances without settings", () => {
    const { targets, skipped } = applyTargets(rows, [
      { ref: null, id: "local", name: "here", state: "online" },
      { ref: "b", id: "b", name: "b1", state: "online" },
      { ref: "c", id: "c", name: "c1", state: "offline" },
      { ref: "d", id: "d", name: "d1", state: "online", error: "instance_missing_scope" },
    ], "b");
    expect(targets.map((t) => t._instanceName)).toEqual(["here"]);
    expect(skipped.map((s) => [s.name, s.state])).toEqual([["c1", "skipped"], ["d1", "skipped"]]);
  });
});
