import { describe, expect, it, test } from "vitest";
import {
  afterSave,
  beforeText,
  emptyState,
  failureFieldErrors,
  isDirty,
  isMixed,
  mergeChanged,
  mixedText,
  nextValues,
  saveEach,
  setEdit,
  setOwn,
  staleInstances,
  undoEdit,
  type FormRow,
  type SaveTarget,
} from "./formModel";

type V = { days: number; bots: boolean; addr: string };

const rows: FormRow<V>[] = [
  { id: "local", ref: null, name: "npme", values: { days: 30, bots: true, addr: "10.0.0.1" } },
  { id: "h", ref: "h", name: "Hetzner", values: { days: 14, bots: true, addr: "10.0.0.2" } },
  { id: "v", ref: "v", name: "vicki", values: { days: 30, bots: true, addr: "10.0.0.3" } },
];
const targets: SaveTarget[] = rows.map((r) => ({ id: r.id, ref: r.ref, name: r.name }));

describe("mixed and before texts", () => {
  test("a field is mixed only when the instances differ", () => {
    expect(isMixed(rows, "days")).toBe(true);
    expect(isMixed(rows, "bots")).toBe(false);
  });
  // Owner rule 2026-12-21: equal values are named once, the most common first (was "npme: 30 · Hetzner: 14 · vicki: 30"
  // and "npme 30 · Hetzner 14 · vicki 30").
  test("mixed line groups equal values (majority first), before says 'on all' for one value", () => {
    const items = rows.map((r) => ({ id: r.id, name: r.name, value: r.values.days }));
    expect(mixedText(items)).toBe("npme, vicki: 30 · Hetzner: 14");
    expect(beforeText(items)).toBe("30 on npme, vicki · 14 on Hetzner");
    const minorityFirst = [{ id: "a", name: "a", value: 1 }, { id: "b", name: "b", value: 2 }, { id: "c", name: "c", value: 2 }];
    expect(mixedText(minorityFirst)).toBe("b, c: 2 · a: 1");
    expect(beforeText(items.map((i) => ({ ...i, value: 30 })))).toBe("30 on all");
    expect(beforeText([{ id: "x", name: "x", value: true }])).toBe("on");
  });
});

describe("edits", () => {
  test("a changed field goes to every instance, untouched mixed fields keep each instance's value", () => {
    const s = setEdit(emptyState<V>(), rows, "bots", false);
    expect(isDirty(s)).toBe(true);
    expect(nextValues(rows[1].values, s, "h")).toEqual({ days: 14, bots: false, addr: "10.0.0.2" });
    expect(nextValues(rows[0].values, s, "local")).toEqual({ days: 30, bots: false, addr: "10.0.0.1" });
    // The snapshot of the first edit is the "Before".
    expect(s.base?.h.days).toBe(14);
  });
  test("an edit back to the value every instance has is no edit; undo drops the edit", () => {
    const s = setEdit(setEdit(emptyState<V>(), rows, "bots", false), rows, "bots", true);
    expect(isDirty(s)).toBe(false);
    const d = setEdit(emptyState<V>(), rows, "days", 7, "7");
    expect(d.raw.days).toBe("7");
    expect(isDirty(undoEdit(d, "days"))).toBe(false);
  });
  test("an instance-specific field is written to its instance only", () => {
    const s = setOwn(emptyState<V>(), rows, "h", "addr", "192.0.2.1");
    expect(nextValues(rows[1].values, s, "h").addr).toBe("192.0.2.1");
    expect(nextValues(rows[2].values, s, "v").addr).toBe("10.0.0.3");
    // Back to its stored value: no edit.
    expect(isDirty(setOwn(s, rows, "h", "addr", "10.0.0.2"))).toBe(false);
  });
  test("an instance whose stored values changed since the first edit is stale", () => {
    const s = setEdit(emptyState<V>(), rows, "bots", false);
    const later = rows.map((r) => (r.id === "v" ? { ...r, values: { ...r.values, days: 60 } } : r));
    expect(staleInstances(later, s).map((r) => r.name)).toEqual(["vicki"]);
    expect(staleInstances(later, { ...s, done: ["v"] })).toEqual([]);
  });
});

describe("saveEach", () => {
  const io = (fail: Set<string>, writes: { id: string; next: V }[], order: string[]) => ({
    read: async (t: SaveTarget) => {
      // The instance's current values, which changed in an untouched field since the form loaded.
      const r = rows.find((x) => x.id === t.id)!;
      return { ...r.values, addr: `${r.values.addr}-now` };
    },
    toValues: (b: V) => b,
    write: async (t: SaveTarget, next: V) => {
      order.push(t.id);
      if (fail.has(t.id)) throw new Error(`down ${t.id}`);
      writes.push({ id: t.id, next });
    },
    toProblem: (e: unknown) => ({ status: 502, code: "x", detail: (e as Error).message }),
  });

  test("writes only the changed fields on the current values of each instance, this instance first", async () => {
    const writes: { id: string; next: V }[] = [];
    const order: string[] = [];
    const s = setEdit(emptyState<V>(), rows, "bots", false);
    const out = await saveEach(targets, s, io(new Set(), writes, order));
    expect(out.every((o) => o.ok)).toBe(true);
    expect(order[0]).toBe("local");
    expect(writes.find((w) => w.id === "h")?.next).toEqual({ days: 14, bots: false, addr: "10.0.0.2-now" });
    expect(isDirty(afterSave(s, out))).toBe(false);
  });

  test("a partial failure keeps the edits, marks the saved instances, and a retry writes only the failed ones", async () => {
    const writes: { id: string; next: V }[] = [];
    const order: string[] = [];
    const s = setEdit(emptyState<V>(), rows, "days", 7);
    const out = await saveEach(targets, s, io(new Set(["v"]), writes, order));
    expect(out.map((o) => [o.id, o.ok])).toEqual([
      ["local", true],
      ["h", true],
      ["v", false],
    ]);
    expect(out[2].problem?.detail).toBe("down v");
    const next = afterSave(s, out);
    expect(isDirty(next)).toBe(true);
    expect(next.done).toEqual(["local", "h"]);
    const again: string[] = [];
    const retry = await saveEach(targets, next, io(new Set(), [], again));
    expect(again).toEqual(["v"]);
    expect(retry.every((o) => o.ok)).toBe(true);
  });

  test("a new edit after a partial save goes to every instance again", () => {
    const s = { ...setEdit(emptyState<V>(), rows, "days", 7), done: ["local"] };
    expect(setEdit(s, rows, "bots", false).done).toEqual([]);
  });

  test("field errors of several failed instances name the instance", () => {
    const failures = [
      { id: "h", ref: "h", name: "Hetzner", ok: false, problem: { status: 422, code: "invalid_input", detail: "days: too many" } },
      { id: "v", ref: "v", name: "vicki", ok: false, problem: { status: 422, code: "invalid_input", detail: "days: too many" } },
    ];
    const fields = (p: { detail?: string }): Record<string, string> => (p.detail?.startsWith("days: ") ? { days: p.detail.slice(6) } : {});
    // Owner rule 2026-12-21: the same message on several instances is named once (was "Hetzner: too many · vicki: too many").
    expect(failureFieldErrors(failures, fields, true)).toEqual({ days: "Hetzner, vicki: too many" });
    expect(failureFieldErrors(failures, fields, true, 2)).toEqual({ days: "All instances: too many" });
    const other = { ...failures[1], problem: { ...failures[1].problem, detail: "days: too few" } };
    expect(failureFieldErrors([failures[0], other], fields, true, 3)).toEqual({ days: "Hetzner: too many · vicki: too few" });
    expect(failureFieldErrors(failures.slice(0, 1), fields, false)).toEqual({ days: "too many" });
  });
});

describe("mergeChanged", () => {
  it("takes over only the changed fields onto another copy", () => {
    const original = { name: "cf", cidrs: ["1.1.1.0/24"], auto_update: true };
    const edited = { name: "Cloudflare", cidrs: ["1.1.1.0/24"], auto_update: true };
    const copy = { name: "cf", cidrs: ["1.1.1.0/24"], auto_update: false };
    expect(mergeChanged(original, edited, copy)).toEqual({ name: "Cloudflare", cidrs: ["1.1.1.0/24"], auto_update: false });
  });
});
