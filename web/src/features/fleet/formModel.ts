// Pure parts of the fleet form (useFleetForm, FleetForm.tsx): one settings form for every instance of the selection.
// A field whose value is the same on every instance shows that value; differing values show "mixed" with the value of
// each instance. A changed field is set on every instance when the user saves; untouched fields keep each instance's
// own value. Instance-specific fields (addresses, ports, secrets) are edited per instance.
import type { Problem } from "../../api/client";
import type { InstanceRef } from "./context";
import { groupNotes, instanceSetLabel, type InstanceNote } from "./notes";

/** The values of one instance in the form. id = "local" for this instance, else the instance ID. */
export type FormRow<V> = { id: string; ref: InstanceRef; name: string; values: V };

/** The edits of a fleet form. */
export type FormState<V> = {
  /** Fields set on every instance of the selection. */
  edits: Partial<V>;
  /** The text the user typed into a field whose value is parsed (numbers); shown instead of the parsed value. */
  raw: Partial<Record<keyof V, string>>;
  /** Instance-specific fields, per instance ID. */
  own: Record<string, Partial<V>>;
  /** The values of every instance when the first edit was made: "Before" and the stale check use them. */
  base: Record<string, V> | null;
  /** Instances already saved in this round (a retry after a partial failure skips them). */
  done: string[];
};

export function emptyState<V>(): FormState<V> {
  return { edits: {}, raw: {}, own: {}, base: null, done: [] };
}

/** Stable JSON: object keys sorted, so two equal values compare equal. */
function stable(v: unknown): string {
  return JSON.stringify(v, (_k, x: unknown) =>
    x && typeof x === "object" && !Array.isArray(x)
      ? Object.fromEntries(Object.entries(x as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : x,
  );
}

/** Deep equality of two field values. NaN equals NaN (an emptied number input). */
export function same(a: unknown, b: unknown): boolean {
  if (typeof a === "number" && typeof b === "number" && Number.isNaN(a) && Number.isNaN(b)) return true;
  return stable(a) === stable(b);
}

const has = (o: object, k: PropertyKey) => Object.prototype.hasOwnProperty.call(o, k);

/** The value an instance gets for a field: its own edit, the edit for all, else its stored value. */
export function effective<V, K extends keyof V>(row: FormRow<V>, s: FormState<V>, k: K): V[K] {
  const own = s.own[row.id];
  if (own && has(own, k)) return own[k] as V[K];
  if (has(s.edits, k)) return s.edits[k] as V[K];
  return row.values[k];
}

/** The values written to an instance: its current values with the changed fields (for all, then its own). */
export function nextValues<V>(current: V, s: FormState<V>, id: string): V {
  return { ...current, ...s.edits, ...(s.own[id] ?? {}) };
}

/** Whether the values of the field differ between the instances. */
export function isMixed<V>(rows: FormRow<V>[], k: keyof V): boolean {
  return rows.some((r) => !same(r.values[k], rows[0].values[k]));
}

/** Whether the form has an edit. */
export function isDirty<V>(s: FormState<V>): boolean {
  return Object.keys(s.edits).length > 0 || Object.values(s.own).some((o) => Object.keys(o).length > 0);
}

/** The number of changed fields (an instance-specific field counts once). */
export function changeCount<V>(s: FormState<V>): number {
  const keys = new Set<string>(Object.keys(s.edits));
  for (const o of Object.values(s.own)) for (const k of Object.keys(o)) keys.add(k);
  return keys.size;
}

/** Sets a field on every instance. An edit back to the value every instance has is no edit. */
export function setEdit<V, K extends keyof V>(s: FormState<V>, rows: FormRow<V>[], k: K, v: V[K], raw?: string): FormState<V> {
  const base = s.base ?? snapshot(rows);
  const edits = { ...s.edits };
  const rawNext = { ...s.raw };
  const back = rows.length > 0 && rows.every((r) => same(r.values[k], v));
  if (back) delete edits[k];
  else edits[k] = v;
  if (raw === undefined || back) delete rawNext[k];
  else rawNext[k] = raw;
  // A new edit after a partial save goes to every instance again.
  return clean({ ...s, edits, raw: rawNext, base, done: [] });
}

/** Sets an instance-specific field on one instance; back to its stored value removes the edit. */
export function setOwn<V, K extends keyof V>(s: FormState<V>, rows: FormRow<V>[], id: string, k: K, v: V[K]): FormState<V> {
  const base = s.base ?? snapshot(rows);
  const row = rows.find((r) => r.id === id);
  const own = { ...(s.own[id] ?? {}) };
  if (row && same(row.values[k], v)) delete own[k];
  else own[k] = v;
  return clean({ ...s, own: { ...s.own, [id]: own }, base, done: [] });
}

/** Removes the edit of a field (for all and per instance). */
export function undoEdit<V>(s: FormState<V>, k: keyof V): FormState<V> {
  const edits = { ...s.edits };
  const raw = { ...s.raw };
  delete edits[k];
  delete raw[k];
  const own: Record<string, Partial<V>> = {};
  for (const [id, o] of Object.entries(s.own)) {
    const c = { ...o };
    delete c[k];
    own[id] = c;
  }
  return clean({ ...s, edits, raw, own, done: [] });
}

/** Without any edit the snapshot and the saved instances are dropped (the next edit starts a new round). */
function clean<V>(s: FormState<V>): FormState<V> {
  return isDirty(s) ? s : emptyState<V>();
}

function snapshot<V>(rows: FormRow<V>[]): Record<string, V> {
  return Object.fromEntries(rows.map((r) => [r.id, r.values]));
}

/** Instances whose stored values changed since the first edit (someone else saved meanwhile). */
export function staleInstances<V>(rows: FormRow<V>[], s: FormState<V>): FormRow<V>[] {
  if (!s.base) return [];
  // A saved instance (partial save) has its new values: that is no change by someone else.
  return rows.filter((r) => !s.done.includes(r.id) && s.base?.[r.id] !== undefined && !same(r.values, s.base[r.id]));
}

/** Display text of a value: on/off, a list joined by commas ("none" when empty), "empty" for an empty text. */
export function formatValue(v: unknown): string {
  if (typeof v === "boolean") return v ? "on" : "off";
  if (v === null || v === undefined) return "–";
  if (Array.isArray(v)) return v.length === 0 ? "none" : v.map(formatValue).join(", ");
  if (typeof v === "string") return v.trim() === "" ? "empty" : v.replace(/\s*\n\s*/g, ", ");
  if (typeof v === "number") return Number.isNaN(v) ? "–" : v.toLocaleString("en-GB");
  return JSON.stringify(v);
}

export type Named<T> = { id: string; name: string; value: T };

/** Instances with equal values grouped, the value most instances have first (ties keep the order of appearance). */
function byValue<T>(items: Named<T>[]): { value: T; names: string[] }[] {
  const out: { value: T; names: string[] }[] = [];
  for (const i of items) {
    const g = out.find((x) => same(x.value, i.value));
    if (g) g.names.push(i.name);
    else out.push({ value: i.value, names: [i.name] });
  }
  return out.map((g, n) => ({ g, n })).sort((a, b) => b.g.names.length - a.g.names.length || a.n - b.n).map((x) => x.g);
}

/** "npme, vicki: 30 · Hetzner: 14" (the line under a mixed field): equal values once, the most common first. */
export function mixedText<T>(items: Named<T>[], fmt: (v: T) => string = formatValue): string {
  return byValue(items)
    .map((g) => `${g.names.join(", ")}: ${fmt(g.value)}`)
    .join(" · ");
}

/** "30 on all" when every instance had the same value (or the one instance's value), else "30 on npme, vicki · 14 on Hetzner". */
export function beforeText<T>(items: Named<T>[], fmt: (v: T) => string = formatValue): string {
  if (items.length === 0) return "–";
  if (items.length === 1) return fmt(items[0].value);
  if (items.every((i) => same(i.value, items[0].value))) return `${fmt(items[0].value)} on all`;
  return byValue(items)
    .map((g) => `${fmt(g.value)} on ${g.names.join(", ")}`)
    .join(" · ");
}

/** Result of saving one instance. skipped = not written (why); problem = the write failed. */
export type SaveOutcome = { id: string; ref: InstanceRef; name: string; ok: boolean; problem?: Problem; skipped?: string };

/** One instance to save: its ID, reference and name. */
export type SaveTarget = { id: string; ref: InstanceRef; name: string };

/**
 * Saves the edits on every target not saved yet in this round. read = the instance's current settings (asked now, so
 * a value changed elsewhere in an untouched field is kept); write = its PUT with the merged values. This instance
 * (ref null) is saved first: an instance that follows shared settings may be written through it (failed = the IDs
 * that failed before). An error of read or write is the outcome of that instance only.
 */
export async function saveEach<V, B>(
  targets: SaveTarget[],
  s: FormState<V>,
  io: {
    read: (t: SaveTarget) => Promise<B>;
    toValues: (b: B) => V;
    write: (t: SaveTarget, next: V, current: B, failed: ReadonlySet<string>) => Promise<unknown>;
    toProblem: (e: unknown) => Problem;
  },
): Promise<SaveOutcome[]> {
  const todo = targets.filter((t) => !s.done.includes(t.id));
  const failed = new Set<string>();
  const one = async (t: SaveTarget): Promise<SaveOutcome> => {
    try {
      const current = await io.read(t);
      await io.write(t, nextValues(io.toValues(current), s, t.id), current, failed);
      return { ...t, ok: true };
    } catch (e) {
      failed.add(t.id);
      return { ...t, ok: false, problem: io.toProblem(e) };
    }
  };
  const first = todo.filter((t) => t.ref === null);
  const rest = todo.filter((t) => t.ref !== null);
  const out: SaveOutcome[] = [];
  for (const t of first) out.push(await one(t));
  out.push(...(await Promise.all(rest.map(one))));
  // Keep the order of the targets.
  return targets.flatMap((t) => out.filter((o) => o.id === t.id));
}

/** The state after a save: everything saved = no edits; else the edits stay and the saved instances are marked done. */
export function afterSave<V>(s: FormState<V>, outcomes: SaveOutcome[]): FormState<V> {
  if (outcomes.every((o) => o.ok)) return emptyState<V>();
  return { ...s, done: [...s.done, ...outcomes.filter((o) => o.ok).map((o) => o.id)] };
}

/**
 * Field errors of the failed instances: one instance's message as is, several prefixed with the instance's name. The
 * same message on several instances is named once ("Hetzner, vicki: too many"; "All instances: …" when the names cover
 * every instance of the selection, total).
 */
export function failureFieldErrors(
  failures: SaveOutcome[],
  fieldsOf: (p: Problem) => Record<string, string>,
  multi: boolean,
  total = 0,
): Record<string, string> {
  const out: Record<string, InstanceNote[]> = {};
  for (const f of failures) {
    if (!f.problem) continue;
    for (const [k, m] of Object.entries(fieldsOf(f.problem))) (out[k] ??= []).push({ name: f.name, text: m });
  }
  return Object.fromEntries(
    Object.entries(out).map(([k, v]) => [k, groupNotes(v).map((g) => (multi ? `${instanceSetLabel(g.names, total)}: ${g.text}` : g.text)).join(" · ")]),
  );
}

/**
 * The body for another copy of an entry: the copy's own values with only the fields the user changed (edited differs
 * from original) taken over. Fields the user left alone keep each copy's value.
 */
export function mergeChanged<B extends object>(original: B, edited: B, copy: B): B {
  const out = { ...copy };
  for (const k of Object.keys(edited) as (keyof B)[]) {
    if (!same(edited[k], original[k])) out[k] = edited[k];
  }
  return out;
}
