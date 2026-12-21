// Fleet grouping of merged lists: entries that are the same on several instances (same address and reason, same
// channel name, type and config, …) are shown as one row with the instances that have it. Pure helpers; the hook and
// the cells are in FleetGrouping.tsx.
import type { InstanceRef } from "./context";
import type { ListInstance, Tagged } from "./merge";

/** An instance of a merged list. */
export type InstanceInfo = { ref: InstanceRef; name: string };

/**
 * One row of a fleet-grouped list. rows = the same entry on each instance that has it (in list order, at most one row
 * per instance), row = the first of them (what the row shows), instances = the instances of rows, all = every
 * instance of the list has it (and the list has more than one instance).
 */
export type FleetEntry<T> = {
  key: string;
  row: Tagged<T>;
  rows: Tagged<T>[];
  instances: InstanceInfo[];
  all: boolean;
};

const refKey = (ref: InstanceRef) => ref ?? "local";

/**
 * Groups the rows of several instances by sameKey (what makes two entries "the same"). of = the instances of the list
 * (those that answered); instances that have rows but are not in of count too. Entries keep the order of their first
 * row. A second row with the same key on the same instance (two equal objects there) goes into a further entry, so an
 * entry never holds two rows of one instance. perInstance = no grouping: every row is its own entry (to edit one
 * instance's copy).
 */
export function groupByFleet<T>(rows: readonly Tagged<T>[], sameKey: (row: Tagged<T>) => string, of: readonly InstanceInfo[], perInstance = false): FleetEntry<T>[] {
  const known = new Set(of.map((i) => refKey(i.ref)));
  for (const r of rows) known.add(refKey(r._instance));
  const total = known.size;
  if (perInstance) {
    return rows.map((r, i) => ({
      key: `${refKey(r._instance)}\u0000${sameKey(r)}\u0000${i}`,
      row: r,
      rows: [r],
      instances: [{ ref: r._instance, name: r._instanceName }],
      all: false,
    }));
  }
  const byKey = new Map<string, FleetEntry<T>[]>();
  const out: FleetEntry<T>[] = [];
  for (const r of rows) {
    const k = sameKey(r);
    let list = byKey.get(k);
    if (!list) byKey.set(k, (list = []));
    let e = list.find((x) => !x.instances.some((i) => i.ref === r._instance));
    if (!e) {
      e = { key: list.length === 0 ? k : `${k}\u0000${list.length}`, row: r, rows: [], instances: [], all: false };
      list.push(e);
      out.push(e);
    }
    e.rows.push(r);
    e.instances.push({ ref: r._instance, name: r._instanceName });
  }
  for (const e of out) e.all = total > 1 && e.instances.length === total;
  return out;
}

/** Number of instances an entry can be on: the instances of the list and those of the rows. */
export function instanceTotal<T>(rows: readonly Tagged<T>[], of: readonly InstanceInfo[]): number {
  const known = new Set(of.map((i) => refKey(i.ref)));
  for (const r of rows) known.add(refKey(r._instance));
  return known.size;
}

/** The Instance cell text of an entry: its instance's name, "All instances", or "2 of 4". */
export function instancesLabel(e: Pick<FleetEntry<unknown>, "instances" | "all">, total: number): string {
  if (e.instances.length === 1 && (total <= 1 || !e.all)) return e.instances[0].name;
  if (e.all) return "All instances";
  return `${e.instances.length} of ${total}`;
}

/**
 * The instances of a merged list that answered (ListInstance of useMergedList / useLiveFleet without an error);
 * null (not a controller) = this instance alone.
 */
export function answeredInstances(instances: readonly ListInstance[] | null, localName: string): InstanceInfo[] {
  if (instances === null) return [{ ref: null, name: localName }];
  return instances.filter((i) => !i.error && i.state !== "pending").map((i) => ({ ref: i.ref, name: i.name }));
}

/** Sum of a number over the rows of an entry (hits, requests). */
export function sumOf<T>(e: FleetEntry<T>, value: (row: Tagged<T>) => number | null | undefined): number {
  return e.rows.reduce((n, r) => n + (value(r) ?? 0), 0);
}

/** Search texts of an entry's instances (names), so "home" finds entries on the instance "home". */
export function instanceNames(e: FleetEntry<unknown>): string[] {
  return e.instances.map((i) => i.name);
}

/** Filter values of an entry's instances ("local" or the ID), for an Instance filter. */
export function instanceKeys(e: FleetEntry<unknown>): string[] {
  return e.instances.map((i) => refKey(i.ref));
}

/**
 * Display labels that tell instances apart: a name used by more than one instance gets its hint in brackets
 * ("npme (198.51.100.4)", "npme (this controller)"); unique names stay as they are. Returns label per key.
 */
export function distinctLabels(list: readonly { key: string; name: string; hint: string }[]): Map<string, string> {
  const count = new Map<string, number>();
  for (const x of list) count.set(x.name, (count.get(x.name) ?? 0) + 1);
  return new Map(list.map((x) => [x.key, (count.get(x.name) ?? 0) > 1 && x.hint ? `${x.name} (${x.hint})` : x.name]));
}

/** Hint of an instance for distinctLabels: the host of its own UI, else the start of its ID. */
export function instanceHint(uiURL: string, id: string): string {
  try {
    if (uiURL) return new URL(uiURL).host;
  } catch {
    // not a URL: fall back to the ID
  }
  return id.slice(0, 8);
}
