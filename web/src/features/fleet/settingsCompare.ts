import type { InstanceRef } from "./instance";
import type { ListInstance, Tagged } from "./merge";

/** One setting in the comparison of every instance's settings. */
export type CompareField<T> = {
  key: string;
  label: string;
  /** The value as text; equal texts count as the same value. */
  show: (s: T) => string;
  /** Belongs to one instance (addresses, secrets, paths): shown per instance, never copied by "Apply to all instances". */
  perInstance?: boolean;
};

/** A field's values: the same on every instance (value) or per instance. */
export type Compared =
  | { same: true; value: string }
  | { same: false; values: { instance: InstanceRef; name: string; value: string }[] };

/** Compares one field over the settings of every instance. No rows = the same empty value. */
export function compareField<T>(rows: Tagged<T>[], show: (s: T) => string): Compared {
  const values = rows.map((r) => ({ instance: r._instance, name: r._instanceName, value: show(r) }));
  if (values.length === 0) return { same: true, value: "" };
  if (values.every((v) => v.value === values[0].value)) return { same: true, value: values[0].value };
  return { same: false, values };
}

/** Result of "Apply to all instances" on one instance. */
export type ApplyOutcome = { instance: InstanceRef; name: string; state: "saved" | "failed" | "skipped"; detail: string };

/**
 * The instances "Apply to all instances" writes to (every row except the source) and those it skips: rows of an
 * instance that is offline or runs another version, and instances that did not answer (no row).
 */
export function applyTargets<T>(
  rows: Tagged<T>[],
  instances: ListInstance[] | null,
  source: InstanceRef,
): { targets: Tagged<T>[]; skipped: ApplyOutcome[] } {
  const readOnly = new Set((instances ?? []).filter((i) => i.state === "offline" || i.state === "version_mismatch").map((i) => i.id));
  const targets: Tagged<T>[] = [];
  const skipped: ApplyOutcome[] = [];
  const seen = new Set<string>();
  for (const r of rows) {
    const id = r._instance ?? "local";
    seen.add(id);
    if (r._instance === source) continue;
    if (readOnly.has(id)) skipped.push({ instance: r._instance, name: r._instanceName, state: "skipped", detail: "offline or another version" });
    else targets.push(r);
  }
  for (const i of instances ?? []) {
    if (!seen.has(i.id)) skipped.push({ instance: i.ref, name: i.name, state: "skipped", detail: i.error ? `no settings (${i.error})` : "no settings" });
  }
  return { targets, skipped };
}
