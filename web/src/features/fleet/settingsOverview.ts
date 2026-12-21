// Pure parts of the per-instance settings overview (FleetSettings): which values are equal on every instance, and
// which instances "Apply to all instances" writes or skips.
import type { Problem } from "../../api/client";
import type { InstanceRef } from "./context";
import type { ListInstance, Tagged } from "./merge";

/** One value of a settings card: label, display text, and whether "Apply to all instances" copies it. */
export type SettingField<B> = {
  label: string;
  text: (b: B) => string;
  /** Not instance-specific (no port, path, address or secret): copied by "Apply to all instances". */
  shared?: boolean;
};

/** One line of the overview: same = the text when every answering instance has it, else per = one entry per instance. */
export type SettingRow = { label: string; shared: boolean; same: string | null; per: { name: string; text: string }[] };

export function settingRows<B>(fields: SettingField<B>[], items: Tagged<B>[]): SettingRow[] {
  return fields.map((f) => {
    const per = items.map((x) => ({ name: x._instanceName, text: f.text(x) }));
    const same = per.length > 0 && per.every((p) => p.text === per[0].text) ? per[0].text : null;
    return { label: f.label, shared: f.shared === true, same, per };
  });
}

/** An instance "Apply to all instances" writes; skip = why it is not written. */
export type ApplyTarget = { id: string; ref: InstanceRef; name: string; skip?: string };

/**
 * Every instance but the source. Skipped: offline, another npme version (read-only from here), no right to read its
 * settings, or no answer (then its current values are unknown, so nothing is written).
 */
export function applyTargets(instances: ListInstance[], answered: Set<string>, sourceId: string): ApplyTarget[] {
  return instances
    .filter((i) => i.id !== sourceId)
    .map((i) => {
      const t = { id: i.id, ref: i.ref, name: i.name };
      if (i.state === "offline") return { ...t, skip: "offline" };
      if (i.state === "pending") return { ...t, skip: "no answer yet, try again in a moment" };
      if (i.state === "version_mismatch") return { ...t, skip: "read-only: runs another npme version" };
      if (i.error === "missing_scope" || i.error === "instance_missing_scope" || i.error === "forbidden") return { ...t, skip: "missing rights" };
      if (!answered.has(i.id)) return { ...t, skip: i.error ? `settings not readable (${i.error})` : "settings not readable" };
      return t;
    });
}

/** Result text of a failed write: a 403 is a skip for missing rights, anything else a failure. */
export function applyFailure(p: Problem): { skipped: boolean; text: string } {
  if (p.status === 403) return { skipped: true, text: `missing rights${p.detail ? ` (${p.detail})` : ""}` };
  return { skipped: false, text: p.detail || p.code || "failed" };
}

/** Display helpers of the overview values. */
export const onOff = (v: boolean | undefined) => (v ? "on" : "off");
export const listText = (v: readonly string[] | null | undefined, empty = "none") => (v && v.length > 0 ? v.join(", ") : empty);
