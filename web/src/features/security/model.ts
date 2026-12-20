import type { InstanceRef } from "../fleet/context";

// Pure helpers of the Security page: severity order and tones, fix hints, safe links and the ?target= parameter.

export type Severity = "critical" | "high" | "medium" | "low" | "unknown";

export const severities: Severity[] = ["critical", "high", "medium", "low", "unknown"];

/** Sort rank of a severity; unknown counts like medium. */
export function severityRank(s: Severity): number {
  switch (s) {
    case "critical":
      return 4;
    case "high":
      return 3;
    case "medium":
    case "unknown":
      return 2;
    case "low":
      return 1;
  }
}

/** The worst severity with a count above zero; null when there is none. */
export function highestSeverity(counts: Partial<Record<Severity, number>>): Severity | null {
  let best: Severity | null = null;
  for (const s of severities) {
    if ((counts[s] ?? 0) > 0 && (best === null || severityRank(s) > severityRank(best))) best = s;
  }
  return best;
}

/** How a severity is shown: critical and high are bad, medium and unknown warn, low is muted. */
export function severityTone(s: Severity): "bad" | "warn" | "muted" {
  switch (s) {
    case "critical":
    case "high":
      return "bad";
    case "medium":
    case "unknown":
      return "warn";
    case "low":
      return "muted";
  }
}

/** Sum of all counts. */
export function totalCount(counts: Partial<Record<Severity, number>>): number {
  return severities.reduce((n, s) => n + (counts[s] ?? 0), 0);
}

/** A severity string of the API as a known severity (anything else is unknown). */
export function asSeverity(v: string): Severity {
  return (severities as string[]).includes(v) ? (v as Severity) : "unknown";
}

/** "Update lodash to 4.17.21 or later." or "No fixed version yet." */
export function fixHint(pkg: string, fixed: string): string {
  return fixed === "" ? "No fixed version yet." : `Update ${pkg} to ${fixed} or later.`;
}

/** The URL when it is https, else null (references are rendered as links only then). */
export function safeLink(url: string): string | null {
  try {
    const u = new URL(url);
    return u.protocol === "https:" ? url : null;
  } catch {
    return null;
  }
}

export type Usage = "imported" | "not_imported" | "unknown";

/** The import check hint of a finding; null when the usage is unknown. */
export function usageHint(u: Usage): string | null {
  switch (u) {
    case "imported":
      return "Your code imports this package";
    case "not_imported":
      return "Only used by other packages";
    case "unknown":
      return null;
  }
}

/** "shop" or, for a preview, "shop · preview feat-x". */
export function targetLabel(name: string, preview: string): string {
  return preview ? `${name} · preview ${preview}` : name;
}

/**
 * The ?target= parameter: "site:<id>" or "app:<id>" (instance undefined: whichever instance is selected), or
 * "<instance ID>:site:<id>" for another instance and "local:site:<id>" for this one (instance null). Invalid → null.
 */
export function parseTarget(v: string | null): { kind: "site" | "app"; id: string; instance?: InstanceRef } | null {
  if (!v) return null;
  const i = v.indexOf(":");
  if (i < 0) return null;
  const kind = v.slice(0, i);
  const id = v.slice(i + 1);
  if (kind === "site" || kind === "app") return id === "" ? null : { kind, id };
  const inner = parseTarget(id);
  if (!inner || inner.instance !== undefined || kind === "") return null;
  return { ...inner, instance: kind === "local" ? null : kind };
}

/** The ?target= value of a target; qualified (several instances shown) names the instance, "local" for this one. */
export function targetParam(instance: InstanceRef, kind: string, id: string, qualified: boolean): string {
  if (instance !== null) return `${instance}:${kind}:${id}`;
  return qualified ? `local:${kind}:${id}` : `${kind}:${id}`;
}

/** The target as the API takes it ("site:<id>"): the instance part is dropped. */
export function apiTarget(t: { kind: string; id: string }): string {
  return `${t.kind}:${t.id}`;
}

type Counts = Partial<Record<Severity, number>>;
type OverviewLike = {
  counts: Counts;
  enabled: boolean;
  forced_off: boolean;
  stored_invalid: boolean;
  stale: boolean;
  last_success_at?: string;
  targets: { preview: string }[] | null;
};

/**
 * The totals of several instances' overviews: open findings added, the newest successful scan, and the flags of the
 * instances that need attention (each overview keeps its own banner).
 */
export function mergeOverviews(list: OverviewLike[]): { counts: Record<Severity, number>; last_success_at: string | undefined; targets: number } {
  const counts = Object.fromEntries(severities.map((s) => [s, 0])) as Record<Severity, number>;
  let last: string | undefined;
  let targets = 0;
  for (const o of list) {
    for (const s of severities) counts[s] += o.counts[s] ?? 0;
    if (o.last_success_at && (!last || Date.parse(o.last_success_at) > Date.parse(last))) last = o.last_success_at;
    targets += (o.targets ?? []).length;
  }
  return { counts, last_success_at: last, targets };
}
