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

/** "site:<id>" → {kind, id}; invalid → null. */
export function parseTarget(v: string | null): { kind: "site" | "app"; id: string } | null {
  if (!v) return null;
  const i = v.indexOf(":");
  if (i < 0) return null;
  const kind = v.slice(0, i);
  const id = v.slice(i + 1);
  if ((kind !== "site" && kind !== "app") || id === "") return null;
  return { kind, id };
}
