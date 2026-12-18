/**
 * Scopes ticked by default on the consent page: the requested known scopes without the sensitive ones; when no known
 * scope was requested, the AI agent preset (also without sensitive scopes). Unknown scopes are dropped.
 */
export function preselect(requested: string[], known: Set<string>, sensitive: Set<string>, preset: string[]): string[] {
  const asked = requested.filter((s) => known.has(s));
  const base = asked.length > 0 ? asked : preset.filter((s) => known.has(s));
  return base.filter((s) => !sensitive.has(s));
}

export const lifetimeOptions: { days: number; label: string; default?: boolean }[] = [
  { days: 1, label: "1 day" },
  { days: 7, label: "7 days" },
  { days: 30, label: "30 days" },
  { days: 90, label: "90 days", default: true },
  { days: 180, label: "180 days" },
  { days: 365, label: "1 year" },
];

/** What to show for a redirect address: host (and port) of web addresses, the scheme of native app addresses. */
export function redirectHost(uri: string): string {
  let u: URL;
  try {
    u = new URL(uri);
  } catch {
    return "";
  }
  if (u.protocol === "http:" || u.protocol === "https:") return u.host;
  return u.protocol.slice(0, -1);
}
