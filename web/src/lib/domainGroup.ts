import { parse } from "tldts";

/** How the host and monitor lists group their rows: URL param group, absent = none. */
export type GroupBy = "none" | "domain" | "parent";

export const groupByOptions: { value: GroupBy; label: string }[] = [
  { value: "none", label: "No grouping" },
  { value: "domain", label: "Group by domain" },
  { value: "parent", label: "Group by parent domain" },
];

export function isGroupBy(v: string | null): v is GroupBy {
  return v === "none" || v === "domain" || v === "parent";
}

/** Group of rows without a domain name (IP addresses, no target); always last. */
export const otherGroup = "Other";
/** Group of stream hosts on the hosts list; before otherGroup. */
export const streamsGroup = "Streams";

/**
 * The group of a domain name, host name or URL: "domain" = the registrable domain (www.example.co.uk →
 * example.co.uk), "parent" = the name without its first label (a.b.example.com → b.example.com; a registrable domain
 * stays itself). A wildcard *.dev.example.com counts as dev.example.com, so its parent is dev.example.com. Domains
 * under a private suffix of the public suffix list (for example duckdns.org) keep their own label. null for IP
 * addresses and empty names.
 */
export function domainGroup(name: string, by: "domain" | "parent"): string | null {
  let s = name.trim().toLowerCase();
  const wildcard = s.startsWith("*.");
  if (wildcard) s = s.slice(2);
  if (s.startsWith("[")) return null; // IPv6 literal of a URL or a host:port target
  const r = parse(s, { allowPrivateDomains: true });
  const host = r.hostname?.replace(/\.$/, "") ?? "";
  if (!host || r.isIp) return null;
  const domain = r.domain ?? host;
  if (by === "domain") return domain;
  if (wildcard || host === domain || !host.endsWith(`.${domain}`)) return host;
  return host.slice(host.indexOf(".") + 1);
}

/** Splits items into groups sorted by name, Streams and Other last; items keep their order inside a group. */
export function groupItems<T>(items: T[], groupOf: (item: T) => string): { name: string; items: T[] }[] {
  const groups = new Map<string, T[]>();
  for (const x of items) {
    const g = groupOf(x);
    const list = groups.get(g);
    if (list) list.push(x);
    else groups.set(g, [x]);
  }
  const rank = (n: string) => (n === otherGroup ? 2 : n === streamsGroup ? 1 : 0);
  return [...groups]
    .map(([name, list]) => ({ name, items: list }))
    .sort((a, b) => rank(a.name) - rank(b.name) || a.name.localeCompare(b.name));
}
