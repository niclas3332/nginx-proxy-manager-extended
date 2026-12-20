import { parse } from "tldts";

/**
 * How the lists group their rows: URL param group, absent = none. The instance groupings exist only on a fleet
 * controller; instance-domain and instance-parent nest the domain groups inside the instance groups.
 */
export type GroupBy = "none" | "domain" | "parent" | "instance" | "instance-domain" | "instance-parent";

const groupLabels: Record<GroupBy, string> = {
  none: "No grouping",
  domain: "Group by domain",
  parent: "Group by parent domain",
  instance: "Group by instance",
  "instance-domain": "Group by instance, then domain",
  "instance-parent": "Group by instance, then parent domain",
};

/** Options of the grouping select: domain = the list has domain names, instance = this is a fleet controller. */
export function groupOptions({ domain, instance }: { domain: boolean; instance: boolean }): { value: GroupBy; label: string }[] {
  const values: GroupBy[] = ["none"];
  if (domain) values.push("domain", "parent");
  if (instance) values.push("instance");
  if (domain && instance) values.push("instance-domain", "instance-parent");
  return values.map((value) => ({ value, label: groupLabels[value] }));
}

export function isGroupBy(v: string | null): v is GroupBy {
  return v !== null && Object.hasOwn(groupLabels, v);
}

/** The parts of a grouping: whether rows group by instance first, and the domain grouping (inside it). */
export function splitGroupBy(g: GroupBy): { instance: boolean; domain: "domain" | "parent" | null } {
  switch (g) {
    case "domain":
    case "parent":
      return { instance: false, domain: g };
    case "instance":
      return { instance: true, domain: null };
    case "instance-domain":
      return { instance: true, domain: "domain" };
    case "instance-parent":
      return { instance: true, domain: "parent" };
    default:
      return { instance: false, domain: null };
  }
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

/** A group of groupNested: key is unique over the whole list (inner keys are "<outer key>/<inner name>"). */
export type NestedGroup<T> = { key: string; name: string; items: T[]; groups: { key: string; name: string; items: T[] }[] };

/**
 * Two-level grouping (instance, then domain). outer gives the key and display name of the first level (two instances
 * may have the same name, so the key is the instance, not the name); outer groups are sorted by name, then key. inner
 * groups each outer group with groupItems (Streams and Other last); without inner, groups is empty.
 */
export function groupNested<T>(
  items: T[],
  outer: (item: T) => { key: string; name: string },
  inner?: (item: T) => string,
): NestedGroup<T>[] {
  const groups = new Map<string, { name: string; items: T[] }>();
  for (const x of items) {
    const { key, name } = outer(x);
    const g = groups.get(key);
    if (g) g.items.push(x);
    else groups.set(key, { name, items: [x] });
  }
  return [...groups]
    .sort(([ka, a], [kb, b]) => a.name.localeCompare(b.name) || ka.localeCompare(kb))
    .map(([key, g]) => ({
      key,
      name: g.name,
      items: g.items,
      groups: inner ? groupItems(g.items, inner).map((sub) => ({ key: `${key}/${sub.name}`, name: sub.name, items: sub.items })) : [],
    }));
}
