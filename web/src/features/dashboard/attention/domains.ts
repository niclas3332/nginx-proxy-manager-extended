// Domains whose registration runs out, in "Needs attention".
import { CalendarClock } from "lucide-react";
import type { components } from "../../../api/schema";
import { instancePath, listPath } from "../../fleet/instance";
import { dedupeDomains, type DedupedDomain, type Tagged } from "../../fleet/merge";
import { onInstancesText } from "../../fleet/notes";
import type { Attention } from "./types";

export type DomainList = components["schemas"]["ListDomainExpiryOutputBody"];
export type DomainItem = components["schemas"]["DomainItemBody"];

/** At most this many days left: critical style. */
export const CRITICAL_DAYS = 7;

/**
 * The domains of every instance's list that expire within that instance's warn_days (only where the check is on),
 * one entry per domain (dedupeDomains: the earliest expiry wins, every instance named).
 */
export function expiringDomains(lists: Tagged<DomainList>[]): DedupedDomain[] {
  const items: Tagged<DomainItem>[] = [];
  for (const l of lists) {
    if (!l.enabled) continue;
    for (const d of l.items ?? []) {
      if (d.days_left !== undefined && d.days_left <= l.warn_days) items.push({ ...d, _instance: l._instance, _instanceName: l._instanceName });
    }
  }
  return dedupeDomains(items);
}

/** "expires in 12 days", "expires today", "expired 3 days ago". */
export function expiryText(days: number): string {
  if (days < 0) return `expired ${-days} ${days === -1 ? "day" : "days"} ago`;
  if (days === 0) return "expires today";
  return `expires in ${days} ${days === 1 ? "day" : "days"}`;
}

/**
 * The expiring domains as attention rows; at most CRITICAL_DAYS left is critical. hostName names a host of an instance.
 * total = number of instances of the lists (a domain on every one of them says "On all instances").
 */
export function domainItems(
  list: DedupedDomain[],
  several: boolean,
  hostName: (instance: string | null, id: string) => string | undefined,
  total = 0,
): Attention[] {
  return list.map((d) => {
    const days = d.days_left ?? 0;
    const host = d.hosts?.[0];
    const name = host ? hostName(d._instance, host.id) : undefined;
    const detail = [
      d.registrar ? `Renew it at ${d.registrar}.` : "Renew it at your registrar.",
      name ? `Used by ${name}${(d.hosts?.length ?? 0) > 1 ? ` and ${(d.hosts?.length ?? 1) - 1} more` : ""}.` : "",
      several ? `${onInstancesText(d.instances.map((i) => i.name), total)}.` : "",
    ]
      .filter(Boolean)
      .join(" ");
    return {
      key: `domain-${d.domain.toLowerCase()}`,
      tone: days <= CRITICAL_DAYS ? "danger" : "warn",
      icon: CalendarClock,
      title: `${d.domain} ${expiryText(days)}`,
      detail,
      to: host ? instancePath(d._instance, `/hosts/${host.id}`) : listPath(d._instance, "/settings#domains"),
      action: host ? "Open host" : "Domain expiry settings",
    };
  });
}
