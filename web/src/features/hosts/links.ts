// Links from a host to the pages that show its data (owner UX round 2026-12-21, item 2: host-centric links), and the
// link back from those pages to the host. Pure path builders; HostLinks.tsx renders them.
import { rowHostKey } from "../analytics/api";
import { encodeCond } from "../analytics/conds";
import type { InstanceRef } from "../fleet/context";
import { instancePath } from "../fleet/instance";
import { HINT_PARAM } from "../fleet/selection";
import { REFUSED } from "../threats/api";

export type HostLinkKey = "analytics" | "requests" | "refused" | "errors" | "threats" | "uptime" | "certificate";

export type HostLink = { key: HostLinkKey; label: string; to: string };

/** What a host needs for its links: its ID, kind and certificate. */
export type LinkedHost = { id: string; kind: string; certificate_id?: string };

/**
 * Query of a list page narrowed to a host: ?host=<scoped host key> (this instance: the plain ID; another instance:
 * "<instance>:<id>", the key the analytics, errors and threats pages read), plus the hint ?on=<id|local> on a fleet
 * controller (controller = whether the page runs on one; a page of this instance without a fleet gets no hint). The
 * hint never changes the selection (SelectionHint offers the switch).
 */
function narrowed(path: string, instance: InstanceRef, hostId: string, controller: boolean, extra?: [string, string]): string {
  const sp = new URLSearchParams();
  sp.set("host", rowHostKey({ host_id: hostId, _instance: instance }));
  if (extra) sp.append(extra[0], extra[1]);
  if (controller) sp.set(HINT_PARAM, instance ?? "local");
  return `${path}?${sp.toString()}`;
}

/**
 * The links of a host, in a fixed order. Stream hosts have no HTTP requests, so they get only uptime (and no
 * certificate); a host without a certificate gets no certificate link. The caller drops links the user may not open.
 */
export function hostLinks(host: LinkedHost, instance: InstanceRef, controller: boolean): HostLink[] {
  const n = (path: string, extra?: [string, string]) => narrowed(path, instance, host.id, controller, extra);
  if (host.kind === "stream") return [{ key: "uptime", label: "Uptime checks", to: n("/uptime") }];
  const out: HostLink[] = [
    { key: "analytics", label: "Analytics", to: n("/analytics") },
    { key: "requests", label: "Requests", to: n("/analytics/requests") },
    { key: "refused", label: "Refused requests", to: n("/analytics/requests", ["filter", encodeCond(REFUSED)]) },
    { key: "errors", label: "Errors", to: n("/errors") },
    { key: "threats", label: "Threats", to: n("/threats") },
    { key: "uptime", label: "Uptime checks", to: n("/uptime") },
  ];
  if (host.certificate_id) out.push({ key: "certificate", label: "Certificate", to: instancePath(instance, `/certificates/${host.certificate_id}`) });
  return out;
}

/**
 * The host page of a scoped host key (the ?host= of the analytics, errors, threats and uptime pages): /hosts/<id> for
 * this instance, /i/<instance>/hosts/<id> for another one; null for "_" (requests no host matched) and empty keys.
 */
export function hostPageOfKey(key: string | undefined): string | null {
  if (!key || key === "_") return null;
  const i = key.indexOf(":");
  if (i < 0) return `/hosts/${encodeURIComponent(key)}`;
  const head = key.slice(0, i);
  const id = key.slice(i + 1);
  if (!id) return null;
  return instancePath(head === "local" ? null : head, `/hosts/${encodeURIComponent(id)}`);
}

/** A host whose domains the browser can open: every kind with HTTP domains except honeypots (opening one bans the address). */
export function hasSiteLinks(kind: string): boolean {
  return kind !== "stream" && kind !== "honeypot";
}

/**
 * The URL that opens a domain of a host in the browser: https when the host has a certificate, else http, always on
 * the public ports 80/443; null for a wildcard domain (no single site to open) or an empty one.
 */
export function siteUrl(domain: string, https: boolean): string | null {
  const d = domain.trim();
  if (!d || d.includes("*")) return null;
  return `${https ? "https" : "http"}://${d}/`;
}
