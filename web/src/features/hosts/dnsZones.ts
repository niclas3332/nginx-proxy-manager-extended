// Which DNS zone (and which instance's credential) holds each domain of the host form, and why npme cannot manage a
// domain's records. Pure functions for HostDNSRecords.
import { zoneOf, type DNSCredentialState, type DNSZone } from "../dns/api";
import type { InstanceRef } from "../fleet/instance";

/** A zone with the instance whose credential reaches it. */
export type ZoneRef = { id: string; name: string; instanceName: string; credentialId: string; credentialName: string };

/** The answer of list-dns-zones of one instance. */
export type ZonesAnswer = { zones?: DNSZone[] | null; credentials?: DNSCredentialState[] | null };

/** One part of the fleet's live list-dns-zones answer (tagged with its instance). */
export type FleetZonesPart = ZonesAnswer & { _instance: InstanceRef; _instanceName: string };

export function zoneRefs(a: ZonesAnswer | undefined, instanceName: string): ZoneRef[] {
  return (a?.zones ?? []).map((z) => ({ id: z.id, name: z.name, instanceName, credentialId: z.credential_id, credentialName: z.credential_name }));
}

/**
 * The zones other instances manage, from the fleet's live answer: the controller's (ctrl: the save can share its
 * credential with the host's instance) and every other instance's (other: a hint only). The host's own instance is
 * left out: its zones come from its own answer (zoneRefs of list-dns-zones asked on that instance), so a fleet answer
 * that is still pending for it, or answered with an error, never hides its zones.
 */
export function fleetZones(parts: readonly FleetZonesPart[], inst: InstanceRef): { ctrl: ZoneRef[]; other: ZoneRef[] } {
  const ctrl: ZoneRef[] = [];
  const other: ZoneRef[] = [];
  for (const p of parts) {
    if (p._instance === inst) continue;
    (inst !== null && p._instance === null ? ctrl : other).push(...zoneRefs(p, p._instanceName));
  }
  return { ctrl, other };
}

/** Where a domain's records can be kept: own = the host's instance manages the zone; ctrl, other: see fleetZones. */
export type DomainPlace = { domain: string; kind: "own" | "ctrl" | "other"; zone: ZoneRef } | { domain: string; kind: "none" };

/** The place of every domain: its zone on the host's instance first, then the controller's, then any other instance's. */
export function placeDomains(names: readonly string[], own: readonly ZoneRef[], ctrl: readonly ZoneRef[], other: readonly ZoneRef[]): DomainPlace[] {
  return names.map((domain) => {
    const o = zoneOf(domain, own);
    if (o) return { domain, kind: "own", zone: o };
    const c = zoneOf(domain, ctrl);
    if (c) return { domain, kind: "ctrl", zone: c };
    const x = zoneOf(domain, other);
    if (x) return { domain, kind: "other", zone: x };
    return { domain, kind: "none" };
  });
}

const quoted = (names: string[]) => names.map((n) => `"${n}"`).join(", ");

/**
 * Whether the zones of the other instances (fleet live list) are known. ok: answered (or no fleet); pending: still
 * loading; failed: the list or some instances' answers are missing. who = whose zones ("the controller's zones").
 */
export type FleetCheck = { state: "ok" } | { state: "pending"; who: string } | { state: "failed"; who: string; error: string };

/** An instance entry of the fleet live answer. */
export type FleetEntryState = { ref: InstanceRef; name: string; state: string; error?: string };

/**
 * The FleetCheck of the fleet live list for a host on inst: the whole query (pending, error) and every instance other
 * than inst that gave no zones (answered = the instances with data in the answer).
 */
export function fleetCheck(o: {
  isController: boolean;
  pending: boolean;
  error: string | null;
  instances: readonly FleetEntryState[] | null;
  answered: ReadonlySet<InstanceRef>;
  inst: InstanceRef;
}): FleetCheck {
  if (!o.isController) return { state: "ok" };
  const whole = o.inst !== null ? "the controller's zones" : "the other instances' zones";
  if (o.error !== null) return { state: "failed", who: whole, error: o.error };
  if (o.pending) return { state: "pending", who: whole };
  const missing = (o.instances ?? []).filter((i) => i.ref !== o.inst && !o.answered.has(i.ref));
  if (missing.length === 0) return { state: "ok" };
  const who =
    missing.length === 1 && missing[0].ref === null && o.inst !== null ? "the controller's zones" : `the zones of ${missing.map((i) => i.name).join(", ")}`;
  if (missing.every((i) => i.state === "pending")) return { state: "pending", who };
  return { state: "failed", who, error: missing.map((i) => `${i.name}: ${i.error || i.state}`).join("; ") };
}

/**
 * Why npme cannot manage the records (and the Cloudflare proxy) of domains no zone holds, one line per domain; one
 * line for all of them when the reason is the same for each (no credential, or none whose zones could be read).
 * own = the list-dns-zones answer of the host's instance; zoneOfDomain = the zone the DNS check found ("" = unknown).
 */
export function noZoneReasons(
  domains: readonly string[],
  own: ZonesAnswer,
  instName: string,
  zoneOfDomain: (d: string) => string,
  others: FleetCheck = { state: "ok" },
): string[] {
  if (domains.length === 0) return [];
  const creds = own.credentials ?? [];
  const what =
    domains.length === 1
      ? `${domains[0]}: npme cannot manage its records (or the Cloudflare proxy)`
      : `npme cannot manage the records (or the Cloudflare proxy) of ${domains.join(", ")}`;
  if (creds.length === 0) return [`${what}: ${instName} uses no Cloudflare credential for DNS management. Switch one on on the DNS page.`];
  const failed = creds.filter((c) => c.error);
  const working = creds.filter((c) => !c.error);
  const failText = `the zones of ${failed.map((c) => `"${c.name}" could not be read (${c.error})`).join(", ")}`;
  if (working.length === 0) return [`${what}: ${failText}.`];
  const account =
    working.length === 1 ? `the Cloudflare account of "${working[0].name}"` : `the Cloudflare accounts of ${quoted(working.map((c) => c.name))}`;
  const more = failed.length ? ` (${failText})` : "";
  // the zones of the other instances are not known: the domain may be in one of them, so never say "not in the account"
  if (others.state !== "ok") {
    const why = others.state === "pending" ? "still loading" : others.error;
    return domains.map((d) => `${d}: not in the zones of ${quoted(working.map((c) => c.name))}${more} — ${others.who} could not be checked (${why}).`);
  }
  return domains.map((d) => {
    const zone = zoneOfDomain(d);
    const which = zone ? `the zone ${zone} is not in ${account}` : `no zone in ${account} holds it`;
    return `${d}: ${which}${more} — npme cannot manage its records (or the Cloudflare proxy).`;
  });
}

/**
 * What the DNS records box shows. hidden: the user may not read DNS zones. loading / error: the zones of the host's
 * instance are not known yet or could not be read (one line says so). no_credential: neither the host's instance nor
 * the controller uses a Cloudflare credential for DNS management and no other instance manages a domain (one line).
 * ready: the box with "Manage DNS records", the address and the proxy switch, also before a domain is typed;
 * places = where each domain's records are kept.
 */
export type BoxState =
  | { kind: "hidden" }
  | { kind: "loading" }
  | { kind: "error"; detail: string }
  | { kind: "no_credential"; places: DomainPlace[] }
  | { kind: "ready"; places: DomainPlace[] };

export function boxState(o: {
  allowed: boolean;
  names: readonly string[];
  own: { error: string | null; data: ZonesAnswer | undefined };
  ctrl: readonly ZoneRef[];
  other: readonly ZoneRef[];
  instName: string;
}): BoxState {
  if (!o.allowed) return { kind: "hidden" };
  if (o.own.error !== null && !o.own.data) return { kind: "error", detail: o.own.error };
  if (!o.own.data) return { kind: "loading" };
  const places = placeDomains(o.names, zoneRefs(o.own.data, o.instName), o.ctrl, o.other);
  // DNS management is possible when the host's instance uses a credential for it (even one whose zones failed: the
  // lines say why) or the controller has zones the save can share
  const usable = (o.own.data.credentials?.length ?? 0) > 0 || o.ctrl.length > 0;
  return usable ? { kind: "ready", places } : { kind: "no_credential", places };
}

/**
 * The host's "Proxied by Cloudflare" switch. choice = the user's switch; records = the proxy setting of each record
 * the plan keeps for the host (create, update, unchanged); planned = the plan is loaded. pending: the records are
 * not known yet (the switch waits instead of flipping); checked: the choice, else on when every record is proxied;
 * mixed: some records are proxied and some not (the switch shows off).
 */
export function hostProxyState(
  choice: boolean | undefined,
  records: readonly boolean[],
  planned: boolean,
): { checked: boolean; pending: boolean; mixed: boolean } {
  if (choice !== undefined) return { checked: choice, pending: false, mixed: false };
  if (!planned) return { checked: false, pending: true, mixed: false };
  const on = records.filter(Boolean).length;
  return { checked: hostProxied(undefined, records), pending: false, mixed: on > 0 && on < records.length };
}

/**
 * The host's "Proxied by Cloudflare" switch: the user's choice, else on when every record the plan shows is proxied
 * (an existing host whose records are all proxied), else off (a new record is created unproxied).
 */
export function hostProxied(choice: boolean | undefined, records: readonly (boolean | undefined)[]): boolean {
  if (choice !== undefined) return choice;
  return records.length > 0 && records.every((p) => p === true);
}
