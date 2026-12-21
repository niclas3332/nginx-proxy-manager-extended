// DNS management: zones and records of the DNS credentials used for it (Cloudflare), on every instance of the fleet.
import { useMutation } from "@tanstack/react-query";
import { clientFor, unwrap } from "../../api/client";
import { queryClient } from "../../api/queryClient";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { invalidateFor, type InstanceRef } from "../fleet/instance";
import { useLiveFleet, type Selection } from "../fleet/lists";

export type DNSZone = components["schemas"]["DnsZoneBody"];
export type DNSRecord = components["schemas"]["DnsRecordBody"];
export type DNSRecordInput = components["schemas"]["DnsRecordInputBody"];
export type DNSZoneError = components["schemas"]["DnsZoneErrorBody"];
export type DNSCredentialState = components["schemas"]["DnsCredentialStateBody"];
export type DNSHostChange = components["schemas"]["DnsHostChangeBody"];
export type DNSHostRecordInput = components["schemas"]["DnsHostRecordInputBody"];

type ZonesBody = { zones?: DNSZone[] | null; credentials?: DNSCredentialState[] | null };
type RecordsBody = { records?: DNSRecord[] | null; errors?: DNSZoneError[] | null };

const pickZones = (b: unknown) => [b as ZonesBody];
const pickRecords = (b: unknown) => [b as RecordsBody];

/** The zones and linked credentials of every selected instance (one item per instance). */
export function useDNSZones(opts: { selection?: Selection; enabled?: boolean } = {}) {
  return useLiveFleet("list-dns-zones", {}, pickZones, { key: ["dns", "zones"], retry: () => false, ...opts });
}

/** The records of every zone of every selected instance (one item per instance). */
export function useDNSRecords(opts: { selection?: Selection; enabled?: boolean } = {}) {
  return useLiveFleet("list-dns-records", {}, pickRecords, { key: ["dns", "records"], retry: () => false, ...opts });
}

/** Reloads the DNS lists (both the local and the fleet query keys start with ["dns"]) and the credential list. */
export async function refreshDNS(instance: InstanceRef) {
  await Promise.all([
    queryClient.invalidateQueries({ queryKey: ["dns"] }),
    // the host form asks the zones of another instance through the fleet proxy (["i", id, "dns", …])
    invalidateFor(instance, ["dns"]),
    invalidateFor(instance, qk.dnsCredentials),
    queryClient.invalidateQueries({ queryKey: qk.dnsCredentials }),
    // the same link drives the DNS check of the host form
    invalidateFor(instance, ["settings", "dns-check"]),
    invalidateFor(instance, ["hosts", "dns-check"]),
  ]);
}

/** Turns DNS management with a credential on or off on an instance. */
export function useSetDNSManagement(instance: InstanceRef) {
  return useMutation({
    mutationFn: async ({ id, enabled }: { id: string; enabled: boolean }) =>
      unwrap(
        await clientFor(instance).PUT("/api/v1/dns-credentials/{id}/dns-management", {
          params: { path: { id } },
          body: { enabled },
        }),
      ),
    onSettled: () => refreshDNS(instance),
  });
}

export type RecordRef = { instance: InstanceRef; zone: string; id: string };

/** Creates a record in a zone of an instance. */
export async function createDNSRecord(instance: InstanceRef, zone: string, body: DNSRecordInput) {
  const r = unwrap(await clientFor(instance).POST("/api/v1/dns/zones/{zone}/records", { params: { path: { zone } }, body }));
  await refreshDNS(instance);
  return r.record;
}

/** Replaces a record; confirm = it is not npme's. */
export async function updateDNSRecord(ref: RecordRef, body: DNSRecordInput, confirm: boolean) {
  const r = unwrap(
    await clientFor(ref.instance).PUT("/api/v1/dns/zones/{zone}/records/{id}", {
      params: { path: { zone: ref.zone, id: ref.id }, query: confirm ? { confirm: true } : {} },
      body,
    }),
  );
  await refreshDNS(ref.instance);
  return r.record;
}

/** Turns Cloudflare's proxy of a record on or off; confirm = it is not npme's. */
export async function setDNSRecordProxied(ref: RecordRef, proxied: boolean, confirm: boolean) {
  const r = unwrap(
    await clientFor(ref.instance).PUT("/api/v1/dns/zones/{zone}/records/{id}/proxied", {
      params: { path: { zone: ref.zone, id: ref.id }, query: confirm ? { confirm: true } : {} },
      body: { proxied },
    }),
  );
  await refreshDNS(ref.instance);
  return r.record;
}

/** Deletes a record; confirm = it is not npme's. */
export async function deleteDNSRecord(ref: RecordRef, confirm: boolean) {
  const r = unwrap(
    await clientFor(ref.instance).DELETE("/api/v1/dns/zones/{zone}/records/{id}", {
      params: { path: { zone: ref.zone, id: ref.id }, query: confirm ? { confirm: true } : {} },
    }),
  );
  await refreshDNS(ref.instance);
  return r.record;
}

export type HostSyncBody = {
  host_id?: string;
  host_instance?: string;
  records: DNSHostRecordInput[];
  prune?: boolean;
};

/** Plans (dryRun) or applies the DNS records of a host on the instance whose credential reaches the zones. */
export async function syncHostDNS(instance: InstanceRef, body: HostSyncBody, dryRun: boolean): Promise<DNSHostChange[]> {
  const r = unwrap(
    await clientFor(instance).POST("/api/v1/dns/host-sync", { params: { query: dryRun ? { dry_run: true } : {} }, body }),
  );
  if (!dryRun) await refreshDNS(instance);
  return r.changes ?? [];
}

/** The records npme keeps for a host (on one instance). */
export async function hostDNSRecords(instance: InstanceRef, hostId: string): Promise<DNSRecord[]> {
  return unwrap(await clientFor(instance).GET("/api/v1/dns/hosts/{host_id}/records", { params: { path: { host_id: hostId } } })).records ?? [];
}

/** Deletes the records npme keeps for a host (on one instance). */
export async function deleteHostDNSRecords(instance: InstanceRef, hostId: string): Promise<DNSRecord[]> {
  const r = unwrap(await clientFor(instance).DELETE("/api/v1/dns/hosts/{host_id}/records", { params: { path: { host_id: hostId } } }));
  await refreshDNS(instance);
  return r.records ?? [];
}

/** The zone of a name among zones: the first label suffix, longest first, that is a zone (a sub-zone wins). */
export function zoneOf<Z extends { name: string }>(name: string, zones: readonly Z[]): Z | undefined {
  const n = name.trim().toLowerCase().replace(/\.$/, "").replace(/^\*\./, "");
  const byName = new Map(zones.map((z) => [z.name.toLowerCase(), z]));
  const labels = n.split(".");
  for (let i = 0; i < labels.length - 1; i++) {
    const z = byName.get(labels.slice(i).join("."));
    if (z) return z;
  }
  return undefined;
}

/** What a record is: a Cloudflare Tunnel record, npme's own (host or DNS page), another npme installation's host record or someone else's. */
export function recordOrigin(r: DNSRecord): "tunnel" | "host" | "npme" | "other_npme" | "other" {
  if (r.tunnel) return "tunnel";
  if (r.host_id) return "host";
  if (r.managed) return "npme";
  if (r.other_installation) return "other_npme";
  return "other";
}

/** The copy of a record (one per instance that lists it) from the instance that keeps it: its host record, else one it manages, else the first. */
export function keeperRow<T extends DNSRecord>(rows: readonly T[]): T {
  return rows.find((r) => r.host_id) ?? rows.find((r) => r.managed) ?? rows[0];
}
