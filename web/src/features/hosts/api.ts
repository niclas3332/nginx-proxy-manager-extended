import { queryOptions, useMutation, useQuery } from "@tanstack/react-query";
import { api, clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";
import { analyticsRetry } from "../../lib/problem";
import { useCertificateList } from "../certificates/api";
import { ikey, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";

export { useAccessLists, type AccessList } from "../access-lists/api";
export { useNetworks, type Network } from "../networks/api";
export { useProxyProfiles, type ProxyProfile } from "../proxy-profiles/api";

export type Host = components["schemas"]["HostBody"];
export type HostInput = components["schemas"]["HostInputBody"];
export type HostChange = components["schemas"]["HostChangeBody"];
/** GET /settings/analytics; stored_invalid: the stored settings were unreadable and nothing is stored until a save. */
export type AnalyticsSettings =
  components["schemas"]["AnalyticsSettingsOutputBody"];

/** The host list of this instance (the local part of a merged list). */
export const hostsQuery = queryOptions({
  queryKey: qk.hosts,
  queryFn: async (): Promise<Host[]> => unwrap(await api.GET("/api/v1/hosts")).hosts ?? [],
});

/** The hosts of the current instance (InstanceProvider; this instance without one). */
export function useHosts(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.hosts),
    enabled,
    queryFn: async (): Promise<Host[]> => unwrap(await clientFor(inst).GET("/api/v1/hosts")).hosts ?? [],
  });
}

export function useHost(id: string) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.host(id)),
    queryFn: async () => unwrap(await clientFor(inst).GET("/api/v1/hosts/{id}", { params: { path: { id } } })).host,
  });
}

/**
 * Creates (id undefined) or replaces a host on an instance (null = this one). dryRun only renders the nginx diff;
 * nothing is saved.
 */
export async function saveHost(
  body: HostInput,
  id: string | undefined,
  dryRun: boolean,
  instance: InstanceRef,
): Promise<HostChange> {
  const query = { dry_run: dryRun };
  const client = clientFor(instance);
  try {
    return id
      ? unwrap(await client.PUT("/api/v1/hosts/{id}", { params: { path: { id }, query }, body }))
      : unwrap(await client.POST("/api/v1/hosts", { params: { query }, body }));
  } finally {
    // Also after an error: nginx_reload_failed means the change is saved.
    if (!dryRun) await invalidateFor(instance, qk.hosts);
  }
}

/**
 * Enables or disables a host. The instance is the one of the surrounding InstanceProvider; a caller outside the
 * row's provider (a confirm dialog of the list) passes it.
 */
export function useSetHostEnabled(instance?: InstanceRef) {
  const ctx = useInstance();
  const inst = instance === undefined ? ctx : instance;
  return useMutation({
    mutationFn: async ({ id, enabled }: { id: string; enabled: boolean }) => {
      const params = { params: { path: { id } } };
      const client = clientFor(inst);
      return unwrap(
        enabled
          ? await client.POST("/api/v1/hosts/{id}/enable", params)
          : await client.POST("/api/v1/hosts/{id}/disable", params),
      );
    },
    onSettled: () => invalidateFor(inst, qk.hosts),
  });
}

/** Deletes a host; instance as for useSetHostEnabled. */
export function useDeleteHost(instance?: InstanceRef) {
  const ctx = useInstance();
  const inst = instance === undefined ? ctx : instance;
  return useMutation({
    // deleteDNSRecords: also delete the DNS records npme created for the host (delete_dns_records)
    mutationFn: async ({ id, deleteDNSRecords }: { id: string; deleteDNSRecords?: boolean }) =>
      unwrap(
        await clientFor(inst).DELETE("/api/v1/hosts/{id}", {
          params: { path: { id }, query: deleteDNSRecords ? { delete_dns_records: true } : {} },
        }),
      ),
    onSettled: (r) =>
      Promise.all([invalidateFor(inst, qk.hosts), (r?.dns ?? []).length > 0 && queryClient.invalidateQueries({ queryKey: ["dns"] })]),
  });
}

// Lists the host form picks from. A missing permission (403) leaves the list empty; the form says so.

/** The certificates of the current instance (same list as the Certificates page). */
export function useCertificates() {
  return useCertificateList();
}

/** enabled false skips the request (no analytics:read). */
export function analyticsSettingsQuery(inst: InstanceRef, enabled = true) {
  return queryOptions({
    queryKey: ikey(inst, qk.analyticsSettings),
    enabled,
    queryFn: async (): Promise<AnalyticsSettings> =>
      unwrap(await clientFor(inst).GET("/api/v1/settings/analytics")),
    retry: analyticsRetry,
  });
}

export function useAnalyticsSettings(enabled = true) {
  return useQuery(analyticsSettingsQuery(useInstance(), enabled));
}
