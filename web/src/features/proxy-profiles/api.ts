import { queryOptions, useMutation, useQuery } from "@tanstack/react-query";
import { api, clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { ikey, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";

export type ProxyProfile = components["schemas"]["ProxyProfileBody"];
export type ProxyProfileInput = components["schemas"]["ProxyProfileInputBody"];
export type ProxyProfileChange = components["schemas"]["ProxyProfileChangeOutputBody"];

/** The proxy profile list of this instance (the local part of a merged list). */
export const proxyProfilesQuery = queryOptions({
  queryKey: qk.proxyProfiles,
  queryFn: async (): Promise<ProxyProfile[]> => unwrap(await api.GET("/api/v1/proxy-profiles")).proxy_profiles ?? [],
});

/** The proxy profiles of the current instance (InstanceProvider; this instance without one). */
export function useProxyProfiles() {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.proxyProfiles),
    queryFn: async (): Promise<ProxyProfile[]> => unwrap(await clientFor(inst).GET("/api/v1/proxy-profiles")).proxy_profiles ?? [],
  });
}

/** Creates (id undefined) or replaces a proxy profile (needs settings:write). dryRun only renders the nginx diff. */
export async function saveProxyProfile(
  body: ProxyProfileInput,
  id: string | undefined,
  dryRun: boolean,
  instance: InstanceRef = null,
): Promise<ProxyProfileChange> {
  const query = { dry_run: dryRun };
  const client = clientFor(instance);
  try {
    return id
      ? unwrap(await client.PUT("/api/v1/proxy-profiles/{id}", { params: { path: { id }, query }, body }))
      : unwrap(await client.POST("/api/v1/proxy-profiles", { params: { query }, body }));
  } finally {
    // Also after an error: nginx_reload_failed means the change is saved.
    if (!dryRun) await invalidateFor(instance, qk.proxyProfiles);
  }
}

/** Toast text after an enabled profile was saved: npme corrects the stored requests that came through its addresses. */
export const savedProfileNote = (name: string, enabled: boolean) =>
  enabled ? `${name}: requests from these addresses stored since npme 1.2 are corrected in the background.` : name;

export type ProxySuggestion = components["schemas"]["ProxyProfileSuggestionBody"];

/** Addresses that send CF-Connecting-IP or X-Forwarded-For while no enabled profile trusts them (hosts:read). */
export function useProxySuggestions(enabled = true) {
  return useQuery({
    queryKey: [...qk.proxyProfiles, "suggestions"],
    enabled,
    queryFn: async (): Promise<ProxySuggestion[]> => unwrap(await api.GET("/api/v1/proxy-profiles/suggestions")).suggestions ?? [],
    refetchInterval: 60_000,
  });
}

/** DELETE; answers 409 in_use while a host has picked the profile. */
export function useDeleteProxyProfile(instance?: InstanceRef) {
  const ctx = useInstance();
  const inst = instance === undefined ? ctx : instance;
  return useMutation({
    mutationFn: async (id: string) => unwrap(await clientFor(inst).DELETE("/api/v1/proxy-profiles/{id}", { params: { path: { id } } })),
    onSettled: () => invalidateFor(inst, qk.proxyProfiles),
  });
}
