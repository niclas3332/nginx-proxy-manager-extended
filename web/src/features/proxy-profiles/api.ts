import { useMutation, useQuery } from "@tanstack/react-query";
import { api, clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";
import { ikey, useInstance } from "../fleet/instance";

export type ProxyProfile = components["schemas"]["ProxyProfileBody"];
export type ProxyProfileInput = components["schemas"]["ProxyProfileInputBody"];
export type ProxyProfileChange = components["schemas"]["ProxyProfileChangeOutputBody"];

function invalidate() {
  return queryClient.invalidateQueries({ queryKey: qk.proxyProfiles });
}

/** The proxy profiles of the current instance (InstanceProvider; this instance without one). */
export function useProxyProfiles() {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.proxyProfiles),
    queryFn: async (): Promise<ProxyProfile[]> => unwrap(await clientFor(inst).GET("/api/v1/proxy-profiles")).proxy_profiles ?? [],
  });
}

/** Creates (id undefined) or replaces a proxy profile (needs settings:write). dryRun only renders the nginx diff. */
export async function saveProxyProfile(body: ProxyProfileInput, id: string | undefined, dryRun: boolean): Promise<ProxyProfileChange> {
  const query = { dry_run: dryRun };
  try {
    return id
      ? unwrap(await api.PUT("/api/v1/proxy-profiles/{id}", { params: { path: { id }, query }, body }))
      : unwrap(await api.POST("/api/v1/proxy-profiles", { params: { query }, body }));
  } finally {
    // Also after an error: nginx_reload_failed means the change is saved.
    if (!dryRun) await invalidate();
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
export function useDeleteProxyProfile() {
  return useMutation({
    mutationFn: async (id: string) => unwrap(await api.DELETE("/api/v1/proxy-profiles/{id}", { params: { path: { id } } })),
    onSettled: invalidate,
  });
}
