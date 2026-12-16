import { useMutation, useQuery } from "@tanstack/react-query";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";
import type { Certificate } from "../../lib/certs";

export type Host = components["schemas"]["HostBody"];
export type HostInput = components["schemas"]["HostInputBody"];
export type HostChange = components["schemas"]["HostChangeBody"];
export type AccessList = components["schemas"]["AccessListBody"];
export type Network = components["schemas"]["NetworkEntityBody"];
// The OpenAPI schema of a proxy profile lacks the fields of the embedded input struct (huma skips unexported
// embedded structs); the JSON has them.
export type ProxyProfile = components["schemas"]["ProxyProfileBody"] & {
  name: string;
  kind: string;
  header: string;
  enabled: boolean;
};
export type AnalyticsSettings = components["schemas"]["AnalyticsSettingsBody"];

function invalidateHosts() {
  return queryClient.invalidateQueries({ queryKey: qk.hosts });
}

export function useHosts() {
  return useQuery({
    queryKey: qk.hosts,
    queryFn: async () => unwrap(await api.GET("/api/v1/hosts")).hosts ?? [],
  });
}

export function useHost(id: string) {
  return useQuery({
    queryKey: qk.host(id),
    queryFn: async () => unwrap(await api.GET("/api/v1/hosts/{id}", { params: { path: { id } } })).host,
  });
}

/** Creates (id undefined) or replaces a host. dryRun only renders the nginx diff; nothing is saved. */
export async function saveHost(body: HostInput, id: string | undefined, dryRun: boolean): Promise<HostChange> {
  const query = { dry_run: dryRun };
  const res = id
    ? unwrap(await api.PUT("/api/v1/hosts/{id}", { params: { path: { id }, query }, body }))
    : unwrap(await api.POST("/api/v1/hosts", { params: { query }, body }));
  if (!dryRun) await invalidateHosts();
  return res;
}

export function useSetHostEnabled() {
  return useMutation({
    mutationFn: async ({ id, enabled }: { id: string; enabled: boolean }) => {
      const params = { params: { path: { id } } };
      return unwrap(enabled ? await api.POST("/api/v1/hosts/{id}/enable", params) : await api.POST("/api/v1/hosts/{id}/disable", params));
    },
    onSettled: invalidateHosts,
  });
}

export function useDeleteHost() {
  return useMutation({
    mutationFn: async (id: string) => unwrap(await api.DELETE("/api/v1/hosts/{id}", { params: { path: { id } } })),
    onSuccess: invalidateHosts,
  });
}

// Lists the host form picks from. A missing permission (403) leaves the list empty; the form says so.

export function useCertificates() {
  return useQuery({
    queryKey: qk.certificates,
    queryFn: async (): Promise<Certificate[]> => unwrap(await api.GET("/api/v1/certificates")).certificates ?? [],
  });
}

export function useAccessLists() {
  return useQuery({
    queryKey: qk.accessLists,
    queryFn: async (): Promise<AccessList[]> => unwrap(await api.GET("/api/v1/access-lists")).access_lists ?? [],
  });
}

export function useNetworks() {
  return useQuery({
    queryKey: qk.networks,
    queryFn: async (): Promise<Network[]> => unwrap(await api.GET("/api/v1/networks")).networks ?? [],
  });
}

export function useProxyProfiles() {
  return useQuery({
    queryKey: qk.proxyProfiles,
    queryFn: async () => (unwrap(await api.GET("/api/v1/proxy-profiles")).proxy_profiles ?? []) as ProxyProfile[],
  });
}

export function useAnalyticsSettings() {
  return useQuery({
    queryKey: qk.analyticsSettings,
    queryFn: async (): Promise<AnalyticsSettings> => unwrap(await api.GET("/api/v1/settings/analytics")),
  });
}
