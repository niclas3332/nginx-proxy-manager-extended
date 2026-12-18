import { useMutation, useQuery } from "@tanstack/react-query";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";
import type { Certificate } from "../../lib/certs";
import { analyticsRetry } from "../../lib/problem";

export { useAccessLists, type AccessList } from "../access-lists/api";
export { useNetworks, type Network } from "../networks/api";
export { useProxyProfiles, type ProxyProfile } from "../proxy-profiles/api";

export type Host = components["schemas"]["HostBody"];
export type HostInput = components["schemas"]["HostInputBody"];
export type HostChange = components["schemas"]["HostChangeBody"];
/** GET /settings/analytics; stored_invalid: the stored settings were unreadable and nothing is stored until a save. */
export type AnalyticsSettings =
  components["schemas"]["AnalyticsSettingsOutputBody"];

function invalidateHosts() {
  return queryClient.invalidateQueries({ queryKey: qk.hosts });
}

export function useHosts(enabled = true) {
  return useQuery({
    queryKey: qk.hosts,
    enabled,
    queryFn: async () => unwrap(await api.GET("/api/v1/hosts")).hosts ?? [],
  });
}

export function useHost(id: string) {
  return useQuery({
    queryKey: qk.host(id),
    queryFn: async () =>
      unwrap(await api.GET("/api/v1/hosts/{id}", { params: { path: { id } } }))
        .host,
  });
}

/** Creates (id undefined) or replaces a host. dryRun only renders the nginx diff; nothing is saved. */
export async function saveHost(
  body: HostInput,
  id: string | undefined,
  dryRun: boolean,
): Promise<HostChange> {
  const query = { dry_run: dryRun };
  try {
    return id
      ? unwrap(
          await api.PUT("/api/v1/hosts/{id}", {
            params: { path: { id }, query },
            body,
          }),
        )
      : unwrap(await api.POST("/api/v1/hosts", { params: { query }, body }));
  } finally {
    // Also after an error: nginx_reload_failed means the change is saved.
    if (!dryRun) await invalidateHosts();
  }
}

export function useSetHostEnabled() {
  return useMutation({
    mutationFn: async ({ id, enabled }: { id: string; enabled: boolean }) => {
      const params = { params: { path: { id } } };
      return unwrap(
        enabled
          ? await api.POST("/api/v1/hosts/{id}/enable", params)
          : await api.POST("/api/v1/hosts/{id}/disable", params),
      );
    },
    onSettled: invalidateHosts,
  });
}

export function useDeleteHost() {
  return useMutation({
    mutationFn: async (id: string) =>
      unwrap(
        await api.DELETE("/api/v1/hosts/{id}", { params: { path: { id } } }),
      ),
    onSettled: invalidateHosts,
  });
}

// Lists the host form picks from. A missing permission (403) leaves the list empty; the form says so.

export function useCertificates() {
  return useQuery({
    queryKey: qk.certificates,
    queryFn: async (): Promise<Certificate[]> =>
      unwrap(await api.GET("/api/v1/certificates")).certificates ?? [],
  });
}

/** enabled false skips the request (no analytics:read). */
export function useAnalyticsSettings(enabled = true) {
  return useQuery({
    queryKey: qk.analyticsSettings,
    enabled,
    queryFn: async (): Promise<AnalyticsSettings> =>
      unwrap(await api.GET("/api/v1/settings/analytics")),
    retry: analyticsRetry,
  });
}
