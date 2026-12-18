import { useMutation, useQuery } from "@tanstack/react-query";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";

export type CrowdSecSettings = components["schemas"]["CrowdSecSettingsBody"];
export type CrowdSecSettingsInput = components["schemas"]["UpdateCrowdSecSettingsInputBody"];
export type CrowdSecStatus = components["schemas"]["CrowdSecStatusBody"];

export function useCrowdSecSettings(enabled = true) {
  return useQuery({
    queryKey: qk.crowdsecSettings,
    enabled,
    queryFn: async (): Promise<CrowdSecSettings> => unwrap(await api.GET("/api/v1/settings/crowdsec")),
  });
}

export async function saveCrowdSecSettings(body: CrowdSecSettingsInput) {
  try {
    return unwrap(await api.PUT("/api/v1/settings/crowdsec", { body }));
  } finally {
    await queryClient.invalidateQueries({ queryKey: qk.crowdsecSettings });
    await queryClient.invalidateQueries({ queryKey: qk.crowdsecStatus });
  }
}

/** Refetched every 15 s: the sync runs in the background. */
export function useCrowdSecStatus(enabled = true) {
  return useQuery({
    queryKey: qk.crowdsecStatus,
    enabled,
    refetchInterval: 15_000,
    queryFn: async (): Promise<CrowdSecStatus> => unwrap(await api.GET("/api/v1/crowdsec/status")),
  });
}

export function useSyncCrowdSec() {
  return useMutation({
    mutationFn: async () => unwrap(await api.POST("/api/v1/crowdsec/sync")),
    onSettled: () => queryClient.invalidateQueries({ queryKey: qk.crowdsecStatus }),
  });
}

export function useCrowdSecDecisions(ip: string) {
  return useQuery({
    queryKey: qk.crowdsecDecisions(ip),
    queryFn: async () =>
      unwrap(await api.GET("/api/v1/crowdsec/decisions", { params: { query: { ...(ip && { ip }), limit: 200 } } })),
  });
}
