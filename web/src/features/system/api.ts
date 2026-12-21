import { useQuery } from "@tanstack/react-query";
import { unwrap } from "../../api/client";
import type { components } from "../../api/schema";
import { ikey, useApi } from "../fleet/instance";
import { useInstance } from "../fleet/context";

export type SystemStatus = components["schemas"]["SystemStatusOutputBody"];
export type SystemSample = components["schemas"]["Sample"];
export type SystemHistory = components["schemas"]["SystemHistoryOutputBody"];
export type SystemRange = "1h" | "24h" | "7d";

/** Status of the current instance (this one or the one of the surrounding provider), refreshed every 10 s. */
export function useSystemStatus() {
  const api = useApi();
  const instance = useInstance();
  return useQuery({
    queryKey: ikey(instance, ["system", "status"]),
    queryFn: async ({ signal }): Promise<SystemStatus> => unwrap(await api.GET("/api/v1/system/status", { signal })),
    refetchInterval: 10_000,
  });
}

/** History of the current instance; refreshed every minute. Disabled without stored history. */
export function useSystemHistory(range: SystemRange, enabled: boolean) {
  const api = useApi();
  const instance = useInstance();
  return useQuery({
    queryKey: ikey(instance, ["system", "history", range]),
    enabled,
    queryFn: async ({ signal }): Promise<SystemHistory> =>
      unwrap(await api.GET("/api/v1/system/history", { params: { query: { range } }, signal })),
    refetchInterval: 60_000,
  });
}
