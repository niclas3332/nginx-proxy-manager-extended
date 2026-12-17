import { useInfiniteQuery, useMutation, useQuery } from "@tanstack/react-query";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";
import { useCan } from "../auth/useMe";
import { useHosts } from "../hosts/api";
import type { Monitor, MonitorInput } from "./model";

export type UptimeResult = components["schemas"]["UptimeResultBody"];
export type UptimeIncident = components["schemas"]["UptimeIncidentBody"];
export type HistoryPoint = components["schemas"]["UptimeHistoryPointBody"];
export type UptimeSettings = components["schemas"]["UptimeSettingsBody"];
export type HistoryRange = "24h" | "7d" | "30d" | "90d" | "365d";

/** Lists and the monitor page refetch every 30 s (Ruling 22). */
const refetchInterval = 30_000;

/** A check, save, pause or delete changes the monitor, its results, history and incidents: refetch all uptime data. */
const invalidateUptime = () => queryClient.invalidateQueries({ queryKey: qk.uptime });

/**
 * Checks and pauses reach the database through the uptime writer, which flushes every 2 s (Ruling 16): refetch now
 * (the monitor state is current at once) and again after the flush (results, history, incidents).
 */
const invalidateAfterWriter = async () => {
  setTimeout(() => void invalidateUptime(), 2500);
  await invalidateUptime();
};

export function useMonitors() {
  return useQuery({
    queryKey: qk.uptimeMonitors,
    queryFn: async (): Promise<Monitor[]> => unwrap(await api.GET("/api/v1/uptime/monitors")).monitors ?? [],
    refetchInterval,
  });
}

export function useMonitor(id: string) {
  return useQuery({
    queryKey: qk.uptimeMonitor(id),
    queryFn: async () => unwrap(await api.GET("/api/v1/uptime/monitors/{id}", { params: { path: { id } } })).monitor,
    refetchInterval,
  });
}

/** Creates (id undefined) or replaces a monitor; the state of an existing monitor stays. */
export async function saveMonitor(body: MonitorInput, id: string | undefined): Promise<Monitor> {
  try {
    const res = id
      ? unwrap(await api.PUT("/api/v1/uptime/monitors/{id}", { params: { path: { id } }, body }))
      : unwrap(await api.POST("/api/v1/uptime/monitors", { body }));
    return res.monitor;
  } finally {
    await invalidateUptime();
  }
}

/** DELETE; answers 409 managed_monitor for the default check of a host. */
export function useDeleteMonitor() {
  return useMutation({
    mutationFn: async (id: string) => unwrap(await api.DELETE("/api/v1/uptime/monitors/{id}", { params: { path: { id } } })),
    onSettled: invalidateUptime,
  });
}

/** Pauses (enabled false) or resumes a monitor. Pausing closes an open incident. */
export function useSetMonitorEnabled() {
  return useMutation({
    mutationFn: async ({ id, enabled }: { id: string; enabled: boolean }) => {
      const params = { path: { id } };
      return unwrap(
        enabled
          ? await api.POST("/api/v1/uptime/monitors/{id}/resume", { params })
          : await api.POST("/api/v1/uptime/monitors/{id}/pause", { params }),
      ).monitor;
    },
    onSettled: invalidateAfterWriter,
  });
}

/** Runs the check now (at most 10 per minute, 429 rate_limited). A paused monitor answers state "paused" and stores nothing. */
export function useCheckMonitor() {
  return useMutation({
    mutationFn: async (id: string) => unwrap(await api.POST("/api/v1/uptime/monitors/{id}/check", { params: { path: { id } } })).result,
    onSettled: invalidateAfterWriter,
  });
}

/** The newest stored results (the server's default range: the last 24 hours within the retention). */
export function useResults(id: string, limit = 50) {
  return useQuery({
    queryKey: qk.uptimeResults(id, { limit: String(limit) }),
    queryFn: async (): Promise<UptimeResult[]> =>
      unwrap(await api.GET("/api/v1/uptime/monitors/{id}/results", { params: { path: { id }, query: { limit } } })).results ?? [],
    refetchInterval,
  });
}

/** Hourly (24h, 7d, 30d) or daily (90d, 365d) summaries, oldest first; buckets without checks are left out. */
export function useHistory(id: string, range: HistoryRange) {
  return useQuery({
    queryKey: qk.uptimeHistory(id, range),
    queryFn: async () => unwrap(await api.GET("/api/v1/uptime/monitors/{id}/history", { params: { path: { id }, query: { range } } })),
    refetchInterval,
  });
}

export const incidentsPageSize = 50;

/** Incidents, newest first, in pages of 50; "Load more" continues with next_cursor. */
export function useIncidents({ open = false, monitorId = "" }: { open?: boolean; monitorId?: string }) {
  return useInfiniteQuery({
    queryKey: qk.uptimeIncidents({ open: String(open), monitor_id: monitorId }),
    initialPageParam: "",
    queryFn: async ({ pageParam }) => {
      const query = {
        limit: incidentsPageSize,
        ...(open ? { open: true } : {}),
        ...(monitorId ? { monitor_id: monitorId } : {}),
        ...(pageParam ? { cursor: pageParam } : {}),
      };
      const body = unwrap(await api.GET("/api/v1/uptime/incidents", { params: { query } }));
      return { incidents: body.incidents ?? [], next: body.next_cursor };
    },
    getNextPageParam: (last) => last.next || undefined,
    refetchInterval,
  });
}

/** Needs uptime:read on all resources; enabled false skips the request (host-limited tokens). */
export function useUptimeSettings(enabled = true) {
  return useQuery({
    queryKey: qk.uptimeSettings,
    enabled,
    queryFn: async (): Promise<UptimeSettings> => unwrap(await api.GET("/api/v1/settings/uptime")),
    staleTime: 5 * 60_000,
  });
}

/** Host names by ID, from the hosts list; null when the list is not available (no hosts:read). */
export function useHostNames(): Map<string, string> | null {
  const can = useCan();
  const hosts = useHosts(can("hosts:read"));
  return hosts.data ? new Map(hosts.data.map((h) => [h.id, h.name])) : null;
}
