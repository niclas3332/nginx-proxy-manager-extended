import { queryOptions, useInfiniteQuery, useMutation, useQuery } from "@tanstack/react-query";
import { api, clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";
import { useCan } from "../auth/useMe";
import { ikey, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";
import { useHosts } from "../hosts/api";
import type { Monitor, MonitorInput } from "./model";

export type UptimeResult = components["schemas"]["UptimeResultBody"];
export type UptimeIncident = components["schemas"]["UptimeIncidentBody"];
export type HistoryPoint = components["schemas"]["UptimeHistoryPointBody"];
export type UptimeSettings = components["schemas"]["UptimeSettingsBody"];
export type UptimeSettingsInput = components["schemas"]["UpdateUptimeSettingsInputBody"];
export type UptimeOverview = components["schemas"]["GetUptimeOverviewOutputBody"];
export type StatusPage = components["schemas"]["StatusPageBody"];
export type StatusPageInput = components["schemas"]["StatusPageInputBody"];
export type PublicPage = components["schemas"]["PublicPageBody"];
export type HistoryRange = "24h" | "7d" | "30d" | "90d" | "365d";

/** Lists and the monitor page refetch every 30 s (Ruling 22). */
const refetchInterval = 30_000;

/** A check, save, pause or delete changes the monitor, its results, history and incidents: refetch all uptime data. */
const invalidateUptime = (inst: InstanceRef = null) => invalidateFor(inst, qk.uptime);

/**
 * Checks and pauses reach the database through the uptime writer, which flushes every 2 s (Ruling 16): refetch now
 * (the monitor state is current at once) and again after the flush (results, history, incidents).
 */
const invalidateAfterWriter = async (inst: InstanceRef = null) => {
  setTimeout(() => void invalidateUptime(inst), 2500);
  await invalidateUptime(inst);
};

/** The monitor list of this instance (the local part of a merged list). */
export const monitorsQuery = queryOptions({
  queryKey: qk.uptimeMonitors,
  queryFn: async (): Promise<Monitor[]> => unwrap(await api.GET("/api/v1/uptime/monitors")).monitors ?? [],
  refetchInterval,
});

/** All monitors the caller can read on the current instance; enabled false skips the request (no uptime:read). */
export function useMonitors(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.uptimeMonitors),
    enabled,
    queryFn: async (): Promise<Monitor[]> => unwrap(await clientFor(inst).GET("/api/v1/uptime/monitors")).monitors ?? [],
    refetchInterval,
  });
}

/** Monitors of one host (also the user monitors bound to it) on the current instance. */
export function useHostMonitors(hostId: string) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.uptimeHostMonitors(hostId)),
    queryFn: async (): Promise<Monitor[]> =>
      unwrap(await clientFor(inst).GET("/api/v1/uptime/monitors", { params: { query: { host_id: hostId } } })).monitors ?? [],
    refetchInterval,
  });
}

export function useMonitor(id: string) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.uptimeMonitor(id)),
    queryFn: async () => unwrap(await clientFor(inst).GET("/api/v1/uptime/monitors/{id}", { params: { path: { id } } })).monitor,
    refetchInterval,
  });
}

/** Creates (id undefined) or replaces a monitor; the state of an existing monitor stays. */
export async function saveMonitor(body: MonitorInput, id: string | undefined, instance: InstanceRef = null): Promise<Monitor> {
  const client = clientFor(instance);
  try {
    const res = id
      ? unwrap(await client.PUT("/api/v1/uptime/monitors/{id}", { params: { path: { id } }, body }))
      : unwrap(await client.POST("/api/v1/uptime/monitors", { body }));
    return res.monitor;
  } finally {
    await invalidateUptime(instance);
  }
}

/** Reports whether a query belongs to one monitor: the monitor, its results and history, or its incident list. */
function ofMonitor(key: readonly unknown[], id: string, instance: InstanceRef): boolean {
  // Another instance's keys start with ["i", id]; a key of this instance never does.
  if (instance === null ? key[0] === "i" : key[0] !== "i" || key[1] !== instance) return false;
  const k = instance === null ? key : key.slice(2);
  if (k[1] === "monitors") return k[2] === id;
  return k[1] === "incidents" && (k[2] as { monitor_id?: string } | undefined)?.monitor_id === id;
}

/**
 * DELETE; answers 409 managed_monitor for the default check of a host. The queries of the deleted monitor are not
 * refetched (they would answer 404 while its page is still open); the caller navigates away. Status pages that
 * listed it change too.
 */
export function useDeleteMonitor() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (id: string) => unwrap(await clientFor(inst).DELETE("/api/v1/uptime/monitors/{id}", { params: { path: { id } } })),
    // After a success the caller navigates away first and then calls invalidateAfterMonitorDeleted.
    onError: () => Promise.all([invalidateUptime(inst), invalidateFor(inst, qk.statusPages)]),
  });
}

/** Refreshes the lists after a monitor was deleted, but not the queries of the deleted monitor itself (they would answer 404). */
export function invalidateAfterMonitorDeleted(id: string, instance: InstanceRef = null) {
  return Promise.all([
    queryClient.invalidateQueries({ queryKey: ikey(instance, qk.uptime), predicate: (q) => !ofMonitor(q.queryKey, id, instance) }),
    // The merged lists live under the plain key.
    instance !== null && queryClient.invalidateQueries({ queryKey: qk.uptime }),
    invalidateFor(instance, qk.statusPages),
  ]);
}

/** Pauses (enabled false) or resumes a monitor. Pausing closes an open incident. */
export function useSetMonitorEnabled() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async ({ id, enabled }: { id: string; enabled: boolean }) => {
      const params = { path: { id } };
      const client = clientFor(inst);
      return unwrap(
        enabled
          ? await client.POST("/api/v1/uptime/monitors/{id}/resume", { params })
          : await client.POST("/api/v1/uptime/monitors/{id}/pause", { params }),
      ).monitor;
    },
    onSettled: () => invalidateAfterWriter(inst),
  });
}

/** Runs the check now (at most 10 per minute, 429 rate_limited). A paused monitor answers state "paused" and stores nothing. */
export function useCheckMonitor() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (id: string) => unwrap(await clientFor(inst).POST("/api/v1/uptime/monitors/{id}/check", { params: { path: { id } } })).result,
    onSettled: () => invalidateAfterWriter(inst),
  });
}

/** The newest stored results (the server's default range: the last 24 hours within the retention). */
export function useResults(id: string, limit = 50) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.uptimeResults(id, { limit: String(limit) })),
    queryFn: async (): Promise<UptimeResult[]> =>
      unwrap(await clientFor(inst).GET("/api/v1/uptime/monitors/{id}/results", { params: { path: { id }, query: { limit } } })).results ?? [],
    refetchInterval,
  });
}

/** Hourly (24h, 7d, 30d) or daily (90d, 365d) summaries, oldest first; buckets without checks are left out. */
export function useHistory(id: string, range: HistoryRange) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.uptimeHistory(id, range)),
    queryFn: async () => unwrap(await clientFor(inst).GET("/api/v1/uptime/monitors/{id}/history", { params: { path: { id }, query: { range } } })),
    refetchInterval,
  });
}

export const incidentsPageSize = 50;

/** Incidents, newest first, in pages of 50; "Load more" continues with next_cursor. */
export function useIncidents({ open = false, monitorId = "" }: { open?: boolean; monitorId?: string }) {
  const inst = useInstance();
  return useInfiniteQuery({
    queryKey: ikey(inst, qk.uptimeIncidents({ open: String(open), monitor_id: monitorId })),
    initialPageParam: "",
    queryFn: async ({ pageParam }) => {
      const query = {
        limit: incidentsPageSize,
        ...(open ? { open: true } : {}),
        ...(monitorId ? { monitor_id: monitorId } : {}),
        ...(pageParam ? { cursor: pageParam } : {}),
      };
      const body = unwrap(await clientFor(inst).GET("/api/v1/uptime/incidents", { params: { query } }));
      return { incidents: body.incidents ?? [], next: body.next_cursor };
    },
    getNextPageParam: (last) => last.next || undefined,
    refetchInterval,
  });
}

/** Needs uptime:read on all resources; enabled false skips the request (host-limited tokens). */
export function useUptimeSettings(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.uptimeSettings),
    enabled,
    queryFn: async (): Promise<UptimeSettings> => unwrap(await clientFor(inst).GET("/api/v1/settings/uptime")),
    staleTime: 5 * 60_000,
  });
}

/** Replaces the settings. Turning default checks on creates the missing monitors, so all uptime data is refetched. */
export async function saveUptimeSettings(body: UptimeSettingsInput, instance: InstanceRef = null): Promise<void> {
  try {
    unwrap(await clientFor(instance).PUT("/api/v1/settings/uptime", { body }));
  } finally {
    await Promise.all([invalidateFor(instance, qk.uptimeSettings), invalidateUptime(instance)]);
  }
}

/** Monitors per state, open incidents and the down monitors (API tokens: only the monitors they can read). */
export function useUptimeOverview(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.uptimeOverview),
    enabled,
    queryFn: async (): Promise<UptimeOverview> => unwrap(await clientFor(inst).GET("/api/v1/uptime/overview")),
    refetchInterval,
  });
}

/** The status page list of this instance (the local part of a merged list). */
export const statusPagesQuery = queryOptions({
  queryKey: qk.statusPages,
  queryFn: async (): Promise<StatusPage[]> => unwrap(await api.GET("/api/v1/status-pages")).status_pages ?? [],
  refetchInterval,
});

/** Status pages need uptime:read on all resources. */
export function useStatusPages(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.statusPages),
    enabled,
    queryFn: async (): Promise<StatusPage[]> => unwrap(await clientFor(inst).GET("/api/v1/status-pages")).status_pages ?? [],
    refetchInterval,
  });
}

/** The page and public, what its visitors see now (the public page itself may show it up to 60 s later). */
export function useStatusPage(id: string) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.statusPage(id)),
    queryFn: async () => unwrap(await clientFor(inst).GET("/api/v1/status-pages/{id}", { params: { path: { id } } })),
    refetchInterval,
  });
}

const invalidateStatusPages = (inst: InstanceRef = null) => invalidateFor(inst, qk.statusPages);

/** Creates (id undefined) or replaces a status page. */
export async function saveStatusPage(body: StatusPageInput, id: string | undefined, instance: InstanceRef = null): Promise<StatusPage> {
  const client = clientFor(instance);
  try {
    const res = id
      ? unwrap(await client.PUT("/api/v1/status-pages/{id}", { params: { path: { id } }, body }))
      : unwrap(await client.POST("/api/v1/status-pages", { body }));
    return res.status_page;
  } finally {
    await invalidateStatusPages(instance);
  }
}

/** DELETE; the status host stays and answers 404 until it gets another page. */
export function useDeleteStatusPage() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (id: string) => unwrap(await clientFor(inst).DELETE("/api/v1/status-pages/{id}", { params: { path: { id } } })),
    onSettled: (_data, error, id) => {
      const skip = inst === null ? 1 : 3;
      return Promise.all([
        queryClient.invalidateQueries({ queryKey: ikey(inst, qk.statusPages), predicate: (q) => error !== null || q.queryKey[skip] !== id }),
        inst !== null && queryClient.invalidateQueries({ queryKey: qk.statusPages, predicate: (q) => q.queryKey[1] !== id }),
      ]);
    },
  });
}

/** Host names by ID, from the hosts list; null when the list is not available (no hosts:read). */
export function useHostNames(): Map<string, string> | null {
  const can = useCan();
  const hosts = useHosts(can("hosts:read"));
  return hosts.data ? new Map(hosts.data.map((h) => [h.id, h.name])) : null;
}

/** Domains of each host by ID, from the hosts list; null when the list is not available (no hosts:read). */
export function useHostDomains(): Map<string, string[]> | null {
  const can = useCan();
  const hosts = useHosts(can("hosts:read"));
  return hosts.data ? new Map(hosts.data.map((h) => [h.id, h.domains ?? []])) : null;
}
