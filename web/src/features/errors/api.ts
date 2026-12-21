import { queryOptions, useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { api, clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { analyticsRetry } from "../../lib/problem";
import { ikey, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";
import { useLiveFleet, useLivePages, withData, type Selection, type Tagged } from "../fleet/lists";
import { sumErrorSeries } from "../fleet/merge";
import type { components } from "../../api/schema";
import type { ErrorGroup, ErrorIncident, ErrorRow, ErrorSettings, ErrorSettingsInput } from "./model";

type ErrorTimeseries = Omit<components["schemas"]["GetErrorTimeseriesOutputBody"], "$schema">;

/** Lists refetch every 30 s (Ruling 25). */
const refetchInterval = 30_000;

// Error reports come from the analytics database: at most one retry on analytics_unavailable and
// analytics_query_timeout; while a new range or filter loads, the previous answer stays on screen.
const reports = { retry: analyticsRetry, keepPrevious: true as const };

/** The groups answer of one instance as one item (the page needs its total too). */
type GroupsBody = { groups: ErrorGroup[]; total: number };

function pickGroups(b: unknown): GroupsBody[] {
  const body = b as { groups?: ErrorGroup[] | null; total?: number };
  return [{ groups: body.groups ?? [], total: body.total ?? 0 }];
}

/**
 * Groups of the range and filters of every selected instance (params from errorParams), largest first. selection
 * narrows the page's selection (a host filter names one instance). groups carry their instance; instances = the
 * state of every answer (null without a fleet).
 */
export function useErrorGroups(params: Record<string, string>, selection?: Selection) {
  const query = { ...params, limit: "100" };
  const live = useLiveFleet<GroupsBody>("list-error-groups", query, pickGroups, { key: qk.errorGroups(query), refetchInterval, selection, ...reports });
  const items = live.query.data;
  const groups = useMemo<Tagged<ErrorGroup>[] | undefined>(
    () => items?.flatMap((x) => x.groups.map((g) => ({ ...g, _instance: x._instance, _instanceName: x._instanceName }))),
    [items],
  );
  const total = useMemo(() => items?.reduce((n, x) => n + x.total, 0) ?? 0, [items]);
  return { query: live.query, instances: live.instances, groups, total };
}

export const errorsPageSize = 100;

/** Single error rows, newest first, in pages of 100; "Load more" continues with the cursors of each instance. */
export function useErrorRows(params: Record<string, string>, selection?: Selection) {
  return useLivePages<ErrorRow>(
    "list-errors",
    { ...params, limit: String(errorsPageSize) },
    (b) => ((b as { errors?: ErrorRow[] | null }).errors ?? []) as ErrorRow[],
    (r) => Date.parse(r.time),
    {
      key: qk.errors(params),
      selection,
      retry: analyticsRetry,
      keepPrevious: true,
      // After "Load more" the list stays as loaded (no refetch of every page every 30 s) until Refresh or a filter change.
      refetchInterval: (pages) => (pages > 1 ? false : refetchInterval),
    },
  );
}

/** Errors per cause and bucket (params from errorParams), the instances added; enabled false skips the request. */
export function useErrorTimeseries(params: Record<string, string>, enabled = true, selection?: Selection) {
  const live = useLiveFleet<ErrorTimeseries>("get-error-timeseries", params, (b) => [b as ErrorTimeseries], {
    key: qk.errorTimeseries(params),
    enabled,
    refetchInterval,
    selection,
    ...reports,
  });
  const bodies = live.query.data;
  const data = useMemo<ErrorTimeseries | undefined>(() => {
    if (!bodies) return undefined;
    const sum = sumErrorSeries(bodies);
    // Largest cause first (the chart names the first seven).
    const total = (s: { points: { count: number }[] | null }) => (s.points ?? []).reduce((n, p) => n + p.count, 0);
    return bodies.length > 1 ? { ...sum, series: [...(sum.series ?? [])].sort((x, y) => total(y) - total(x)) } : sum;
  }, [bodies]);
  // The query with the added series as its data (status flags are those of the live query).
  return { query: withData(live.query, data), instances: live.instances };
}

export const incidentsPageSize = 50;

/** The first page of one instance's incidents: its newest 200 and where "Load more" continues (empty = no more). */
export type IncidentsPage = { incidents: ErrorIncident[]; next_cursor: string };

/** Picks the first page of one instance's list-error-incidents answer (one item per instance). */
export const pickIncidentsPage = (b: unknown): IncidentsPage[] => {
  const body = b as { incidents?: ErrorIncident[] | null; next_cursor?: string };
  return [{ incidents: body.incidents ?? [], next_cursor: body.next_cursor ?? "" }];
};

/** The newest 200 incidents of this instance, as the fleet cache holds them (the local part of a merged list). */
export const errorIncidentsQuery = queryOptions({
  queryKey: qk.errorIncidents({ open: "false", host: "", limit: "200" }),
  queryFn: async ({ signal }): Promise<IncidentsPage[]> =>
    pickIncidentsPage(unwrap(await api.GET("/api/v1/errors/incidents", { params: { query: { limit: 200 } }, signal }))),
  refetchInterval,
});

/** Spike incidents, newest first, in pages of 50. They live in the config database and work without analytics. */
export function useErrorIncidents({ open = false, host = "" }: { open?: boolean; host?: string }) {
  const inst = useInstance();
  return useInfiniteQuery({
    queryKey: ikey(inst, qk.errorIncidents({ open: String(open), host })),
    initialPageParam: "",
    queryFn: async ({ pageParam, signal }) => {
      const query = {
        limit: incidentsPageSize,
        ...(open ? { open: true } : {}),
        ...(host ? { host } : {}),
        ...(pageParam ? { cursor: pageParam } : {}),
      };
      const body = unwrap(await clientFor(inst).GET("/api/v1/errors/incidents", { params: { query }, signal }));
      return { incidents: (body.incidents ?? []) as ErrorIncident[], next: body.next_cursor };
    },
    getNextPageParam: (last) => last.next || undefined,
    refetchInterval,
  });
}

/** The open incidents of this instance for the dashboard (one page of up to 200; the local part of a merged list). */
export const openErrorIncidentsQuery = queryOptions({
  queryKey: qk.errorIncidents({ open: "true", limit: "200" }),
  queryFn: async ({ signal }): Promise<ErrorIncident[]> =>
    (unwrap(await api.GET("/api/v1/errors/incidents", { params: { query: { open: true, limit: 200 } }, signal })).incidents ?? []) as ErrorIncident[],
  refetchInterval,
});

/** Spike detection settings and the cause table; needs logs:read on all resources (enabled false skips it). */
export function useErrorSettings(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.errorSettings),
    enabled,
    queryFn: async (): Promise<ErrorSettings> => unwrap(await clientFor(inst).GET("/api/v1/settings/errors")),
    staleTime: 5 * 60_000,
  });
}

/** Replaces the spike detection settings. */
export async function saveErrorSettings(body: ErrorSettingsInput, instance: InstanceRef = null): Promise<void> {
  try {
    unwrap(await clientFor(instance).PUT("/api/v1/settings/errors", { body }));
  } finally {
    await invalidateFor(instance, qk.errorSettings);
  }
}

export type BrokenList = components["schemas"]["ListBrokenEndpointsOutputBody"];

/**
 * The open broken endpoints of every selected instance (host = plain host ID for the API, "" = all hosts), one answer
 * per instance (enabled and unavailable_reason count per instance). Refetched every 30 s.
 */
export function useBrokenEndpoints(host: string, selection?: Selection) {
  const query: Record<string, string> = host ? { host } : {};
  return useLiveFleet<BrokenList>("list-broken-endpoints", query, (b) => [b as BrokenList], { key: qk.brokenEndpoints(query), refetchInterval, selection });
}
