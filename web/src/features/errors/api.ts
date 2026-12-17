import { keepPreviousData, useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import { analyticsRetry } from "../../lib/problem";
import type { ErrorGroup, ErrorIncident, ErrorRow, ErrorSettings, ErrorSettingsInput } from "./model";

/** Lists refetch every 30 s (Ruling 25). */
const refetchInterval = 30_000;

// Error reports come from the analytics database: at most one retry on analytics_unavailable and
// analytics_query_timeout; while a new range or filter loads, the previous answer stays on screen.
const reports = { retry: analyticsRetry, placeholderData: keepPreviousData, refetchInterval };

/** Groups of the range and filters, largest first (params from errorParams). */
export function useErrorGroups(params: Record<string, string>) {
  const query = { ...params, limit: "100" };
  return useQuery({
    queryKey: qk.errorGroups(query),
    queryFn: async ({ signal }): Promise<{ groups: ErrorGroup[]; total: number }> => {
      const body = unwrap(await api.GET("/api/v1/errors/groups", { params: { query: { ...query, limit: 100 } }, signal }));
      return { groups: body.groups ?? [], total: body.total };
    },
    ...reports,
  });
}

export const errorsPageSize = 100;

/** Single error rows, newest first, in pages of 100; "Load more" continues with next_cursor. */
export function useErrorRows(params: Record<string, string>) {
  return useInfiniteQuery({
    queryKey: qk.errors(params),
    initialPageParam: "",
    queryFn: async ({ pageParam, signal }) => {
      const query = { ...params, limit: errorsPageSize, ...(pageParam ? { cursor: pageParam } : {}) };
      const body = unwrap(await api.GET("/api/v1/errors", { params: { query }, signal }));
      return { errors: (body.errors ?? []) as ErrorRow[], next: body.next_cursor };
    },
    getNextPageParam: (last) => last.next || undefined,
    ...reports,
    // After "Load more" the list stays as loaded (no refetch of every page every 30 s) until Refresh or a filter change.
    refetchInterval: (q) => ((q.state.data?.pages.length ?? 0) > 1 ? false : refetchInterval),
  });
}

/** Errors per cause and bucket (params from errorParams); enabled false skips the request. */
export function useErrorTimeseries(params: Record<string, string>, enabled = true) {
  return useQuery({
    queryKey: qk.errorTimeseries(params),
    enabled,
    queryFn: async ({ signal }) => unwrap(await api.GET("/api/v1/errors/timeseries", { params: { query: params }, signal })),
    ...reports,
  });
}

export const incidentsPageSize = 50;

/** Spike incidents, newest first, in pages of 50. They live in the config database and work without analytics. */
export function useErrorIncidents({ open = false, host = "" }: { open?: boolean; host?: string }) {
  return useInfiniteQuery({
    queryKey: qk.errorIncidents({ open: String(open), host }),
    initialPageParam: "",
    queryFn: async ({ pageParam, signal }) => {
      const query = {
        limit: incidentsPageSize,
        ...(open ? { open: true } : {}),
        ...(host ? { host } : {}),
        ...(pageParam ? { cursor: pageParam } : {}),
      };
      const body = unwrap(await api.GET("/api/v1/errors/incidents", { params: { query }, signal }));
      return { incidents: (body.incidents ?? []) as ErrorIncident[], next: body.next_cursor };
    },
    getNextPageParam: (last) => last.next || undefined,
    refetchInterval,
  });
}

/** The open incidents for the dashboard (one page of up to 200); enabled false skips the request. */
export function useOpenErrorIncidents(enabled: boolean) {
  const query = { open: true, limit: 200 };
  return useQuery({
    queryKey: qk.errorIncidents({ open: "true", limit: "200" }),
    enabled,
    queryFn: async ({ signal }): Promise<ErrorIncident[]> =>
      unwrap(await api.GET("/api/v1/errors/incidents", { params: { query }, signal })).incidents ?? [],
    refetchInterval,
  });
}

/** Spike detection settings and the cause table; needs logs:read on all resources (enabled false skips it). */
export function useErrorSettings(enabled = true) {
  return useQuery({
    queryKey: qk.errorSettings,
    enabled,
    queryFn: async (): Promise<ErrorSettings> => unwrap(await api.GET("/api/v1/settings/errors")),
    staleTime: 5 * 60_000,
  });
}

/** Replaces the spike detection settings. */
export async function saveErrorSettings(body: ErrorSettingsInput): Promise<void> {
  try {
    unwrap(await api.PUT("/api/v1/settings/errors", { body }));
  } finally {
    await queryClient.invalidateQueries({ queryKey: qk.errorSettings });
  }
}
