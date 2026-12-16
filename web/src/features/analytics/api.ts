import { keepPreviousData, useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { useCan } from "../auth/useMe";
import { useHosts } from "../hosts/api";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { analyticsRetry } from "../../lib/problem";
import { DEFAULT_SERVER } from "./labels";
import { apiParams, type AnalyticsState } from "./state";

export type Summary = components["schemas"]["AnalyticsSummaryBody"];
export type Totals = components["schemas"]["AnalyticsTotalsBody"];
export type Timeseries = components["schemas"]["AnalyticsTimeseriesBody"];
export type Series = components["schemas"]["AnalyticsSeriesBody"];
export type Point = components["schemas"]["AnalyticsPointBody"];
export type Top = components["schemas"]["AnalyticsTopBody"];
export type TopItem = components["schemas"]["AnalyticsTopItemBody"];
/** One stored request (request list, CSV and live stream). */
export type AnalyticsRequest = components["schemas"]["AnalyticsRequestBody"];

export type Dimension = "domains" | "paths" | "referrers" | "browsers" | "os" | "devices" | "countries" | "asns" | "status" | "ips" | "slowest_paths" | "bots";

export const OFF = "analytics_unavailable";
export const TIMEOUT = "analytics_query_timeout";
export const OUTSIDE_RETENTION = "range_outside_raw_retention";

// analyticsRetry: at most one retry on analytics_unavailable and analytics_query_timeout.
// While new data loads (other range or filter, refresh), the cards keep the previous answer instead of a skeleton.
const common = { retry: analyticsRetry, placeholderData: keepPreviousData };

export function useSummary(s: AnalyticsState, now: number) {
  const query = { ...apiParams(s, now), ...(s.compare ? { compare: "previous" } : {}) };
  return useQuery({
    queryKey: qk.analyticsQuery("summary", query),
    queryFn: async ({ signal }): Promise<Summary> => unwrap(await api.GET("/api/v1/analytics/summary", { params: { query }, signal })),
    ...common,
  });
}

export function useTimeseries(s: AnalyticsState, now: number) {
  const query = { ...apiParams(s, now), ...(s.group !== "none" ? { group_by: s.group } : {}) };
  return useQuery({
    queryKey: qk.analyticsQuery("timeseries", query),
    queryFn: async ({ signal }): Promise<Timeseries> => unwrap(await api.GET("/api/v1/analytics/timeseries", { params: { query }, signal })),
    ...common,
  });
}

/** Host ID → host name ("_" = default server); the ID itself while hosts load or without hosts:read. */
export function useHostName(): (id: string) => string {
  const can = useCan();
  const hosts = useHosts(can("hosts:read")).data;
  return useMemo(() => {
    const names = new Map((hosts ?? []).map((h) => [h.id, h.name]));
    return (id: string) => (id === "_" ? DEFAULT_SERVER : (names.get(id) ?? id));
  }, [hosts]);
}

export function useTop(s: AnalyticsState, now: number, dimension: Dimension, limit = 10) {
  const query = { ...apiParams(s, now), limit: String(limit) };
  return useQuery({
    queryKey: qk.analyticsQuery(`top/${dimension}`, query),
    queryFn: async ({ signal }): Promise<Top> =>
      unwrap(await api.GET("/api/v1/analytics/top/{dimension}", { params: { path: { dimension }, query }, signal })),
    ...common,
  });
}

export const requestsPageSize = 100;

/** Raw requests of the range and filters, newest first, in pages of 100 (cursor paging). */
export function useRequests(s: AnalyticsState, now: number) {
  const params = apiParams(s, now);
  return useInfiniteQuery({
    queryKey: qk.analyticsQuery("requests", params),
    initialPageParam: "",
    queryFn: async ({ pageParam, signal }) => {
      const query = { ...params, limit: String(requestsPageSize), ...(pageParam ? { cursor: pageParam } : {}) };
      return unwrap(await api.GET("/api/v1/analytics/requests", { params: { query }, signal }));
    },
    getNextPageParam: (last) => last.next_cursor || undefined,
    ...common,
  });
}

/** Most rows one CSV export contains (the API stops there). */
export const CSV_MAX_ROWS = 100_000;

/** URL of the CSV export with the range and filters of s (same parameters as the request list). */
export function requestsCsvUrl(s: AnalyticsState, now: number): string {
  return `/api/v1/analytics/requests.csv?${new URLSearchParams(apiParams(s, now)).toString()}`;
}

/** Parameters of the live stream: the filters and bots of s; the range does not apply. */
export function liveParams(s: AnalyticsState): Record<string, string> {
  const p = apiParams(s, 0);
  delete p.from;
  delete p.to;
  return p;
}
