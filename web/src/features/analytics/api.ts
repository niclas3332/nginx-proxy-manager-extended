import { useQueries, useQuery, type UseQueryResult } from "@tanstack/react-query";
import { useMemo } from "react";
import { ApiError } from "../../api/client";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { analyticsRetry } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { instanceUrl, selectionRef, type InstanceRef } from "../fleet/instance";
import { useFleetInstances, useLiveFleet, useLivePages, useMergedList, useSelection, withData, type ListInstance, type LiveOpId, type Selection, type Tagged } from "../fleet/lists";
import { sumSeries, sumSummary, sumTop, sumValues, type ValueItem } from "../fleet/merge";
import { groupNotes, instanceSetLabel } from "../fleet/notes";
import { analyticsSettingsQuery, hostsQuery, type Host } from "../hosts/api";
import { DEFAULT_SERVER } from "./labels";
import { apiParams, DAY_MS, filterSelection, parseScopedId, queryString, resolveRange, type AnalyticsParams, type AnalyticsState } from "./state";

export type Summary = components["schemas"]["AnalyticsSummaryBody"];
export type Totals = components["schemas"]["AnalyticsTotalsBody"];
export type Timeseries = components["schemas"]["AnalyticsTimeseriesBody"];
export type Series = components["schemas"]["AnalyticsSeriesBody"];
export type Point = components["schemas"]["AnalyticsPointBody"];
export type Top = components["schemas"]["AnalyticsTopBody"];
export type TopItem = components["schemas"]["AnalyticsTopItemBody"];
export type Values = components["schemas"]["AnalyticsValuesBody"];
/** One stored request (request list, CSV and live stream). */
export type AnalyticsRequest = components["schemas"]["AnalyticsRequestBody"];
/** A request that may come from another instance (rows of a fleet carry the instance). */
export type FleetRequest = AnalyticsRequest & { _instance?: InstanceRef; _instanceName?: string };

export type Dimension = "domains" | "paths" | "referrers" | "browsers" | "os" | "devices" | "countries" | "asns" | "status" | "ips" | "slowest_paths" | "bots";

export const OFF = "analytics_unavailable";
export const TIMEOUT = "analytics_query_timeout";
export const OUTSIDE_RETENTION = "range_outside_raw_retention";

// analyticsRetry: at most one retry on analytics_unavailable and analytics_query_timeout.
// While new data loads (other range or filter, refresh), the cards keep the previous answer instead of a skeleton.
const common = { retry: analyticsRetry, keepPrevious: true };

/** The query result of an analytics card plus the state of every instance (null without a fleet). */
export type AnalyticsResult<M> = UseQueryResult<M> & { instances: ListInstance[] | null };

/** The error of a read in which no instance answered: the shared code of their errors, the names in the detail. */
export function noAnswer(instances: ListInstance[] | null): ApiError | null {
  if (!instances || instances.length === 0 || !instances.every((i) => i.error)) return null;
  const codes = new Set(instances.map((i) => i.error));
  return new ApiError({
    status: 503,
    code: codes.size === 1 ? (instances[0].error as string) : "instance_unavailable",
    detail: groupNotes(instances.map((i) => ({ name: i.name, text: i.error ?? "" })))
      .map((g) => `${instanceSetLabel(g.names, instances.length)}: ${g.text}`)
      .join("; "),
  });
}

/** True when analytics storage is off: this instance answered analytics_unavailable, or every instance did. */
export function analyticsOff(error: unknown, instances: ListInstance[] | null): boolean {
  if (instances && instances.length > 0) return instances.every((i) => i.error === OFF);
  return error instanceof ApiError && error.problem.code === OFF;
}

/**
 * One analytics read over the selected instances (a host filter that names an instance narrows it to that one) and
 * the merge of their answers. Without a fleet it is the plain local query under the page's own key.
 *
 * A fleet answer can hold no body at all: every instance is still pending (none answered within the controller's
 * budget; asked again in about 2 s) or failed. The result is then never a success without data (the cards would read
 * the fields of undefined): pending while an instance is pending (or the instance states are not read yet), else the
 * error of noAnswer. The instance states stay in instances for InstanceBanners.
 */
export function useAnalyticsLive<T, M>(
  op: LiveOpId,
  key: readonly unknown[],
  query: AnalyticsParams,
  selection: Selection | undefined,
  pick: (body: unknown) => T[],
  merge: (items: Tagged<T>[], several: boolean) => M,
  opts: { refetchInterval?: number | false | ((q: { state: { error: Error | null } }) => number | false); enabled?: boolean } = {},
): AnalyticsResult<M> {
  const remote = useFleetInstances().isController;
  const { query: q, instances } = useLiveFleet(op, query, pick, { key, selection, ...common, ...opts });
  const items = q.data;
  const data = useMemo(() => (items && (items.length > 0 || !remote) ? merge(items, remote) : undefined), [items, remote]); // eslint-disable-line react-hooks/exhaustive-deps
  const result = withData(q, data) as UseQueryResult<M>;
  let out = result;
  if (!q.isPending && !q.isError && data === undefined) {
    const failed = remote ? emptyFleetError(instances) : null;
    out = failed
      ? ({ ...result, data: undefined, error: failed, isError: true, isSuccess: false, status: "error" } as UseQueryResult<M>)
      : ({ ...result, data: undefined, isPending: true, isLoading: q.isFetching, isSuccess: false, status: "pending" } as UseQueryResult<M>);
  }
  return Object.assign(out, { instances }) as AnalyticsResult<M>;
}

/**
 * The error of a fleet answer without any body: null while an instance is pending or the instance states are not
 * read yet (the result stays pending), else the error of noAnswer (no instances at all: instance_unavailable).
 */
export function emptyFleetError(instances: ListInstance[] | null): ApiError | null {
  if (!instances || instances.some((i) => i.state === "pending")) return null;
  return noAnswer(instances) ?? new ApiError({ status: 503, code: "instance_unavailable", detail: "No instance answered." });
}

export const bodies = <T,>(b: unknown): T[] => [b as T];
export const sameSource = (list: string[]) => (new Set(list).size > 1 ? "mixed" : (list[0] ?? "raw"));

export function useSummary(s: AnalyticsState, now: number) {
  const query = { ...apiParams(s, now), ...(s.compare ? { compare: "previous" } : {}) };
  // hidden: some traffic class was left out on any instance.
  return useAnalyticsLive("get-analytics-summary", qk.analyticsQuery("summary", query), query, filterSelection(s.filters), bodies<Summary>, (items) =>
    items.length === 1 ? items[0] : ({ ...sumSummary(items), hidden: items.some((b) => b.hidden) || undefined } as Summary),
  );
}

export function useTimeseries(s: AnalyticsState, now: number) {
  const query = { ...apiParams(s, now), ...(s.group !== "none" ? { group_by: s.group } : {}) };
  // Series keys of a fleet carry their instance ("<instance ID or local>:<host ID>"), so two instances never mix.
  return useAnalyticsLive(
    "get-analytics-timeseries",
    qk.analyticsQuery("timeseries", query),
    query,
    filterSelection(s.filters),
    bodies<Timeseries>,
    (items, remote) => (remote ? sumSeries(items.map((b) => ({ ref: b._instance, name: b._instanceName, body: b }))) : items[0]) as Timeseries,
  );
}

/**
 * Host key → label ("_" = default server). Keys are the host ID of this instance or "<instance>:<id>" (also
 * "local:<id>"); with several instances selected the label names the instance. The key itself while hosts load.
 */
export function useHostName(): (id: string) => string {
  const can = useCan();
  const fleet = useFleetInstances();
  const sel = useSelection();
  const { query } = useMergedList({
    op: "list-hosts",
    local: hostsQuery,
    pick: (b) => (b as { hosts?: Host[] | null }).hosts ?? [],
    enabled: can("hosts:read"),
  });
  const hosts = query.data;
  const several = fleet.isController && sel.value === "all";
  return useMemo(() => {
    const names = new Map((hosts ?? []).map((h) => [`${h._instance ?? "local"}:${h.id}`, several ? `${h.name} · ${h._instanceName}` : h.name]));
    return (id: string) => {
      if (id === "_") return DEFAULT_SERVER;
      const p = parseScopedId(id);
      if (p.id === "_") return several && id.includes(":") ? `${DEFAULT_SERVER} · ${fleet.nameOf(p.instance)}` : DEFAULT_SERVER;
      return names.get(`${p.instance ?? "local"}:${p.id}`) ?? id;
    };
  }, [hosts, several, fleet]);
}

/** The host key of a row of a fleet: its host ID, with the instance in front for another instance. */
export function rowHostKey(r: { host_id: string; _instance?: InstanceRef }): string {
  return r._instance && r.host_id !== "_" ? `${r._instance}:${r.host_id}` : r.host_id;
}

export function useTop(s: AnalyticsState, now: number, dimension: Dimension, limit = 10) {
  const query = { ...apiParams(s, now), limit: String(limit) };
  return useAnalyticsLive(
    "get-analytics-top",
    qk.analyticsQuery(`top/${dimension}`, query),
    { ...query, dimension },
    filterSelection(s.filters),
    bodies<Top>,
    (items): Top => {
      if (items.length === 1) return items[0];
      return {
        ...items[0],
        from: Math.min(...items.map((b) => b.from)),
        to: Math.max(...items.map((b) => b.to)),
        source: sameSource(items.map((b) => b.source)),
        items: sumTop(items.map((b) => b.items)).slice(0, limit),
      };
    },
  );
}

/** Most suggestions the filter builder shows. */
export const VALUES_LIMIT = 20;

/**
 * Value suggestions of a condition field (get-analytics-values of dimension, keys containing q) within the range and
 * the filters of s; every selected instance summed per key. enabled false asks nothing.
 */
export function useValues(s: AnalyticsState, now: number, dimension: string, q: string, enabled: boolean) {
  const query: AnalyticsParams = { ...apiParams(s, now), limit: String(VALUES_LIMIT), ...(q ? { q } : {}) };
  return useAnalyticsLive(
    "get-analytics-values",
    qk.analyticsQuery(`values/${dimension}`, query),
    { ...query, dimension },
    filterSelection(s.filters),
    bodies<Values>,
    (items): { items: ValueItem[]; source: string } =>
      items.length === 1
        ? { items: items[0].items ?? [], source: items[0].source }
        : { items: sumValues(items.map((b) => b.items)).slice(0, VALUES_LIMIT), source: sameSource(items.map((b) => b.source)) },
    { enabled },
  );
}

export const requestsPageSize = 100;

/** Raw requests of the range and filters, newest first, in pages of 100 (cursor paging); all selected instances merged by time. */
export function useRequests(s: AnalyticsState, now: number) {
  const params = apiParams(s, now);
  const query = { ...params, limit: String(requestsPageSize) };
  const pages = useLivePages<AnalyticsRequest>("list-analytics-requests", query, (b) => (b as { items?: AnalyticsRequest[] | null }).items ?? [], (r) => r.ts, {
    key: qk.analyticsQuery("requests", params),
    selection: filterSelection(s.filters),
    ...common,
  });
  return pages;
}

/** Where a CSV export of s comes from: one instance (the host filter's, else the selected one) or "all" (every instance). */
export type ExportInstance = InstanceRef | "all";

/** The instance a CSV export of s comes from: the host filter's instance, else the selected one; "all" = several. */
export function useExportInstance(s: AnalyticsState): ExportInstance {
  const sel = useSelection();
  const fleet = useFleetInstances();
  if (!fleet.isController) return null;
  return selectionRef(filterSelection(s.filters) ?? sel.value) ?? "all";
}

/** The raw retention (days) of the one selected instance; undefined while loading or with several instances. */
export function useRawDays(s: AnalyticsState): number | undefined {
  const ref = useExportInstance(s);
  const one = ref !== "all";
  const q = useQuery(analyticsSettingsQuery(one ? ref : null, one));
  return one ? q.data?.raw_retention_days : undefined;
}

/** An instance the fleet CSV export leaves out because its raw retention starts after the range start. */
export type RetentionLeftOut = { name: string; days: number };

/**
 * The fleet CSV export under All: the instances that answer (this one and every instance that is not offline), and
 * those of them whose raw retention (their analytics settings, cached per instance) starts after the range start of
 * s; the export leaves those out. enabled false asks nothing.
 */
export function useRetentionLeftOut(s: AnalyticsState, now: number, enabled: boolean): { sources: number; leftOut: RetentionLeftOut[] } {
  const fleet = useFleetInstances();
  const sources: { ref: InstanceRef; name: string }[] = enabled
    ? [
        { ref: null, name: fleet.localName },
        ...fleet.instances.filter((i) => i.state !== "offline" && i.state !== "connecting").map((i) => ({ ref: i.id as InstanceRef, name: i.name })),
      ]
    : [];
  const results = useQueries({ queries: sources.map((src) => analyticsSettingsQuery(src.ref, enabled)) });
  const { from } = resolveRange(s, now);
  const leftOut: RetentionLeftOut[] = [];
  sources.forEach((src, i) => {
    const days = results[i]?.data?.raw_retention_days;
    if (days !== undefined && from < now - days * DAY_MS) leftOut.push({ name: src.name, days });
  });
  return { sources: sources.length, leftOut };
}

/** Most rows one CSV export contains (the API stops there). */
export const CSV_MAX_ROWS = 100_000;

/**
 * URL of the CSV export with the range and filters of s (same parameters as the request list). "all" is the fleet
 * export: the rows of every instance in one file, with the instance as last column.
 */
export function requestsCsvUrl(s: AnalyticsState, now: number, instance: ExportInstance = null): string {
  const query = queryString(apiParams(s, now));
  if (instance === "all") return `/api/v1/fleet/analytics/requests.csv?${query}`;
  return instanceUrl(instance, `/api/v1/analytics/requests.csv?${query}`);
}

/** Parameters of the live stream: the filters, bots and traffic of s (the host filter as the plain ID); the range does not apply. */
export function liveParams(s: AnalyticsState): AnalyticsParams {
  const p = apiParams(s, 0);
  delete p.from;
  delete p.to;
  return p;
}
