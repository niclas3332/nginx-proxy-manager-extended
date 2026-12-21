import { queryOptions, useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { api, clientFor, unwrap } from "../../../api/client";
import { qk } from "../../../api/keys";
import { queryClient } from "../../../api/queryClient";
import type { components } from "../../../api/schema";
import { problemCode } from "../../../lib/problem";
import { useCan } from "../../auth/useMe";
import type { InstanceRef } from "../../fleet/context";
import { useFleetInstances, useLiveFleet, useSelection, withData, type Tagged } from "../../fleet/lists";
import { sumSplit } from "../../fleet/merge";
import { bodies, useAnalyticsLive } from "../api";
import { apiParams, filterSelection } from "../state";
import { segmentSelection, segmentToState, type Segment, type SegmentInput } from "./model";

/** A saved filter with the instance that stores it (fleet saved filters live on the controller: null). */
export type FleetSegment = Tagged<Segment>;

export type Split = components["schemas"]["AnalyticsSplitBody"];

/** Every saved filter of this instance (on a controller also the fleet ones), oldest first. */
export const segmentsQuery = queryOptions({
  queryKey: qk.analyticsSegments,
  queryFn: async ({ signal }): Promise<Segment[]> => unwrap(await api.GET("/api/v1/analytics/segments", { signal })).segments ?? [],
  staleTime: 30_000,
});

const pickSegments = (b: unknown): Segment[] => (b as { segments?: Segment[] | null }).segments ?? [];

/**
 * The saved filters of the selected instances (list-analytics-segments, live), each tagged with the instance that
 * stores it; asked only with analytics:read on all resources (the API needs it). Not a controller: this instance's
 * list. Controller with All: its own list (fleet and local ones) and the local ones of every instance; with this
 * instance: its own list; with another instance: the fleet ones of this controller (they run there too) and the
 * instance's own. instances: the state of every asked instance (InstanceBanners).
 */
export function useSegments() {
  const can = useCan();
  const fleet = useFleetInstances();
  const sel = useSelection();
  const allowed = can("analytics:read", "*");
  const other = fleet.isController && sel.value !== "all" && sel.value !== "local";
  const live = useLiveFleet<Segment>("list-analytics-segments", {}, pickSegments, { key: [...qk.analyticsSegments, "live"], enabled: allowed });
  const own = useQuery({ ...segmentsQuery, enabled: allowed && other });
  const { localName } = fleet;
  const data = useMemo<FleetSegment[] | undefined>(() => {
    if (!other) return live.query.data;
    if (!live.query.data || !own.data) return undefined;
    const shared = own.data.filter((s) => s.fleet).map((s) => ({ ...s, _instance: null, _instanceName: localName }));
    return [...shared, ...live.query.data];
  }, [other, live.query.data, own.data, localName]);
  const merged = withData(live.query, data);
  // With another instance selected, the controller's own list is part of the answer too.
  const query =
    other && merged.data === undefined && (own.isPending || own.isError)
      ? ({ ...merged, isPending: !own.isError && !merged.isError, isError: own.isError || merged.isError, error: merged.error ?? own.error } as typeof merged)
      : merged;
  return { query, instances: live.instances, allowed, canWrite: can("settings:write", "*") };
}

/** Saves a new saved filter on instance (null = this instance; fleet saved filters only here). */
export async function createSegment(body: SegmentInput, instance: InstanceRef = null): Promise<Segment> {
  try {
    return unwrap(await clientFor(instance).POST("/api/v1/analytics/segments", { body })).segment;
  } finally {
    await queryClient.invalidateQueries({ queryKey: qk.analyticsSegments });
  }
}

/** Replaces a saved filter on the instance that stores it. */
export async function updateSegment(id: string, body: SegmentInput, instance: InstanceRef = null): Promise<Segment> {
  try {
    return unwrap(await clientFor(instance).PUT("/api/v1/analytics/segments/{id}", { params: { path: { id } }, body })).segment;
  } finally {
    await queryClient.invalidateQueries({ queryKey: qk.analyticsSegments });
  }
}

/** Deletes a saved filter on the instance that stores it. */
export async function deleteSegment(id: string, instance: InstanceRef = null): Promise<void> {
  try {
    unwrap(await clientFor(instance).DELETE("/api/v1/analytics/segments/{id}", { params: { path: { id } } }));
  } finally {
    await queryClient.invalidateQueries({ queryKey: qk.analyticsSegments });
  }
}

/** The body of a saved filter for a PUT (everything it has; alert only when it has one). */
export function segmentBody(s: Segment): SegmentInput {
  return {
    name: s.name,
    filters: s.filters ?? [],
    host: s.host,
    bots: s.bots,
    traffic: s.traffic,
    range: s.range,
    pinned: s.pinned,
    compare: s.compare,
    fleet: s.fleet,
    ...(s.alert ? { alert: s.alert } : {}),
  };
}

// Refetch every minute; with analytics off (503) the polling stops.
const live = {
  refetchInterval: (q: { state: { error: Error | null } }) => (problemCode(q.state.error) === "analytics_unavailable" ? false : 60_000),
};

/**
 * The status split of a saved filter over its default range (the dashboard card). On a fleet controller a fleet saved
 * filter follows the selector (All = the sum of every instance; its host filter narrows it to one), a local one is the
 * one of the instance that stores it.
 */
export function useSegmentSplit(seg: FleetSegment, now: number) {
  const fleet = useFleetInstances();
  const state = segmentToState(seg);
  const query = { ...apiParams(state, now), ...(seg.compare ? { compare: "true" } : {}) };
  const selection = filterSelection(state.filters) ?? segmentSelection(seg, fleet.isController);
  return useAnalyticsLive("get-analytics-split", qk.analyticsQuery(`split/${seg.id}`, query), query, selection, bodies<Split>, (items) => (items.length === 1 ? items[0] : sumSplit(items)) as Split, live);
}
