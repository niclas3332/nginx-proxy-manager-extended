import { queryOptions, useQuery } from "@tanstack/react-query";
import { api, unwrap } from "../../../api/client";
import { qk } from "../../../api/keys";
import { queryClient } from "../../../api/queryClient";
import type { components } from "../../../api/schema";
import { problemCode } from "../../../lib/problem";
import { useCan } from "../../auth/useMe";
import { useFleetInstances } from "../../fleet/lists";
import { sumSplit } from "../../fleet/merge";
import { bodies, useAnalyticsLive } from "../api";
import { apiParams, filterSelection } from "../state";
import { segmentSelection, segmentToState, type Segment, type SegmentInput } from "./model";

export type Split = components["schemas"]["AnalyticsSplitBody"];

/** Every saved filter of this instance (on a controller also the fleet ones), oldest first. */
export const segmentsQuery = queryOptions({
  queryKey: qk.analyticsSegments,
  queryFn: async ({ signal }): Promise<Segment[]> => unwrap(await api.GET("/api/v1/analytics/segments", { signal })).segments ?? [],
  staleTime: 30_000,
});

/** The saved filters; asked only with analytics:read on all resources (the API needs it). */
export function useSegments() {
  const can = useCan();
  const allowed = can("analytics:read", "*");
  return { query: useQuery({ ...segmentsQuery, enabled: allowed }), allowed, canWrite: can("settings:write", "*") };
}

export async function createSegment(body: SegmentInput): Promise<Segment> {
  try {
    return unwrap(await api.POST("/api/v1/analytics/segments", { body })).segment;
  } finally {
    await queryClient.invalidateQueries({ queryKey: qk.analyticsSegments });
  }
}

export async function updateSegment(id: string, body: SegmentInput): Promise<Segment> {
  try {
    return unwrap(await api.PUT("/api/v1/analytics/segments/{id}", { params: { path: { id } }, body })).segment;
  } finally {
    await queryClient.invalidateQueries({ queryKey: qk.analyticsSegments });
  }
}

export async function deleteSegment(id: string): Promise<void> {
  try {
    unwrap(await api.DELETE("/api/v1/analytics/segments/{id}", { params: { path: { id } } }));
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
 * filter is the sum of every instance (its host filter narrows it to one), a local one is this instance's only.
 */
export function useSegmentSplit(seg: Segment, now: number) {
  const fleet = useFleetInstances();
  const state = segmentToState(seg);
  const query = { ...apiParams(state, now), ...(seg.compare ? { compare: "true" } : {}) };
  const selection = filterSelection(state.filters) ?? segmentSelection(seg, fleet.isController);
  return useAnalyticsLive("get-analytics-split", qk.analyticsQuery(`split/${seg.id}`, query), query, selection, bodies<Split>, (items) => (items.length === 1 ? items[0] : sumSplit(items)) as Split, live);
}
