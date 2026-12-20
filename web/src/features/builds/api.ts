import { queryOptions, useMutation, useQuery } from "@tanstack/react-query";
import { clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";
import { ikey, instanceUrl, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";

export type Build = components["schemas"]["BuildBody"];
export type BuildSettings = components["schemas"]["BuildSettingsBody"];
export type BuildSettingsInput = components["schemas"]["BuildSettingsFields"];

export const isActive = (b: Pick<Build, "status">) =>
  b.status === "queued" || b.status === "running";

export type BuildFilter = { status?: string; target_kind?: string };

/** Newest builds; refetched every 5 s while one is queued or running, else every 30 s. */
export function useBuilds(filter: BuildFilter) {
  const inst = useInstance();
  const query = {
    ...(filter.status && { status: filter.status as "queued" }),
    ...(filter.target_kind && { target_kind: filter.target_kind as "site" }),
    limit: 100,
  };
  return useQuery({
    queryKey: ikey(inst, qk.builds({ ...filter })),
    queryFn: async (): Promise<Build[]> =>
      unwrap(await clientFor(inst).GET("/api/v1/builds", { params: { query } })).builds ??
      [],
    refetchInterval: (q) =>
      (q.state.data ?? []).some(isActive) ? 5_000 : 30_000,
  });
}

export function useBuild(id: string) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.build(id)),
    queryFn: async (): Promise<Build> =>
      unwrap(await clientFor(inst).GET("/api/v1/builds/{id}", { params: { path: { id } } }))
        .build,
    refetchInterval: (q) =>
      q.state.data && isActive(q.state.data) ? 5_000 : false,
  });
}

export function useCancelBuild() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (id: string) =>
      unwrap(
        await clientFor(inst).POST("/api/v1/builds/{id}/cancel", {
          params: { path: { id } },
        }),
      ).build,
    onSettled: () => invalidateFor(inst, qk.buildsAll),
  });
}

/**
 * Why a log stream that closed does not open again: "refused" (401/403 on the log: not tried again), "busy" (the stream
 * answers 429 too_many_live_streams: the instance's live streams are used up; tried again later) or "retry".
 */
export async function logProbe(id: string, instance: InstanceRef): Promise<"refused" | "busy" | "retry"> {
  const { response } = await clientFor(instance).GET("/api/v1/builds/{id}/log", {
    params: { path: { id }, query: { tail: 1 } },
  });
  if (response.status === 401 || response.status === 403) return "refused";
  if (!response.ok) return "retry";
  const probe = new AbortController();
  try {
    const res = await fetch(instanceUrl(instance, `/api/v1/builds/${encodeURIComponent(id)}/log/stream`), {
      signal: probe.signal,
      credentials: "same-origin",
      headers: { Accept: "text/event-stream" },
    });
    return res.status === 429 ? "busy" : "retry";
  } finally {
    probe.abort();
  }
}

/** The log as plain text (the newest 5000 lines). */
export async function fetchLogText(
  id: string,
  instance: InstanceRef = null,
): Promise<{ log: string; truncated: boolean }> {
  return unwrap(
    await clientFor(instance).GET("/api/v1/builds/{id}/log", {
      params: { path: { id }, query: { tail: 5000 } },
    }),
  );
}

export function useBuildSettings(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.buildsSettings),
    enabled,
    queryFn: async (): Promise<BuildSettings> =>
      unwrap(await clientFor(inst).GET("/api/v1/settings/builds")),
  });
}

export async function saveBuildSettings(
  body: BuildSettingsInput,
  instance: InstanceRef = null,
): Promise<void> {
  try {
    unwrap(await clientFor(instance).PUT("/api/v1/settings/builds", { body }));
  } finally {
    await queryClient.invalidateQueries({ queryKey: ikey(instance, qk.buildsSettings) });
  }
}

/** The first page of one instance's builds: its newest 200 and where "Load more" continues (empty = no more). */
export type BuildsPage = { builds: Build[]; next_cursor: string };

/** Picks the first page of one instance's list-builds answer (one item per instance). */
export const pickBuildsPage = (b: unknown): BuildsPage[] => {
  const body = b as { builds?: Build[] | null; next_cursor?: string };
  return [{ builds: body.builds ?? [], next_cursor: body.next_cursor ?? "" }];
};

/** The newest 200 builds of this instance: the local part of the merged builds list (the cached list-builds). */
export const buildsMergedQuery = queryOptions({
  queryKey: qk.builds({ limit: "200" }),
  queryFn: async (): Promise<BuildsPage[]> =>
    pickBuildsPage(unwrap(await clientFor(null).GET("/api/v1/builds", { params: { query: { limit: 200 } } }))),
  refetchInterval: 30_000,
});
