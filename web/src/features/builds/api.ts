import { useMutation, useQuery } from "@tanstack/react-query";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";

export type Build = components["schemas"]["BuildBody"];
export type BuildSettings = components["schemas"]["BuildSettingsBody"];
export type BuildSettingsInput = components["schemas"]["BuildSettingsFields"];

export const isActive = (b: Pick<Build, "status">) =>
  b.status === "queued" || b.status === "running";

export type BuildFilter = { status?: string; target_kind?: string };

/** Newest builds; refetched every 5 s while one is queued or running, else every 30 s. */
export function useBuilds(filter: BuildFilter) {
  const query = {
    ...(filter.status && { status: filter.status as "queued" }),
    ...(filter.target_kind && { target_kind: filter.target_kind as "site" }),
    limit: 100,
  };
  return useQuery({
    queryKey: qk.builds({ ...filter }),
    queryFn: async (): Promise<Build[]> =>
      unwrap(await api.GET("/api/v1/builds", { params: { query } })).builds ??
      [],
    refetchInterval: (q) =>
      (q.state.data ?? []).some(isActive) ? 5_000 : 30_000,
  });
}

export function useBuild(id: string) {
  return useQuery({
    queryKey: qk.build(id),
    queryFn: async (): Promise<Build> =>
      unwrap(await api.GET("/api/v1/builds/{id}", { params: { path: { id } } }))
        .build,
    refetchInterval: (q) =>
      q.state.data && isActive(q.state.data) ? 5_000 : false,
  });
}

export function useCancelBuild() {
  return useMutation({
    mutationFn: async (id: string) =>
      unwrap(
        await api.POST("/api/v1/builds/{id}/cancel", {
          params: { path: { id } },
        }),
      ).build,
    onSettled: () => queryClient.invalidateQueries({ queryKey: qk.buildsAll }),
  });
}

/** Whether reading the log of a build is refused (401/403): a log stream that closed is not opened again then. */
export async function logRefused(id: string): Promise<boolean> {
  const { response } = await api.GET("/api/v1/builds/{id}/log", {
    params: { path: { id }, query: { tail: 1 } },
  });
  return response.status === 401 || response.status === 403;
}

/** The log as plain text (the newest 5000 lines). */
export async function fetchLogText(
  id: string,
): Promise<{ log: string; truncated: boolean }> {
  return unwrap(
    await api.GET("/api/v1/builds/{id}/log", {
      params: { path: { id }, query: { tail: 5000 } },
    }),
  );
}

export function useBuildSettings(enabled = true) {
  return useQuery({
    queryKey: qk.buildsSettings,
    enabled,
    queryFn: async (): Promise<BuildSettings> =>
      unwrap(await api.GET("/api/v1/settings/builds")),
  });
}

export async function saveBuildSettings(
  body: BuildSettingsInput,
): Promise<void> {
  try {
    unwrap(await api.PUT("/api/v1/settings/builds", { body }));
  } finally {
    await queryClient.invalidateQueries({ queryKey: qk.buildsSettings });
  }
}
