import { useMutation, useQuery } from "@tanstack/react-query";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";
import { postArchive, uploadQuery } from "../sites/api";
import type { EnvRow } from "./model";
import { envBody } from "./model";

export type App = components["schemas"]["AppBody"];
export type AppVersion = components["schemas"]["AppVersionBody"];
export type AppsSystem = components["schemas"]["AppsSystemOutputBody"];
export type AppUpload = components["schemas"]["AppUploadBody"];
export type Runtime = components["schemas"]["RuntimeBody"];
export type AppLogLineBody = components["schemas"]["AppLogLineBody"];
export type AppInput = components["schemas"]["AppInputBody"];
export type EnvVar = components["schemas"]["AppEnvVarBody"];

/** Lists and the app pages refetch every 10 s: app states change fast (Ruling 31). */
const refetchInterval = 10_000;

/** While a deploy, build or extraction runs, its page refetches every 2 s. */
const busyInterval = 2_000;

/** Every change touches the list, the app, its versions and resources: refetch all app queries. */
export const invalidateApps = () => queryClient.invalidateQueries({ queryKey: qk.apps });

/** A deploy runs (it has no finished_at yet). */
export const deployRunning = (a: App | undefined) => !!a?.deploy && !a.deploy.finished_at;

/** Whether apps are enabled and can run, the protections and the ranges (needs apps:read on all apps). */
export function useAppsSystem() {
  return useQuery({
    queryKey: qk.appsSystem,
    queryFn: async (): Promise<AppsSystem> => unwrap(await api.GET("/api/v1/system/apps")),
    refetchInterval: 60_000,
  });
}

export function useApps(enabled = true) {
  return useQuery({
    queryKey: qk.apps,
    enabled,
    queryFn: async (): Promise<App[]> => unwrap(await api.GET("/api/v1/apps")).apps ?? [],
    refetchInterval,
  });
}

export function useApp(id: string) {
  return useQuery({
    queryKey: qk.app(id),
    queryFn: async () => unwrap(await api.GET("/api/v1/apps/{id}", { params: { path: { id } } })).app,
    refetchInterval: (q) => (deployRunning(q.state.data) ? busyInterval : refetchInterval),
  });
}

/** Newest first; refetched every 2 s while a version is extracting or building. */
export function useAppVersions(id: string) {
  return useQuery({
    queryKey: qk.appVersions(id),
    queryFn: async (): Promise<AppVersion[]> => unwrap(await api.GET("/api/v1/apps/{id}/versions", { params: { path: { id } } })).versions ?? [],
    refetchInterval: (q) => (q.state.data?.some((v) => v.status === "extracting" || v.status === "building") ? busyInterval : refetchInterval),
  });
}

/** Installed runtimes (status installed, installing, failed, wrong_arch). */
export function useRuntimes(enabled = true) {
  return useQuery({
    queryKey: qk.runtimes,
    enabled,
    queryFn: async () => unwrap(await api.GET("/api/v1/runtimes")),
  });
}

/** The newest lines (oldest first); since = only lines at or after this time. */
export async function fetchAppLogs(id: string, query: { lines?: number; since?: string }): Promise<AppLogLineBody[]> {
  return unwrap(await api.GET("/api/v1/apps/{id}/logs", { params: { path: { id }, query } })).lines ?? [];
}

/** Build output of a version; refetched every 2 s while building. */
export function useBuildLog(appId: string, versionId: string, building: boolean) {
  return useQuery({
    queryKey: qk.appBuildLog(appId, versionId),
    queryFn: async () => unwrap(await api.GET("/api/v1/apps/{id}/versions/{version}/build-log", { params: { path: { id: appId, version: versionId } } })),
    refetchInterval: building ? busyInterval : false,
  });
}

export async function createApp(body: AppInput): Promise<App> {
  try {
    return unwrap(await api.POST("/api/v1/apps", { body })).app;
  } finally {
    await invalidateApps();
  }
}

type Lifecycle = "start" | "stop" | "restart";

/** Start, stop or restart: 202, the state changes in the background. */
export function useLifecycle() {
  return useMutation({
    mutationFn: async ({ id, action }: { id: string; action: Lifecycle }) => {
      const opts = { params: { path: { id } } };
      const res =
        action === "start"
          ? await api.POST("/api/v1/apps/{id}/start", opts)
          : action === "stop"
            ? await api.POST("/api/v1/apps/{id}/stop", opts)
            : await api.POST("/api/v1/apps/{id}/restart", opts);
      return unwrap(res).app;
    },
    onSettled: invalidateApps,
  });
}

/** Replaces the environment (envBody: a stored secret without a new value keeps its value). */
export async function putAppEnv(id: string, rows: EnvRow[]) {
  try {
    return unwrap(await api.PUT("/api/v1/apps/{id}/env", { params: { path: { id } }, body: envBody(rows) }));
  } finally {
    await invalidateApps();
  }
}

/** 409 version_not_ready for a version that is not ready. */
export function useActivateAppVersion() {
  return useMutation({
    mutationFn: async ({ appId, versionId }: { appId: string; versionId: string }) =>
      unwrap(await api.POST("/api/v1/apps/{id}/versions/{version}/activate", { params: { path: { id: appId, version: versionId } } })).app,
    onSettled: invalidateApps,
  });
}

/** Runs the build command again; 409 version_active for the live version, 503 build_busy. */
export function useRebuildAppVersion() {
  return useMutation({
    mutationFn: async ({ appId, versionId }: { appId: string; versionId: string }) =>
      unwrap(await api.POST("/api/v1/apps/{id}/versions/{version}/build", { params: { path: { id: appId, version: versionId } } })).version,
    onSettled: invalidateApps,
  });
}

/** 409 no_previous_version without a previous version. */
export function useRollbackApp() {
  return useMutation({
    mutationFn: async (appId: string) => unwrap(await api.POST("/api/v1/apps/{id}/rollback", { params: { path: { id: appId } } })).app,
    onSettled: invalidateApps,
  });
}

/** 409 version_active for the live version. */
export function useDeleteAppVersion() {
  return useMutation({
    mutationFn: async ({ appId, versionId }: { appId: string; versionId: string }) =>
      unwrap(await api.DELETE("/api/v1/apps/{id}/versions/{version}", { params: { path: { id: appId, version: versionId } } })),
    onSettled: invalidateApps,
  });
}

/** Uploads an archive as a new version of an app (postArchive, the XHR of site uploads). */
export function uploadAppVersion(
  appId: string,
  archive: Blob,
  opts: { activate: boolean; label: string },
  onProgress: (loaded: number, total: number) => void,
  signal: AbortSignal,
): Promise<AppUpload> {
  return postArchive<AppUpload>(`/api/v1/apps/${encodeURIComponent(appId)}/versions?${uploadQuery(opts)}`, archive, onProgress, signal, invalidateApps);
}
