import { keepPreviousData, queryOptions, useMutation, useQuery } from "@tanstack/react-query";
import { api, clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components, operations } from "../../api/schema";
import { ikey, instanceUrl, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";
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
export type AppResources = components["schemas"]["AppResourcesOutputBody"];
export type AppsSettings = components["schemas"]["AppsSettingsBody"];
export type AvailableRuntime = components["schemas"]["AvailableRuntimeBody"];
export type ResourceRange = "1h" | "24h" | "7d";
export type AppWorkflowParams = NonNullable<operations["get-app-workflow"]["parameters"]["query"]>;

/** Lists and the app pages refetch every 10 s: app states change fast (Ruling 31). */
const refetchInterval = 10_000;

/** While a deploy, build or extraction runs, its page refetches every 2 s. */
const busyInterval = 2_000;

/** Every change touches the list, the app, its versions and resources: refetch all app queries. */
export const invalidateApps = (instance: InstanceRef = null) => invalidateFor(instance, qk.apps);

/** A deploy runs (it has no finished_at yet). */
export const deployRunning = (a: App | undefined) => !!a?.deploy && !a.deploy.finished_at;

/** Whether apps are enabled and can run, the protections and the ranges (needs apps:read on all apps). */
export function useAppsSystem(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.appsSystem),
    enabled,
    queryFn: async (): Promise<AppsSystem> => unwrap(await clientFor(inst).GET("/api/v1/system/apps")),
    refetchInterval: 60_000,
  });
}

/** The app list of this instance (the local part of a merged list). */
export const appsQuery = queryOptions({
  queryKey: qk.apps,
  queryFn: async (): Promise<App[]> => unwrap(await api.GET("/api/v1/apps")).apps ?? [],
});

/**
 * The apps of the current instance (InstanceProvider; this instance without one).
 * poll: refetch every 10 s (only the app pages and the dashboard card; other pages load the list once).
 */
export function useApps(enabled = true, { poll = false }: { poll?: boolean } = {}) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.apps),
    enabled,
    queryFn: async (): Promise<App[]> => unwrap(await clientFor(inst).GET("/api/v1/apps")).apps ?? [],
    refetchInterval: poll ? refetchInterval : false,
  });
}

export function useApp(id: string) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.app(id)),
    queryFn: async () => unwrap(await clientFor(inst).GET("/api/v1/apps/{id}", { params: { path: { id } } })).app,
    refetchInterval: (q) => (deployRunning(q.state.data) ? busyInterval : refetchInterval),
  });
}

/** The generated GitHub Actions workflow; keeps the last answer while new inputs load, so the YAML does not flicker. */
export function useAppWorkflow(id: string, params: AppWorkflowParams, enabled: boolean) {
  const inst = useInstance();
  // Empty inputs are left out: the server fills in its defaults.
  const query = Object.fromEntries(Object.entries(params).filter(([, v]) => v !== undefined && v !== "")) as AppWorkflowParams;
  return useQuery({
    queryKey: ikey(inst, [...qk.app(id), "workflow", query]),
    enabled,
    queryFn: async () => unwrap(await clientFor(inst).GET("/api/v1/apps/{id}/workflow", { params: { path: { id }, query } })),
    placeholderData: keepPreviousData,
    staleTime: 5 * 60_000,
  });
}

/** Newest first; refetched every 2 s while a version is extracting or building. */
export function useAppVersions(id: string) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.appVersions(id)),
    queryFn: async (): Promise<AppVersion[]> => unwrap(await clientFor(inst).GET("/api/v1/apps/{id}/versions", { params: { path: { id } } })).versions ?? [],
    refetchInterval: (q) => (q.state.data?.some((v) => v.status === "extracting" || v.status === "building") ? busyInterval : refetchInterval),
  });
}

/** Installed runtimes (status installed, installing, failed, wrong_arch) and the available ones; every 5 s while one installs. */
export function useRuntimes(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.runtimes),
    enabled,
    queryFn: async () => unwrap(await clientFor(inst).GET("/api/v1/runtimes")),
    refetchInterval: (q) => (q.state.data?.installed?.some((r) => r.status === "installing") ? 5_000 : false),
  });
}

const invalidateRuntimes = (instance: InstanceRef = null) => invalidateFor(instance, qk.runtimes);

/** A runtime of one instance: instance absent = the current instance (InstanceProvider). */
type RuntimeRef = { kind: "node" | "php"; version: string; instance?: InstanceRef };

/**
 * Key of the runtimes of every instance (get-fleet-live list-runtimes under All on a controller). Under qk.runtimes,
 * so every install or delete (invalidateFor) refreshes it as well.
 */
export const runtimesLiveKey = [...qk.runtimes, "live"] as const;

/** Key of the apps system status of every instance (get-fleet-live get-apps-system under All on a controller). */
export const appsSystemLiveKey = [...qk.appsSystem, "live"] as const;

/** Starts an install in the background (202, status installing); 409 runtime_busy, 404 runtime_not_found. */
export function useInstallRuntime() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async ({ instance, ...body }: RuntimeRef) =>
      unwrap(await clientFor(instance === undefined ? inst : instance).POST("/api/v1/runtimes", { body })).runtime,
    onSettled: (_d, _e, v) => invalidateRuntimes(v.instance === undefined ? inst : v.instance),
  });
}

/** 409 in_use while an app uses the version (the detail names the apps), 409 runtime_busy. */
export function useDeleteRuntime() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async ({ kind, version, instance }: RuntimeRef) =>
      unwrap(await clientFor(instance === undefined ? inst : instance).DELETE("/api/v1/runtimes/{kind}/{version}", { params: { path: { kind, version } } })),
    onSettled: (_d, _e, v) => invalidateRuntimes(v.instance === undefined ? inst : v.instance),
  });
}

/** Memory and CPU history of the range, the last samples and the container memory; refetched every 10 s. */
export function useAppResources(id: string, range: ResourceRange) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.appResources(id, range)),
    queryFn: async (): Promise<AppResources> =>
      unwrap(await clientFor(inst).GET("/api/v1/apps/{id}/resources", { params: { path: { id }, query: { range } } })),
    refetchInterval,
  });
}

/** Replaces name, runtime and config; restart_required when a running instance still uses the old values. */
export async function updateApp(id: string, body: AppInput, instance: InstanceRef = null) {
  try {
    return unwrap(await clientFor(instance).PUT("/api/v1/apps/{id}", { params: { path: { id } }, body }));
  } finally {
    await Promise.all([invalidateApps(instance), invalidateRuntimes(instance)]);
  }
}

/** Stops and deletes the app with all versions; 409 in_use while a host serves it, 409 app_busy during a deploy. */
export function useDeleteApp() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (id: string) => unwrap(await clientFor(inst).DELETE("/api/v1/apps/{id}", { params: { path: { id } } })).app,
    // Not awaited: the caller leaves the app page first, so the refetch of the deleted app shows no "not found".
    onSettled: () => {
      void invalidateApps(inst);
      void invalidateRuntimes(inst);
    },
  });
}

/** Container memory guard and build timeout (needs apps:read on all apps). */
export function useAppsSettings(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.appsSettings),
    enabled,
    queryFn: async (): Promise<AppsSettings> => unwrap(await clientFor(inst).GET("/api/v1/settings/apps")),
  });
}

/** Replaces the apps settings (settings:write); 409 apps_disabled while apps cannot run. */
export async function saveAppsSettings(body: Omit<AppsSettings, "$schema">, instance: InstanceRef = null): Promise<void> {
  try {
    unwrap(await clientFor(instance).PUT("/api/v1/settings/apps", { body }));
  } finally {
    await queryClient.invalidateQueries({ queryKey: ikey(instance, qk.appsSettings) });
  }
}

/** The newest lines (oldest first); since = only lines at or after this time. */
export async function fetchAppLogs(id: string, query: { lines?: number; since?: string }, instance: InstanceRef = null): Promise<AppLogLineBody[]> {
  return unwrap(await clientFor(instance).GET("/api/v1/apps/{id}/logs", { params: { path: { id }, query } })).lines ?? [];
}

/** Build output of a version; refetched every 2 s while building. */
export function useBuildLog(appId: string, versionId: string, building: boolean) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.appBuildLog(appId, versionId)),
    queryFn: async () => unwrap(await clientFor(inst).GET("/api/v1/apps/{id}/versions/{version}/build-log", { params: { path: { id: appId, version: versionId } } })),
    refetchInterval: building ? busyInterval : false,
  });
}

export async function createApp(body: AppInput, instance: InstanceRef = null): Promise<App> {
  try {
    return unwrap(await clientFor(instance).POST("/api/v1/apps", { body })).app;
  } finally {
    await invalidateApps(instance);
  }
}

type Lifecycle = "start" | "stop" | "restart";

/** Start, stop or restart: 202, the state changes in the background. */
export function useLifecycle() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async ({ id, action }: { id: string; action: Lifecycle }) => {
      const opts = { params: { path: { id } } };
      const res =
        action === "start"
          ? await clientFor(inst).POST("/api/v1/apps/{id}/start", opts)
          : action === "stop"
            ? await clientFor(inst).POST("/api/v1/apps/{id}/stop", opts)
            : await clientFor(inst).POST("/api/v1/apps/{id}/restart", opts);
      return unwrap(res).app;
    },
    onSettled: () => invalidateApps(inst),
  });
}

/** Replaces the environment (envBody: a stored secret without a new value keeps its value). */
export async function putAppEnv(id: string, rows: EnvRow[], instance: InstanceRef = null) {
  try {
    return unwrap(await clientFor(instance).PUT("/api/v1/apps/{id}/env", { params: { path: { id } }, body: envBody(rows) }));
  } finally {
    await invalidateApps(instance);
  }
}

/** 409 version_not_ready for a version that is not ready. */
export function useActivateAppVersion() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async ({ appId, versionId }: { appId: string; versionId: string }) =>
      unwrap(await clientFor(inst).POST("/api/v1/apps/{id}/versions/{version}/activate", { params: { path: { id: appId, version: versionId } } })).app,
    onSettled: () => invalidateApps(inst),
  });
}

/** Runs the build command again; 409 version_active for the live version, 503 build_busy. */
export function useRebuildAppVersion() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async ({ appId, versionId }: { appId: string; versionId: string }) =>
      unwrap(await clientFor(inst).POST("/api/v1/apps/{id}/versions/{version}/build", { params: { path: { id: appId, version: versionId } } })).version,
    onSettled: () => invalidateApps(inst),
  });
}

/** 409 no_previous_version without a previous version. */
export function useRollbackApp() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (appId: string) => unwrap(await clientFor(inst).POST("/api/v1/apps/{id}/rollback", { params: { path: { id: appId } } })).app,
    onSettled: () => invalidateApps(inst),
  });
}

/** 409 version_active for the live version. */
export function useDeleteAppVersion() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async ({ appId, versionId }: { appId: string; versionId: string }) =>
      unwrap(await clientFor(inst).DELETE("/api/v1/apps/{id}/versions/{version}", { params: { path: { id: appId, version: versionId } } })),
    onSettled: () => invalidateApps(inst),
  });
}

/** Uploads an archive as a new version of an app (postArchive, the XHR of site uploads). */
export function uploadAppVersion(
  appId: string,
  archive: Blob,
  opts: { activate: boolean; label: string },
  onProgress: (loaded: number, total: number) => void,
  signal: AbortSignal,
  instance: InstanceRef = null,
): Promise<AppUpload> {
  const url = instanceUrl(instance, `/api/v1/apps/${encodeURIComponent(appId)}/versions?${uploadQuery(opts)}`);
  return postArchive<AppUpload>(url, archive, onProgress, signal, () => invalidateApps(instance), "Leave node_modules, build output and large media out of the archive; the build command installs and builds.");
}
