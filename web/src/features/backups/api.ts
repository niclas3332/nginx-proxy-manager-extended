import { useMutation, useQuery } from "@tanstack/react-query";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";
import { postArchive } from "../sites/api";

export type BackupList = components["schemas"]["ListBackupsOutputBody"];
export type Backup = components["schemas"]["BackupBody"];
export type BackupSettings = components["schemas"]["BackupSettingsBody"];
/** The PUT body: include_apps and remote are optional (absent keeps the stored value). */
export type BackupSettingsIn = components["schemas"]["BackupSettingsInBody"];
export type RemoteIn = components["schemas"]["BackupRemoteInBody"];
export type RemoteTestResult = components["schemas"]["TestBackupRemoteOutputBody"];
export type RemoteList = components["schemas"]["ListRemoteBackupsOutputBody"];
export type OrphanedFolder = components["schemas"]["OrphanedAppsBody"];
export type BackupSettingsOutput = components["schemas"]["BackupSettingsOutputBody"];
export type RestoreStatus = components["schemas"]["RestoreStatusBody"];
export type RestoreSummary = components["schemas"]["RestoreSummaryBody"];

export const backupUploadPath = "/api/v1/backups/upload";
export const backupDownloadPath = (name: string) => `/api/v1/backups/${encodeURIComponent(name)}/download`;

function refreshBackups() {
  return Promise.all([
    queryClient.invalidateQueries({ queryKey: qk.backups }),
    queryClient.invalidateQueries({ queryKey: qk.backupSettings }),
  ]);
}

/** Backups of the instance; refetches every 2 s while a backup is being written. */
export function useBackups() {
  return useQuery({
    queryKey: [...qk.backups, "list"],
    queryFn: async ({ signal }): Promise<BackupList> => unwrap(await api.GET("/api/v1/backups", { signal })),
    refetchInterval: (q) => (q.state.data?.running ? 2000 : false),
  });
}

/** Starts a backup in the background (202); the list shows it as running until it is done. */
export function useCreateBackup() {
  return useMutation({
    mutationFn: async (o: { includeAnalytics: boolean; includeApps: boolean }) =>
      unwrap(await api.POST("/api/v1/backups", { body: { include_analytics: o.includeAnalytics, include_apps: o.includeApps } })),
    onSettled: refreshBackups,
  });
}

export function useDeleteBackup() {
  return useMutation({
    // The generated schema of delete-backup lacks the path parameter (huma does not list it for the embedded input
    // struct); openapi-fetch fills {name} from params.path all the same.
    mutationFn: async (name: string) => unwrap(await api.DELETE("/api/v1/backups/{name}", { params: { path: { name } } })),
    onSettled: refreshBackups,
  });
}

/** Uploads a .npmebak file as the raw request body; the server checks it and lists it as kind "uploaded". */
export function uploadBackup(file: Blob, onProgress: (loaded: number, total: number) => void, signal: AbortSignal): Promise<Backup> {
  return postArchive<Backup>(backupUploadPath, file, onProgress, signal, refreshBackups);
}

export function useBackupSettings() {
  return useQuery({
    queryKey: qk.backupSettings,
    queryFn: async (): Promise<BackupSettingsOutput> => unwrap(await api.GET("/api/v1/settings/backups")),
    // next_run_at and the last results change without a user action
    refetchInterval: 60_000,
  });
}

export async function saveBackupSettings(settings: BackupSettingsIn): Promise<BackupSettingsOutput> {
  try {
    return unwrap(await api.PUT("/api/v1/settings/backups", { body: { settings } }));
  } finally {
    void refreshBackups();
  }
}

/** Starts the check of a backup (202, state preparing). */
export async function prepareRestore(name: string): Promise<RestoreStatus> {
  const s = unwrap(await api.POST("/api/v1/backups/{name}/restore-preparation", { params: { path: { name } } }));
  queryClient.setQueryData(qk.restore, s);
  return s;
}

/** The prepared restore; polled every 2 s while the backup is checked. */
export function useRestoreStatus(enabled: boolean) {
  return useQuery({
    queryKey: qk.restore,
    enabled,
    queryFn: async (): Promise<RestoreStatus> => unwrap(await api.GET("/api/v1/backups/restore")),
    refetchInterval: (q) => (q.state.data?.state === "preparing" ? 2000 : false),
    gcTime: 0,
  });
}

/** Starts the restore (202, state restarting). npme makes a backup of the current state, then restarts. */
export async function confirmRestore(name: string, includeAnalytics: boolean): Promise<unknown> {
  return unwrap(await api.POST("/api/v1/backups/restore/confirm", { body: { name, include_analytics: includeAnalytics } }));
}

/** Connects to a remote target without saving it; secrets left out come from the stored settings. */
export async function testRemote(remote: RemoteIn): Promise<RemoteTestResult> {
  return unwrap(await api.POST("/api/v1/settings/backups/remote-test", { body: { remote } }));
}

/** Backups on the remote target; refetches every 2 s while one is downloaded. */
export function useRemoteBackups(enabled: boolean) {
  return useQuery({
    queryKey: [...qk.backups, "remote"],
    enabled,
    queryFn: async ({ signal }): Promise<RemoteList> => unwrap(await api.GET("/api/v1/backups/remote", { signal })),
    refetchInterval: (q) => (q.state.data?.fetch.state === "running" ? 2000 : false),
    retry: false,
  });
}

/** Starts the download of a remote backup into the local backup folder (202). */
export function useFetchRemote() {
  return useMutation({
    mutationFn: async (name: string) => unwrap(await api.POST("/api/v1/backups/remote/{name}/fetch", { params: { path: { name } } })),
    onSettled: refreshBackups,
  });
}

/** Folders of app data a restore moved aside. */
export function useOrphanedApps() {
  return useQuery({
    queryKey: [...qk.backups, "orphaned-apps"],
    queryFn: async ({ signal }) => unwrap(await api.GET("/api/v1/backups/orphaned-apps", { signal })),
  });
}

export function useDeleteOrphaned() {
  return useMutation({
    mutationFn: async (name: string) => unwrap(await api.DELETE("/api/v1/backups/orphaned-apps/{name}", { params: { path: { name } } })),
    onSettled: refreshBackups,
  });
}

export async function cancelRestore(): Promise<void> {
  try {
    unwrap(await api.DELETE("/api/v1/backups/restore"));
  } finally {
    queryClient.removeQueries({ queryKey: qk.restore });
  }
}
