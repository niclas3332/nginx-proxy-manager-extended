import { useMutation, useQuery } from "@tanstack/react-query";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";
import { postArchive } from "../sites/api";

export type BackupList = components["schemas"]["ListBackupsOutputBody"];
export type Backup = components["schemas"]["BackupBody"];
export type BackupSettings = components["schemas"]["BackupSettingsBody"];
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
    mutationFn: async (includeAnalytics: boolean) =>
      unwrap(await api.POST("/api/v1/backups", { body: { include_analytics: includeAnalytics } })),
    onSettled: refreshBackups,
  });
}

export function useDeleteBackup() {
  return useMutation({
    // The generated schema of delete-backup lacks the path parameter (huma does not list it for the embedded input
    // struct); openapi-fetch fills {name} from params.path all the same.
    mutationFn: async (name: string) => unwrap(await api.DELETE("/api/v1/backups/{name}", { params: { path: { name } } as never })),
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

export async function saveBackupSettings(settings: BackupSettings): Promise<BackupSettingsOutput> {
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

export async function cancelRestore(): Promise<void> {
  try {
    unwrap(await api.DELETE("/api/v1/backups/restore"));
  } finally {
    queryClient.removeQueries({ queryKey: qk.restore });
  }
}
