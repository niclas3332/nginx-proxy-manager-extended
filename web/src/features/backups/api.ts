import { useMutation, useQuery } from "@tanstack/react-query";
import { clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";
import { ikey, instanceUrl, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";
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
export const backupDownloadPath = (name: string, instance: InstanceRef = null) => instanceUrl(instance, `/api/v1/backups/${encodeURIComponent(name)}/download`);

/**
 * Refetches the backups and backup settings of an instance; invalidateFor also refreshes the backups of every
 * instance (backupsLiveKey under qk.backups).
 */
function refreshBackups(instance: InstanceRef = null) {
  return Promise.all([invalidateFor(instance, qk.backups), invalidateFor(instance, qk.backupSettings)]);
}

/** Key of the backups of every instance (get-fleet-live list-backups under All on a controller). */
export const backupsLiveKey = [...qk.backups, "live"] as const;

/** Backups of the instance; refetches every 2 s while a backup is being written. */
export function useBackups() {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, [...qk.backups, "list"]),
    queryFn: async ({ signal }): Promise<BackupList> => unwrap(await clientFor(inst).GET("/api/v1/backups", { signal })),
    refetchInterval: (q) => (q.state.data?.running ? 2000 : false),
  });
}

/** Starts a backup in the background (202); the list shows it as running until it is done. */
export function useCreateBackup() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (o: { includeAnalytics: boolean; includeApps: boolean }) =>
      unwrap(await clientFor(inst).POST("/api/v1/backups", { body: { include_analytics: o.includeAnalytics, include_apps: o.includeApps } })),
    onSettled: () => refreshBackups(inst),
  });
}

/** Deletes a backup on instance (absent: the current instance). */
export function useDeleteBackup() {
  const inst = useInstance();
  const target = (v: { instance?: InstanceRef }) => (v.instance === undefined ? inst : v.instance);
  return useMutation({
    // The generated schema of delete-backup lacks the path parameter (huma does not list it for the embedded input
    // struct); openapi-fetch fills {name} from params.path all the same.
    mutationFn: async (v: { name: string; instance?: InstanceRef }) =>
      unwrap(await clientFor(target(v)).DELETE("/api/v1/backups/{name}", { params: { path: { name: v.name } } })),
    onSettled: (_d, _e, v) => refreshBackups(target(v)),
  });
}

/** Uploads a .npmebak file as the raw request body; the server checks it and lists it as kind "uploaded". */
export function uploadBackup(file: Blob, onProgress: (loaded: number, total: number) => void, signal: AbortSignal, instance: InstanceRef = null): Promise<Backup> {
  return postArchive<Backup>(instanceUrl(instance, backupUploadPath), file, onProgress, signal, () => refreshBackups(instance));
}

export function useBackupSettings() {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.backupSettings),
    queryFn: async (): Promise<BackupSettingsOutput> => unwrap(await clientFor(inst).GET("/api/v1/settings/backups")),
    // next_run_at and the last results change without a user action
    refetchInterval: 60_000,
  });
}

export async function saveBackupSettings(settings: BackupSettingsIn, instance: InstanceRef = null): Promise<BackupSettingsOutput> {
  try {
    return unwrap(await clientFor(instance).PUT("/api/v1/settings/backups", { body: { settings } }));
  } finally {
    void refreshBackups(instance);
  }
}

/**
 * Starts the check of a backup on instance (202, state preparing). Another instance restores through the controller
 * while the user is logged in here with a session (the instance accepts a controller session for the restore).
 */
export async function prepareRestore(name: string, instance: InstanceRef = null): Promise<RestoreStatus> {
  const s = unwrap(await clientFor(instance).POST("/api/v1/backups/{name}/restore-preparation", { params: { path: { name } } }));
  queryClient.setQueryData(ikey(instance, qk.restore), s);
  return s;
}

/** The prepared restore of instance; polled every 2 s while the backup is checked. */
export function useRestoreStatus(enabled: boolean, instance: InstanceRef = null) {
  return useQuery({
    queryKey: ikey(instance, qk.restore),
    enabled,
    queryFn: async (): Promise<RestoreStatus> => unwrap(await clientFor(instance).GET("/api/v1/backups/restore")),
    refetchInterval: (q) => (q.state.data?.state === "preparing" ? 2000 : false),
    gcTime: 0,
  });
}

/** Starts the restore on instance (202, state restarting). npme makes a backup of the current state, then restarts. */
export async function confirmRestore(name: string, includeAnalytics: boolean, instance: InstanceRef = null): Promise<unknown> {
  return unwrap(await clientFor(instance).POST("/api/v1/backups/restore/confirm", { body: { name, include_analytics: includeAnalytics } }));
}

/** Connects to a remote target without saving it; secrets left out come from the stored settings. */
export async function testRemote(remote: RemoteIn, instance: InstanceRef = null): Promise<RemoteTestResult> {
  return unwrap(await clientFor(instance).POST("/api/v1/settings/backups/remote-test", { body: { remote } }));
}

/** Backups on the remote target; refetches every 2 s while one is downloaded. */
export function useRemoteBackups(enabled: boolean) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, [...qk.backups, "remote"]),
    enabled,
    queryFn: async ({ signal }): Promise<RemoteList> => unwrap(await clientFor(inst).GET("/api/v1/backups/remote", { signal })),
    refetchInterval: (q) => (q.state.data?.fetch.state === "running" ? 2000 : false),
    retry: false,
  });
}

/** Starts the download of a remote backup into the local backup folder (202). */
export function useFetchRemote() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (name: string) => unwrap(await clientFor(inst).POST("/api/v1/backups/remote/{name}/fetch", { params: { path: { name } } })),
    onSettled: () => refreshBackups(inst),
  });
}

/** Folders of app data a restore moved aside. */
export function useOrphanedApps() {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, [...qk.backups, "orphaned-apps"]),
    queryFn: async ({ signal }) => unwrap(await clientFor(inst).GET("/api/v1/backups/orphaned-apps", { signal })),
  });
}

/** Deletes a moved app folder on instance (absent: the current instance). */
export function useDeleteOrphaned() {
  const inst = useInstance();
  const target = (v: { instance?: InstanceRef }) => (v.instance === undefined ? inst : v.instance);
  return useMutation({
    mutationFn: async (v: { name: string; instance?: InstanceRef }) =>
      unwrap(await clientFor(target(v)).DELETE("/api/v1/backups/orphaned-apps/{name}", { params: { path: { name: v.name } } })),
    onSettled: (_d, _e, v) => refreshBackups(target(v)),
  });
}

/** Keys of the backup settings and moved app folders of every instance (get-fleet-live under All): under the plain keys, so refreshBackups refreshes them. */
export const backupSettingsLiveKey = [...qk.backupSettings, "live"] as const;
export const orphanedLiveKey = [...qk.backups, "orphaned-live"] as const;

export async function cancelRestore(instance: InstanceRef = null): Promise<void> {
  try {
    unwrap(await clientFor(instance).DELETE("/api/v1/backups/restore"));
  } finally {
    queryClient.removeQueries({ queryKey: ikey(instance, qk.restore) });
  }
}
