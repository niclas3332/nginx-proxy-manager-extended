import { useMutation, useQuery } from "@tanstack/react-query";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";

export type NPMImport = components["schemas"]["GetNPMImportOutputBody"];
export type ImportSession = components["schemas"]["ImportSessionBody"];
export type ImportItem = components["schemas"]["ImportItemBody"];
export type ImportIssue = components["schemas"]["ImportIssueBody"];
export type ImportRunInput = components["schemas"]["RunNPMImportInputBody"];
export type ImportRunResult = components["schemas"]["ImportRunResultBody"];
/** Holds the NPM database password: keep it in component state only (never in a query or mutation cache). */
export type NPMDatabaseInput = components["schemas"]["OpenNPMImportDatabaseInputBody"];

/** The folder source and the current session (null when there is none). The session is the wizard's state. */
export function useNPMImport() {
  return useQuery({
    queryKey: qk.npmImport,
    queryFn: async (): Promise<NPMImport> => unwrap(await api.GET("/api/v1/import/npm")),
  });
}

/** Puts a session (or null) into the cached GET answer, so the page shows it without another request. */
export function setImportSession(session: ImportSession | null) {
  if (queryClient.getQueryData(qk.npmImport)) {
    queryClient.setQueryData<NPMImport>(qk.npmImport, (old) => old && { ...old, session });
  } else {
    void queryClient.invalidateQueries({ queryKey: qk.npmImport });
  }
}

// The open requests are plain functions, not mutations: a mutation would keep its variables (the archive, the
// database password) in the mutation cache.

/** Sends the archive as the raw request body (application/octet-stream, not JSON). */
export async function uploadNPMImport(file: File): Promise<ImportSession> {
  const { session } = unwrap(
    await api.POST("/api/v1/import/npm/upload", {
      // The schema types a binary body as string; fetch sends the File as is.
      body: file as unknown as string,
      bodySerializer: (b) => b,
      headers: { "Content-Type": "application/octet-stream" },
    }),
  );
  setImportSession(session);
  return session;
}

/** path is relative to NPME_IMPORT_PATH; "" opens NPME_IMPORT_PATH itself. */
export async function openNPMImportPath(path: string): Promise<ImportSession> {
  const { session } = unwrap(await api.POST("/api/v1/import/npm/path", { body: { path } }));
  setImportSession(session);
  return session;
}

/** Opens NPM's MySQL/MariaDB or PostgreSQL database; keeps the certificate files of the current session. */
export async function openNPMImportDatabase(body: NPMDatabaseInput): Promise<ImportSession> {
  const { session } = unwrap(await api.POST("/api/v1/import/npm/database", { body }));
  setImportSession(session);
  return session;
}

/**
 * Imports the selection (and what it depends on). dryRun only checks it with nginx. After a real run the session
 * ends and the imported objects exist, also after nginx_reload_failed: every list is invalidated. Not awaited, so
 * the caller shows its result before the import query answers "no session".
 */
export async function runNPMImport(body: ImportRunInput, dryRun: boolean): Promise<ImportRunResult> {
  try {
    return unwrap(await api.POST("/api/v1/import/npm/run", { params: { query: { dry_run: dryRun } }, body }));
  } finally {
    if (!dryRun) {
      for (const queryKey of [qk.hosts, qk.accessLists, qk.certificates, qk.dnsCredentials, qk.audit, qk.npmImport]) {
        void queryClient.invalidateQueries({ queryKey });
      }
    }
  }
}

/** DELETE: drops the session and the data it holds. */
export function useDiscardNPMImport() {
  return useMutation({
    mutationFn: async () => unwrap(await api.DELETE("/api/v1/import/npm")),
    onSuccess: () => setImportSession(null),
    onSettled: () => queryClient.invalidateQueries({ queryKey: qk.npmImport }),
  });
}

/** Holds the NPM login: keep it in component state only until the request is sent (never in a query or mutation cache). */
export type NPMApiInput = components["schemas"]["OpenNPMImportAPIInputBody"];

/** Logs in to NPM's admin API and reads its hosts, access lists and certificates (no files, no private keys). */
export async function openNPMImportApi(body: NPMApiInput): Promise<ImportSession> {
  const { session } = unwrap(await api.POST("/api/v1/import/npm/api", { body }));
  setImportSession(session);
  return session;
}

export type AccesslogImport = components["schemas"]["GetAccesslogImportOutputBody"];
export type AccesslogSession = components["schemas"]["AccesslogSessionBody"];
export type AccesslogJob = components["schemas"]["AccesslogJobBody"];
export type AccesslogMapping = components["schemas"]["AccesslogMappingBody"];

/** The open collector session and the last job; refetches every 2 s while the job runs. */
export function useAccesslogImport() {
  return useQuery({
    queryKey: qk.accesslogImport,
    queryFn: async ({ signal }): Promise<AccesslogImport> => unwrap(await api.GET("/api/v1/import/accesslog", { signal })),
    refetchInterval: (q) => (q.state.data?.job?.state === "running" ? 2000 : false),
  });
}

function refreshAccesslog() {
  return queryClient.invalidateQueries({ queryKey: qk.accesslogImport });
}

/** Reads the hosts and the time range of an accesslog-collector API (nothing is imported yet). */
export async function openAccesslogImport(url: string): Promise<AccesslogSession> {
  try {
    return unwrap(await api.POST("/api/v1/import/accesslog", { body: { url } })).session;
  } finally {
    void refreshAccesslog();
  }
}

/** Starts the import in the background (202). */
export async function runAccesslogImport(body: components["schemas"]["RunAccesslogImportInputBody"]): Promise<AccesslogJob> {
  try {
    return unwrap(await api.POST("/api/v1/import/accesslog/run", { body })).job;
  } finally {
    void refreshAccesslog();
    // the imported days change every analytics number
    void queryClient.invalidateQueries({ queryKey: qk.analytics });
  }
}

/** Cancels a running job, or discards the session. */
export async function cancelAccesslogImport(): Promise<void> {
  try {
    unwrap(await api.DELETE("/api/v1/import/accesslog"));
  } finally {
    void refreshAccesslog();
  }
}
