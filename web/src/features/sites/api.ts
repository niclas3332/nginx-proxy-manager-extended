import { keepPreviousData, queryOptions, useMutation, useQuery } from "@tanstack/react-query";
import { api, ApiError, clientFor, fleetForwardedHeader, unwrap, type Problem } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components, operations } from "../../api/schema";
import { ikey, instanceUrl, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";

export type Site = components["schemas"]["SiteBody"];
export type SiteVersion = components["schemas"]["VersionBody"];
export type ReleaseSource = components["schemas"]["ReleaseSourceBody"];
export type ReleaseSourceInput = components["schemas"]["PutReleaseSourceInputBody"];
export type SiteWorkflow = components["schemas"]["SiteWorkflowOutputBody"];
export type WorkflowParams = operations["get-site-workflow"]["parameters"]["query"];
export type UploadResult = components["schemas"]["UploadBody"];
export type CheckResult = components["schemas"]["CheckReleaseOutputBody"];
export type SitesSettings = components["schemas"]["SitesSettingsOutputBody"];

/** Largest archive the API accepts (256 MiB). */
export const maxUploadBytes = 256 * 1024 * 1024;

/** Lists and the site page refetch every 30 s (Ruling 26). */
const refetchInterval = 30_000;

/** A deploy, activation or settings change touches the list, the site, its versions and release status: refetch all. */
const invalidateSites = (instance: InstanceRef) => invalidateFor(instance, qk.sites);

/** The site list of this instance (the local part of a merged list). */
export const sitesQuery = queryOptions({
  queryKey: qk.sites,
  queryFn: async (): Promise<Site[]> => unwrap(await api.GET("/api/v1/sites")).sites ?? [],
  refetchInterval,
});

/** The sites of the current instance (InstanceProvider; this instance without one). */
export function useSites(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.sites),
    enabled,
    queryFn: async (): Promise<Site[]> => unwrap(await clientFor(inst).GET("/api/v1/sites")).sites ?? [],
    refetchInterval,
  });
}

export function useSite(id: string) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.site(id)),
    queryFn: async () => unwrap(await clientFor(inst).GET("/api/v1/sites/{id}", { params: { path: { id } } })).site,
    refetchInterval,
  });
}

/** Newest first. */
export function useSiteVersions(id: string) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.siteVersions(id)),
    queryFn: async (): Promise<SiteVersion[]> =>
      unwrap(await clientFor(inst).GET("/api/v1/sites/{id}/versions", { params: { path: { id } } })).versions ?? [],
    refetchInterval,
  });
}

/** The GitHub release source; null when the site has none (404 not_found). */
export function useReleaseSource(id: string) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.siteRelease(id)),
    queryFn: async (): Promise<ReleaseSource | null> => {
      try {
        return unwrap(await clientFor(inst).GET("/api/v1/sites/{id}/release-source", { params: { path: { id } } })).release_source;
      } catch (e) {
        if (e instanceof ApiError && e.problem.code === "not_found") return null;
        throw e;
      }
    },
    refetchInterval,
  });
}

/** The sites quota and the storage in use (needs sites:read on all sites). */
export function useSitesSettings(enabled: boolean) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.sitesSettings),
    enabled,
    queryFn: async (): Promise<SitesSettings> => unwrap(await clientFor(inst).GET("/api/v1/settings/sites")),
    refetchInterval,
  });
}

export async function saveSitesSettings(quotaMB: number, instance: InstanceRef = null): Promise<void> {
  try {
    unwrap(await clientFor(instance).PUT("/api/v1/settings/sites", { body: { sites_quota_mb: quotaMB } }));
  } finally {
    await queryClient.invalidateQueries({ queryKey: ikey(instance, qk.sitesSettings) });
  }
}

/** The generated workflow; keeps the last answer while new inputs load, so the YAML does not flicker. */
export function useSiteWorkflow(id: string, params: WorkflowParams, enabled: boolean) {
  // Empty inputs are left out: the server fills in its defaults.
  const query = Object.fromEntries(Object.entries(params).filter(([, v]) => v !== undefined && v !== "")) as WorkflowParams;
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.siteWorkflow(id, query as Record<string, string>)),
    enabled,
    queryFn: async () => unwrap(await clientFor(inst).GET("/api/v1/sites/{id}/workflow", { params: { path: { id }, query } })),
    placeholderData: keepPreviousData,
    staleTime: 5 * 60_000,
  });
}

export async function createSite(body: { name: string; keep_versions: number }, instance: InstanceRef = null): Promise<Site> {
  try {
    return unwrap(await clientFor(instance).POST("/api/v1/sites", { body })).site;
  } finally {
    await invalidateSites(instance);
  }
}

export async function updateSite(id: string, body: { name: string; keep_versions: number }, instance: InstanceRef = null): Promise<Site> {
  try {
    return unwrap(await clientFor(instance).PUT("/api/v1/sites/{id}", { params: { path: { id } }, body })).site;
  } finally {
    await invalidateSites(instance);
  }
}

/** DELETE; 409 in_use while a host serves the site. The queries of the deleted site are dropped, not refetched (404). */
export function useDeleteSite() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (id: string) => unwrap(await clientFor(inst).DELETE("/api/v1/sites/{id}", { params: { path: { id } } })),
    onSuccess: (_data, id) => queryClient.removeQueries({ queryKey: ikey(inst, qk.site(id)) }),
    onSettled: () => invalidateFor(inst, qk.sites),
  });
}

export function useActivateVersion() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async ({ siteId, versionId }: { siteId: string; versionId: string }) =>
      unwrap(await clientFor(inst).POST("/api/v1/sites/{id}/versions/{version}/activate", { params: { path: { id: siteId, version: versionId } } })).version,
    onSettled: () => invalidateSites(inst),
  });
}

/** 409 no_previous_version without a previous version. */
export function useRollbackSite() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (siteId: string) => unwrap(await clientFor(inst).POST("/api/v1/sites/{id}/rollback", { params: { path: { id: siteId } } })).version,
    onSettled: () => invalidateSites(inst),
  });
}

/** 409 version_active for the live version. */
export function useDeleteVersion() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async ({ siteId, versionId }: { siteId: string; versionId: string }) =>
      unwrap(await clientFor(inst).DELETE("/api/v1/sites/{id}/versions/{version}", { params: { path: { id: siteId, version: versionId } } })),
    onSettled: () => invalidateSites(inst),
  });
}

/** Replaces the release source; token omitted keeps the stored token, "" removes it. */
export async function saveReleaseSource(id: string, body: ReleaseSourceInput, instance: InstanceRef = null): Promise<ReleaseSource> {
  try {
    return unwrap(await clientFor(instance).PUT("/api/v1/sites/{id}/release-source", { params: { path: { id } }, body })).release_source;
  } finally {
    await invalidateSites(instance);
  }
}

export function useDeleteReleaseSource() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (id: string) => unwrap(await clientFor(inst).DELETE("/api/v1/sites/{id}/release-source", { params: { path: { id } } })),
    onSettled: () => invalidateSites(inst),
  });
}

/**
 * Asks GitHub now; 429 rate_limited after 10 checks per minute in the instance. The check runs in the background on the
 * server (a large asset may take minutes): it starts with async=true and polls the check every 2 s until it ended.
 */
export function useCheckRelease() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (id: string): Promise<CheckResult> => {
      const client = clientFor(inst);
      let r = unwrap(await client.POST("/api/v1/sites/{id}/release-source/check", { params: { path: { id }, query: { async: true } } }));
      while (r.running) {
        await new Promise((resolve) => setTimeout(resolve, 2000));
        r = unwrap(await client.GET("/api/v1/sites/{id}/release-source/checks/{check}", { params: { path: { id, check: r.check_id } } }));
      }
      return r;
    },
    onSettled: () => invalidateSites(inst),
  });
}

function asProblem(v: unknown, status: number): Problem | null {
  if (typeof v !== "object" || v === null || typeof (v as { code?: unknown }).code !== "string") return null;
  const p = v as Problem;
  return { ...p, status: typeof p.status === "number" ? p.status : status };
}

/** The problem of a failed upload; nginx answers 413 with HTML before the request reaches npme. */
function uploadProblem(status: number, body: string, statusText: string, tooLargeHint: string): Problem {
  let parsed: unknown = null;
  try {
    parsed = JSON.parse(body);
  } catch {
    // not JSON
  }
  const p = asProblem(parsed, status);
  if (p) return p;
  if (status === 413) {
    return { status, code: "body_too_large", detail: "The archive is larger than 256 MiB.", hint: tooLargeHint };
  }
  return { status, code: `http_${status}`, detail: statusText || `HTTP ${status}` };
}

/** Query of an upload: activate and, when set, label. */
export function uploadQuery(opts: { activate: boolean; label: string }): URLSearchParams {
  const q = new URLSearchParams({ activate: String(opts.activate) });
  if (opts.label) q.set("label", opts.label);
  return q;
}

/** Uploads an archive as a new version of a site (postArchive); on another instance through the fleet proxy. */
export function uploadSiteVersion(
  siteId: string,
  archive: Blob,
  opts: { activate: boolean; label: string },
  onProgress: (loaded: number, total: number) => void,
  signal: AbortSignal,
  instance: InstanceRef = null,
): Promise<UploadResult> {
  const url = instanceUrl(instance, `/api/v1/sites/${encodeURIComponent(siteId)}/versions?${uploadQuery(opts)}`);
  return postArchive<UploadResult>(url, archive, onProgress, signal, () => invalidateSites(instance));
}

/**
 * POSTs an archive to url with XMLHttpRequest (fetch has no upload progress) and resolves with the JSON answer.
 * onProgress gets the sent bytes; abort through signal rejects with an AbortError. Errors are ApiErrors like those of
 * api; a 401 clears the query cache, so the login guard takes over (as the api client's 401 handler does). refetch
 * runs after every answer, error and abort (the server may have stored the version anyway).
 */
export function postArchive<T>(
  url: string,
  archive: Blob,
  onProgress: (loaded: number, total: number) => void,
  signal: AbortSignal,
  refetch: () => unknown,
  // Hint of a 413 (nginx answers before npme): the text of the kind of upload.
  tooLargeHint = "Leave out source maps or large media, or serve them from elsewhere.",
  // Extra request headers (the setup code of the restore before the claim).
  headers: Record<string, string> = {},
): Promise<T> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", url);
    xhr.withCredentials = true;
    xhr.setRequestHeader("X-NPME-Request", "1");
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    for (const [k, v] of Object.entries(headers)) xhr.setRequestHeader(k, v);
    xhr.upload.onprogress = (e) => onProgress(e.loaded, e.lengthComputable ? e.total : archive.size);
    xhr.onload = () => {
      // A 401 an instance sent through the fleet proxy does not end the session here.
      if (xhr.status === 401 && xhr.getResponseHeader(fleetForwardedHeader) !== "1") {
        queryClient.clear();
        reject(new ApiError(uploadProblem(xhr.status, xhr.responseText, xhr.statusText, tooLargeHint)));
        return;
      }
      void refetch();
      if (xhr.status >= 200 && xhr.status < 300) {
        try {
          resolve(JSON.parse(xhr.responseText) as T);
        } catch {
          reject(new ApiError({ status: xhr.status, code: "invalid_response", detail: "npme sent an answer that is not JSON." }));
        }
        return;
      }
      reject(new ApiError(uploadProblem(xhr.status, xhr.responseText, xhr.statusText, tooLargeHint)));
    };
    // The server may have stored (and activated) the version before the connection broke or the user cancelled.
    xhr.onerror = () => {
      void refetch();
      reject(new Error("The upload failed: npme could not be reached or closed the connection."));
    };
    xhr.onabort = () => {
      void refetch();
      reject(new DOMException("The upload was cancelled.", "AbortError"));
    };
    if (signal.aborted) {
      reject(new DOMException("The upload was cancelled.", "AbortError"));
      return;
    }
    signal.addEventListener("abort", () => xhr.abort(), { once: true });
    xhr.send(archive);
  });
}
