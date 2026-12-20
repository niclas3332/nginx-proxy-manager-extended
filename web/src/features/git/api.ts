import { useMutation, useQuery } from "@tanstack/react-query";
import { clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { ikey, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";

export type GitSource = components["schemas"]["GitSourceBody"];
export type GitSourceCreate = components["schemas"]["CreateGitSourceBody"];
export type GitSourceUpdate = components["schemas"]["UpdateGitSourceBody"];
export type GitPreview = components["schemas"]["GitPreviewBody"];
export type GitTestResult = components["schemas"]["TestGitSourceOutputBody"];
export type Detection = components["schemas"]["DetectGitSourceOutputBody"];
export type Plan = components["schemas"]["Plan"];
export type Build = components["schemas"]["BuildBody"];
export type WebhookSecret = components["schemas"]["GitWebhookSecretBody"];

export type TargetKind = "site" | "app";

/** Scope family of a target: sites:* or apps:*. */
export const familyOf = (k: TargetKind) => (k === "site" ? "sites" : "apps");

/** Source and builds change every few seconds while a build runs, else slowly. */
const refetchInterval = 15_000;

const invalidateGit = (instance: InstanceRef) => invalidateFor(instance, qk.git);
const invalidateBuilds = (instance: InstanceRef) => invalidateFor(instance, qk.buildsAll);

/** The git source of one site or app; null when it has none. */
export function useTargetSource(kind: TargetKind, id: string) {
  const inst = useInstance();
  const filter = { target_kind: kind, target_id: id };
  return useQuery({
    queryKey: ikey(inst, qk.gitSources(filter)),
    queryFn: async (): Promise<GitSource | null> => {
      const r = unwrap(await clientFor(inst).GET("/api/v1/git-sources", { params: { query: filter } }));
      return (r.sources ?? [])[0] ?? null;
    },
    refetchInterval,
  });
}

/** The newest builds of a source. */
export function useSourceBuilds(sourceId: string, limit = 5) {
  const inst = useInstance();
  const filter = { source_id: sourceId, limit: String(limit) };
  return useQuery({
    queryKey: ikey(inst, qk.builds(filter)),
    queryFn: async (): Promise<Build[]> => unwrap(await clientFor(inst).GET("/api/v1/builds", { params: { query: { source_id: sourceId, limit } } })).builds ?? [],
    refetchInterval: (q) => ((q.state.data ?? []).some((b) => b.status === "queued" || b.status === "running") ? 3_000 : refetchInterval),
  });
}

export function usePreviews(sourceId: string) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.gitPreviews(sourceId)),
    queryFn: async (): Promise<GitPreview[]> => unwrap(await clientFor(inst).GET("/api/v1/git-sources/{id}/previews", { params: { path: { id: sourceId } } })).previews ?? [],
    refetchInterval,
  });
}

export async function createGitSource(body: GitSourceCreate, instance: InstanceRef = null) {
  try {
    return unwrap(await clientFor(instance).POST("/api/v1/git-sources", { body }));
  } finally {
    await invalidateGit(instance);
  }
}

export async function updateGitSource(id: string, body: GitSourceUpdate, instance: InstanceRef = null) {
  try {
    return unwrap(await clientFor(instance).PUT("/api/v1/git-sources/{id}", { params: { path: { id } }, body }));
  } finally {
    await invalidateGit(instance);
  }
}

export function useDeleteGitSource() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (id: string) => unwrap(await clientFor(inst).DELETE("/api/v1/git-sources/{id}", { params: { path: { id } } })),
    onSettled: async () => {
      await invalidateGit(inst);
      await invalidateBuilds(inst);
    },
  });
}

/** Connects and lists branches. An unreachable repository is a 200 answer with ok false and a code. */
export function useTestSource() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (id: string): Promise<GitTestResult> => unwrap(await clientFor(inst).POST("/api/v1/git-sources/{id}/test", { params: { path: { id } } })),
  });
}

export function useDetectSource() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async ({ id, branch }: { id: string; branch?: string }): Promise<Detection> =>
      unwrap(await clientFor(inst).POST("/api/v1/git-sources/{id}/detect", { params: { path: { id } }, body: branch ? { branch } : {} })),
  });
}

/** Trusts the SSH host key with this fingerprint (session only). */
export function useTrustHostKey() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async ({ id, fingerprint }: { id: string; fingerprint: string }) =>
      unwrap(await clientFor(inst).POST("/api/v1/git-sources/{id}/host-key", { params: { path: { id } }, body: { fingerprint } })),
    onSettled: () => invalidateGit(inst),
  });
}

export function useRotateKey() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (id: string) => unwrap(await clientFor(inst).POST("/api/v1/git-sources/{id}/key", { params: { path: { id } } })),
    onSettled: () => invalidateGit(inst),
  });
}

export function useRotateWebhookSecret() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (id: string) => unwrap(await clientFor(inst).POST("/api/v1/git-sources/{id}/webhook-secret", { params: { path: { id } } })),
    onSettled: () => invalidateGit(inst),
  });
}

export function useClearCache() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (id: string) => unwrap(await clientFor(inst).POST("/api/v1/git-sources/{id}/cache/clear", { params: { path: { id } } })),
  });
}

export function useTriggerBuild() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async ({ id, branch }: { id: string; branch?: string }) =>
      unwrap(await clientFor(inst).POST("/api/v1/git-sources/{id}/builds", { params: { path: { id } }, body: branch ? { branch } : {} })).build,
    onSettled: async () => {
      await invalidateGit(inst);
      await invalidateBuilds(inst);
    },
  });
}

export function useDeletePreview() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async ({ id, slug }: { id: string; slug: string }) =>
      unwrap(await clientFor(inst).DELETE("/api/v1/git-sources/{id}/previews/{slug}", { params: { path: { id, slug } } })),
    onSettled: () => invalidateGit(inst),
  });
}
