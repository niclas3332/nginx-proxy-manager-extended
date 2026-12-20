import { useMutation, useQuery } from "@tanstack/react-query";
import { api, clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";
import { ikey, useInstance } from "../fleet/instance";

export type SecurityOverview = components["schemas"]["GetSecurityOverviewOutputBody"];
export type SecurityTarget = components["schemas"]["SecurityTargetBody"];
export type SecurityFinding = components["schemas"]["SecurityFindingBody"];
export type SecurityFindingDetail = components["schemas"]["GetSecurityFindingOutputBody"];
export type SecurityLockfile = components["schemas"]["SecurityLockfileBody"];
export type SecurityPackages = components["schemas"]["ListSecurityPackagesOutputBody"];
export type SecuritySettings = components["schemas"]["SecuritySettingsOutputBody"];
export type SecuritySettingsInput = components["schemas"]["SecuritySettingsBody"];

/** Lists refetch every 60 s (Ruling 19); right after "Scan now" every 3 s until fastUntil (unix ms). */
const slow = 60_000;
const fast = 3_000;
const interval = (fastUntil: number) => (Date.now() < fastUntil ? fast : slow);

/** Targets of the caller with their scan state and open findings by severity. */
export function useSecurityOverview(fastUntil = 0) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.securityOverview),
    queryFn: async ({ signal }): Promise<SecurityOverview> => unwrap(await clientFor(inst).GET("/api/v1/security", { signal })),
    refetchInterval: () => interval(fastUntil),
  });
}

export type FindingFilter = {
  target?: string;
  min_severity?: "low" | "medium" | "high" | "critical";
  status: "open" | "resolved" | "all";
  include_dev: boolean;
  previews: boolean;
  package?: string;
  usage?: "imported" | "not_imported" | "unknown";
};

/** Findings, worst first (the API default limit of 500). */
export function useSecurityFindings(filter: FindingFilter, fastUntil = 0) {
  const key: Record<string, string> = {
    status: filter.status,
    include_dev: String(filter.include_dev),
    previews: String(filter.previews),
    ...(filter.target && { target: filter.target }),
    ...(filter.min_severity && { min_severity: filter.min_severity }),
    ...(filter.package && { package: filter.package }),
    ...(filter.usage && { usage: filter.usage }),
  };
  return useQuery({
    queryKey: qk.securityFindings(key),
    queryFn: async ({ signal }) => {
      const body = unwrap(await api.GET("/api/v1/security/findings", { params: { query: filter }, signal }));
      return { findings: body.findings ?? [], truncated: body.truncated };
    },
    refetchInterval: () => interval(fastUntil),
  });
}

export function useSecurityFinding(id: string) {
  return useQuery({
    queryKey: qk.securityFinding(id),
    queryFn: async ({ signal }): Promise<SecurityFindingDetail> =>
      unwrap(await api.GET("/api/v1/security/findings/{id}", { params: { path: { id } }, signal })),
  });
}

/** The package inventory of the live version of a target (or of one of its previews); q filters by name. */
export function useSecurityPackages(kind: "site" | "app", id: string, preview: string, q: string) {
  return useQuery({
    queryKey: qk.securityPackages(kind, preview ? `${id}:${preview}` : id, q),
    queryFn: async ({ signal }): Promise<SecurityPackages> =>
      unwrap(
        await api.GET("/api/v1/security/targets/{kind}/{id}/packages", {
          params: { path: { kind, id }, query: { ...(preview && { preview }), ...(q && { q }), limit: 500 } },
          signal,
        }),
      ),
  });
}

/** Scans the given targets ("site:<id>"), or every target the caller may deploy when none are given. */
export function useScanSecurity() {
  return useMutation({
    mutationFn: async (targets: string[]) => unwrap(await api.POST("/api/v1/security/scan", { body: { targets } })),
    onSettled: () => queryClient.invalidateQueries({ queryKey: qk.security }),
  });
}

/** Scan settings; needs sites:read or apps:read on all resources (enabled false skips it). */
export function useSecuritySettings(enabled = true) {
  return useQuery({
    queryKey: qk.securitySettings,
    enabled,
    queryFn: async (): Promise<SecuritySettings> => unwrap(await api.GET("/api/v1/settings/security")),
    staleTime: 5 * 60_000,
  });
}

/** Replaces the settings; a change of the exclusions or turning scanning on scans every target again. */
export async function saveSecuritySettings(body: SecuritySettingsInput): Promise<void> {
  try {
    unwrap(await api.PUT("/api/v1/settings/security", { body }));
  } finally {
    await Promise.all([queryClient.invalidateQueries({ queryKey: qk.securitySettings }), queryClient.invalidateQueries({ queryKey: qk.security })]);
  }
}
