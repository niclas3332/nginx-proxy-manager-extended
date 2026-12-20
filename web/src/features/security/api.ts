import { queryOptions, useMutation, useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { api, clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { asSeverity, severityRank } from "./model";
import { ikey, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";
import { useLiveFleet, useMergedList, withData, type Selection, type Tagged } from "../fleet/lists";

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

/** The overview of this instance as a one-item list: the local part of the merged overview of every instance. */
const securityOverviewList = (fastUntil: number) =>
  queryOptions({
    queryKey: [...qk.securityOverview, "list"],
    queryFn: async ({ signal }): Promise<SecurityOverview[]> => [unwrap(await api.GET("/api/v1/security", { signal }))],
    refetchInterval: () => interval(fastUntil),
  });

/**
 * The overviews of every selected instance (one per instance, tagged), refetched like useSecurityOverview. A
 * controller reads the fleet cache (every 10 s); a scan shows its result there within the cache's refresh.
 */
export function useSecurityOverviews(fastUntil = 0) {
  return useMergedList({
    op: "get-security-overview",
    local: securityOverviewList(fastUntil),
    pick: (b) => [b as SecurityOverview],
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

type FindingsBody = { findings: SecurityFinding[]; truncated: boolean };

/**
 * Findings, worst first (the API default limit of 500) of every selected instance, each tagged with its instance.
 * selection narrows the page's selection (a target filter that names one instance). truncated: one instance had more.
 */
export function useSecurityFindings(filter: FindingFilter, fastUntil = 0, selection?: Selection) {
  const key: Record<string, string> = {
    status: filter.status,
    include_dev: String(filter.include_dev),
    previews: String(filter.previews),
    ...(filter.target && { target: filter.target }),
    ...(filter.min_severity && { min_severity: filter.min_severity }),
    ...(filter.package && { package: filter.package }),
    ...(filter.usage && { usage: filter.usage }),
  };
  const live = useLiveFleet<FindingsBody>(
    "list-security-findings",
    key,
    (b) => [{ findings: (b as { findings?: SecurityFinding[] | null }).findings ?? [], truncated: Boolean((b as { truncated?: boolean }).truncated) }],
    { key: qk.securityFindings(key), refetchInterval: () => interval(fastUntil), selection },
  );
  const items = live.query.data;
  const data = useMemo<{ findings: Tagged<SecurityFinding>[]; truncated: boolean } | undefined>(() => {
    if (!items) return undefined;
    const findings = items.flatMap((x) => x.findings.map((f) => ({ ...f, _instance: x._instance, _instanceName: x._instanceName })));
    // One instance keeps the server's order; several are put in the same order: severity, score, package.
    if (items.length > 1) findings.sort((x, y) => severityRank(asSeverity(y.severity)) - severityRank(asSeverity(x.severity)) || y.score - x.score || x.package.localeCompare(y.package));
    return { findings, truncated: items.some((x) => x.truncated) };
  }, [items]);
  return { query: withData(live.query, data), instances: live.instances };
}

export function useSecurityFinding(id: string) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.securityFinding(id)),
    queryFn: async ({ signal }): Promise<SecurityFindingDetail> =>
      unwrap(await clientFor(inst).GET("/api/v1/security/findings/{id}", { params: { path: { id } }, signal })),
  });
}

/** The package inventory of the live version of a target (or of one of its previews); q filters by name. */
export function useSecurityPackages(kind: "site" | "app", id: string, preview: string, q: string) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.securityPackages(kind, preview ? `${id}:${preview}` : id, q)),
    queryFn: async ({ signal }): Promise<SecurityPackages> =>
      unwrap(
        await clientFor(inst).GET("/api/v1/security/targets/{kind}/{id}/packages", {
          params: { path: { kind, id }, query: { ...(preview && { preview }), ...(q && { q }), limit: 500 } },
          signal,
        }),
      ),
  });
}

/** Scans the given targets ("site:<id>"), or every target the caller may deploy when none are given. */
export function useScanSecurity() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (targets: string[]) => unwrap(await clientFor(inst).POST("/api/v1/security/scan", { body: { targets } })),
    onSettled: () => invalidateFor(inst, qk.security),
  });
}

/** Scan settings; needs sites:read or apps:read on all resources (enabled false skips it). */
export function useSecuritySettings(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.securitySettings),
    enabled,
    queryFn: async (): Promise<SecuritySettings> => unwrap(await clientFor(inst).GET("/api/v1/settings/security")),
    staleTime: 5 * 60_000,
  });
}

/** Replaces the settings; a change of the exclusions or turning scanning on scans every target again. */
export async function saveSecuritySettings(body: SecuritySettingsInput, instance: InstanceRef = null): Promise<void> {
  try {
    unwrap(await clientFor(instance).PUT("/api/v1/settings/security", { body }));
  } finally {
    await Promise.all([invalidateFor(instance, qk.securitySettings), invalidateFor(instance, qk.security)]);
  }
}
