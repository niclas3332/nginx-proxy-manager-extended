import { useInfiniteQuery } from "@tanstack/react-query";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";

export type AuditEntry = components["schemas"]["AuditEntryBody"];

/** Filters of the audit list; empty strings mean "no filter". Kept in the URL (?action=&target_kind=&target_id=). */
export type AuditFilters = { action: string; targetKind: string; targetID: string };

export const pageSize = 50;

/**
 * Audit entries, newest first, in pages of 50. The next page starts before the time of the last entry
 * (the API's `before` cursor), so "Load more" continues where the list ends.
 */
export function useAudit(f: AuditFilters) {
  return useInfiniteQuery({
    queryKey: [...qk.audit, f],
    initialPageParam: "",
    queryFn: async ({ pageParam }): Promise<AuditEntry[]> => {
      const query = {
        limit: pageSize,
        ...(pageParam ? { before: pageParam } : {}),
        ...(f.action ? { action: f.action } : {}),
        ...(f.targetKind ? { target_kind: f.targetKind } : {}),
        ...(f.targetID ? { target_id: f.targetID } : {}),
      };
      return unwrap(await api.GET("/api/v1/audit", { params: { query } })).entries ?? [];
    },
    getNextPageParam: (last) => (last.length < pageSize ? undefined : last[last.length - 1].time),
  });
}
