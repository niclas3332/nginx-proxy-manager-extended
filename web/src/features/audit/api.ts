import { useInfiniteQuery } from "@tanstack/react-query";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";

export type AuditEntry = components["schemas"]["AuditEntryBody"];

/** Filters of the audit list; empty strings mean "no filter". Kept in the URL (?action=&target_kind=&target_id=). */
export type AuditFilters = { action: string; targetKind: string; targetID: string };

export const pageSize = 50;

type AuditPage = { entries: AuditEntry[]; next: string };

/**
 * Audit entries, newest first, in pages of 50. The next page starts after the last entry (the API's `next_cursor`
 * of time and ID), so "Load more" continues where the list ends, also across entries of the same millisecond.
 */
export function useAudit(f: AuditFilters) {
  return useInfiniteQuery({
    queryKey: [...qk.audit, f],
    initialPageParam: "",
    queryFn: async ({ pageParam }): Promise<AuditPage> => {
      const query = {
        limit: pageSize,
        ...(pageParam ? { cursor: pageParam } : {}),
        ...(f.action ? { action: f.action } : {}),
        ...(f.targetKind ? { target_kind: f.targetKind } : {}),
        ...(f.targetID ? { target_id: f.targetID } : {}),
      };
      const body = unwrap(await api.GET("/api/v1/audit", { params: { query } }));
      return { entries: body.entries ?? [], next: body.next_cursor };
    },
    getNextPageParam: (last) => last.next || undefined,
  });
}
