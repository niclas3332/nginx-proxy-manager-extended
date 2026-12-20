import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { useLivePages } from "../fleet/lists";

export type AuditEntry = components["schemas"]["AuditEntryBody"];

/** Filters of the audit list; empty strings mean "no filter". Kept in the URL (?action=&target_kind=&target_id=). */
export type AuditFilters = { action: string; targetKind: string; targetID: string };

export const pageSize = 50;

/**
 * Audit entries, newest first, in pages of 50, of every selected instance merged by time. The next page starts after
 * the last entry (the API's `next_cursor` of time and ID), so "Load more" continues where the list ends, also across
 * entries of the same millisecond.
 */
export function useAudit(f: AuditFilters) {
  const query = {
    limit: String(pageSize),
    ...(f.action ? { action: f.action } : {}),
    ...(f.targetKind ? { target_kind: f.targetKind } : {}),
    ...(f.targetID ? { target_id: f.targetID } : {}),
  };
  return useLivePages<AuditEntry>("list-audit", query, (b) => (b as { entries?: AuditEntry[] | null }).entries ?? [], (e) => Date.parse(e.time), { key: [...qk.audit, f] });
}
