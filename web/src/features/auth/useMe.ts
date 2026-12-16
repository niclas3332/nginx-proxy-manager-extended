import { useQuery, type UseQueryResult } from "@tanstack/react-query";
import { useCallback } from "react";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { can, type ResourceKind } from "../../lib/grants";

export type Me = components["schemas"]["MeOutputBody"];

/** The logged-in user and its grants. Loaded by the protected layout, so pages get it from the cache. */
export function useMe(): UseQueryResult<Me> {
  return useQuery({
    queryKey: qk.me,
    queryFn: async () => unwrap(await api.GET("/api/v1/auth/me")),
    staleTime: 60_000,
  });
}

/**
 * Permission check for hiding actions the user may not use (the API checks again).
 * const allowed = useCan(); allowed("hosts:snippets", "host", id)
 */
export function useCan(): (scope: string, kind?: ResourceKind, id?: string) => boolean {
  const grants = useMe().data?.grants;
  return useCallback((scope, kind, id) => can(grants ?? [], scope, kind, id), [grants]);
}
