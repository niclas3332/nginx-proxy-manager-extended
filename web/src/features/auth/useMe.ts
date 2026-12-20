import { useQuery, type UseQueryResult } from "@tanstack/react-query";
import { useCallback } from "react";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";
import { can, type ResourceKind } from "../../lib/grants";
import { useInstance } from "../fleet/instance";

export type Me = components["schemas"]["MeOutputBody"];

/** Sets setup_wizard of the cached user after a wizard change, so the redirect guard sees it without a refetch. */
export function setMeWizard(status: NonNullable<Me["setup_wizard"]>): void {
  queryClient.setQueryData<Me>(qk.me, (m) => (m ? { ...m, setup_wizard: status } : m));
}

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
 * const allowed = useCan(); allowed("hosts:snippets", "host", id); allowed("uptime:read", "*") = on all resources
 * Inside an InstanceProvider of another fleet instance only grants on all resources count (kind "*"): the controller
 * gives an instance the caller's scopes on all resources, never resource-limited ones.
 */
export function useCan(): (scope: string, kind?: ResourceKind | "*" | "any", id?: string) => boolean {
  const grants = useMe().data?.grants;
  const remote = useInstance() !== null;
  return useCallback(
    (scope, kind, id) => (remote ? can(grants ?? [], scope, "*") : can(grants ?? [], scope, kind, id)),
    [grants, remote],
  );
}
