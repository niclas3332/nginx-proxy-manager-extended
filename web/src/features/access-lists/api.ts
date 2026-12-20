import { useMutation, useQuery } from "@tanstack/react-query";
import { api, clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";
import { ikey, useInstance } from "../fleet/instance";

export type AccessList = components["schemas"]["AccessListBody"];
export type AccessListInput = components["schemas"]["AccessListInputBody"];
export type AccessListChange = components["schemas"]["AccessListChangeOutputBody"];

function invalidate() {
  return queryClient.invalidateQueries({ queryKey: qk.accessLists });
}

/** The access lists of the current instance (InstanceProvider; this instance without one). */
export function useAccessLists() {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.accessLists),
    queryFn: async (): Promise<AccessList[]> => unwrap(await clientFor(inst).GET("/api/v1/access-lists")).access_lists ?? [],
  });
}

export function useAccessList(id: string) {
  return useQuery({
    queryKey: qk.accessList(id),
    queryFn: async () => unwrap(await api.GET("/api/v1/access-lists/{id}", { params: { path: { id } } })).access_list,
  });
}

/** Creates (id undefined) or replaces an access list. dryRun only renders the nginx diff; nothing is saved. */
export async function saveAccessList(body: AccessListInput, id: string | undefined, dryRun: boolean): Promise<AccessListChange> {
  const query = { dry_run: dryRun };
  try {
    return id
      ? unwrap(await api.PUT("/api/v1/access-lists/{id}", { params: { path: { id }, query }, body }))
      : unwrap(await api.POST("/api/v1/access-lists", { params: { query }, body }));
  } finally {
    // Also after an error: nginx_reload_failed means the change is saved.
    if (!dryRun) await invalidate();
  }
}

/** DELETE; answers 409 in_use while a host uses the list. */
export function useDeleteAccessList() {
  return useMutation({
    mutationFn: async (id: string) => unwrap(await api.DELETE("/api/v1/access-lists/{id}", { params: { path: { id } } })),
    onSettled: invalidate,
  });
}
