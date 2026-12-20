import { queryOptions, useMutation, useQuery } from "@tanstack/react-query";
import { api, clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { ikey, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";

export type AccessList = components["schemas"]["AccessListBody"];
export type AccessListInput = components["schemas"]["AccessListInputBody"];
export type AccessListChange = components["schemas"]["AccessListChangeOutputBody"];

/** The access list list of this instance (the local part of a merged list). */
export const accessListsQuery = queryOptions({
  queryKey: qk.accessLists,
  queryFn: async (): Promise<AccessList[]> => unwrap(await api.GET("/api/v1/access-lists")).access_lists ?? [],
});

/** The access lists of the current instance (InstanceProvider; this instance without one). */
export function useAccessLists() {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.accessLists),
    queryFn: async (): Promise<AccessList[]> => unwrap(await clientFor(inst).GET("/api/v1/access-lists")).access_lists ?? [],
  });
}

export function useAccessList(id: string) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.accessList(id)),
    queryFn: async () => unwrap(await clientFor(inst).GET("/api/v1/access-lists/{id}", { params: { path: { id } } })).access_list,
  });
}

/** Creates (id undefined) or replaces an access list on an instance (null = this one). dryRun only renders the nginx diff; nothing is saved. */
export async function saveAccessList(
  body: AccessListInput,
  id: string | undefined,
  dryRun: boolean,
  instance: InstanceRef = null,
): Promise<AccessListChange> {
  const query = { dry_run: dryRun };
  const client = clientFor(instance);
  try {
    return id
      ? unwrap(await client.PUT("/api/v1/access-lists/{id}", { params: { path: { id }, query }, body }))
      : unwrap(await client.POST("/api/v1/access-lists", { params: { query }, body }));
  } finally {
    // Also after an error: nginx_reload_failed means the change is saved.
    if (!dryRun) await invalidateFor(instance, qk.accessLists);
  }
}

/** DELETE; answers 409 in_use while a host uses the list. */
export function useDeleteAccessList(instance?: InstanceRef) {
  const ctx = useInstance();
  const inst = instance === undefined ? ctx : instance;
  return useMutation({
    mutationFn: async (id: string) => unwrap(await clientFor(inst).DELETE("/api/v1/access-lists/{id}", { params: { path: { id } } })),
    onSettled: () => invalidateFor(inst, qk.accessLists),
  });
}
