import { queryOptions, useMutation, useQuery } from "@tanstack/react-query";
import { api, clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { ikey, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";

export type Network = components["schemas"]["NetworkEntityBody"];
export type NetworkInput = components["schemas"]["NetworkInputBody"];
export type NetworkChange = components["schemas"]["NetworkChangeOutputBody"];

/** The network list of this instance (the local part of a merged list). */
export const networksQuery = queryOptions({
  queryKey: qk.networks,
  queryFn: async (): Promise<Network[]> => unwrap(await api.GET("/api/v1/networks")).networks ?? [],
});

/** The networks of the current instance (InstanceProvider; this instance without one). */
export function useNetworks() {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.networks),
    queryFn: async (): Promise<Network[]> => unwrap(await clientFor(inst).GET("/api/v1/networks")).networks ?? [],
  });
}

/** Creates (id undefined) or replaces a network. dryRun only renders the nginx diff; nothing is saved. */
export async function saveNetwork(
  body: NetworkInput,
  id: string | undefined,
  dryRun: boolean,
  instance: InstanceRef = null,
): Promise<NetworkChange> {
  const query = { dry_run: dryRun };
  const client = clientFor(instance);
  try {
    return id
      ? unwrap(await client.PUT("/api/v1/networks/{id}", { params: { path: { id }, query }, body }))
      : unwrap(await client.POST("/api/v1/networks", { params: { query }, body }));
  } finally {
    // Also after an error: nginx_reload_failed means the change is saved.
    if (!dryRun) await invalidateFor(instance, qk.networks);
  }
}

/** DELETE; answers 409 in_use while a host uses the network. */
export function useDeleteNetwork(instance?: InstanceRef) {
  const ctx = useInstance();
  const inst = instance === undefined ? ctx : instance;
  return useMutation({
    mutationFn: async (id: string) => unwrap(await clientFor(inst).DELETE("/api/v1/networks/{id}", { params: { path: { id } } })),
    onSettled: () => invalidateFor(inst, qk.networks),
  });
}
