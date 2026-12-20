import { useMutation, useQuery } from "@tanstack/react-query";
import { api, clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";
import { ikey, useInstance } from "../fleet/instance";

export type Network = components["schemas"]["NetworkEntityBody"];
export type NetworkInput = components["schemas"]["NetworkInputBody"];
export type NetworkChange = components["schemas"]["NetworkChangeOutputBody"];

function invalidate() {
  return queryClient.invalidateQueries({ queryKey: qk.networks });
}

/** The networks of the current instance (InstanceProvider; this instance without one). */
export function useNetworks() {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.networks),
    queryFn: async (): Promise<Network[]> => unwrap(await clientFor(inst).GET("/api/v1/networks")).networks ?? [],
  });
}

/** Creates (id undefined) or replaces a network. dryRun only renders the nginx diff; nothing is saved. */
export async function saveNetwork(body: NetworkInput, id: string | undefined, dryRun: boolean): Promise<NetworkChange> {
  const query = { dry_run: dryRun };
  try {
    return id
      ? unwrap(await api.PUT("/api/v1/networks/{id}", { params: { path: { id }, query }, body }))
      : unwrap(await api.POST("/api/v1/networks", { params: { query }, body }));
  } finally {
    // Also after an error: nginx_reload_failed means the change is saved.
    if (!dryRun) await invalidate();
  }
}

/** DELETE; answers 409 in_use while a host uses the network. */
export function useDeleteNetwork() {
  return useMutation({
    mutationFn: async (id: string) => unwrap(await api.DELETE("/api/v1/networks/{id}", { params: { path: { id } } })),
    onSettled: invalidate,
  });
}
