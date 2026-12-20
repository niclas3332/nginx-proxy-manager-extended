import { useMutation, useQuery } from "@tanstack/react-query";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";

export type Fleet = components["schemas"]["FleetOutputBody"];
export type FleetInstance = components["schemas"]["FleetInstanceBody"];
export type FleetManaged = components["schemas"]["FleetManagedBody"];
export type FleetPeer = components["schemas"]["FleetPeerBody"];
export type FleetSettings = components["schemas"]["FleetSettingsBody"];
export type FleetConnText = components["schemas"]["FleetConnTextOutputBody"];

const invalidateFleet = () => queryClient.invalidateQueries({ queryKey: qk.fleet });

/**
 * The fleet state. enabled false skips the request (no settings:write). The Fleet page refetches every 10 s; the
 * banner on the other pages ("background") only every 60 s and not at all while the fleet is off.
 */
export function useFleet(enabled = true, background = false) {
  return useQuery({
    queryKey: qk.fleet,
    enabled,
    queryFn: async (): Promise<Fleet> => unwrap(await api.GET("/api/v1/fleet")),
    refetchInterval: background ? (q) => (q.state.data && q.state.data.role !== "off" ? 60_000 : false) : 10_000,
  });
}

export function useSetFleetRole() {
  return useMutation({
    mutationFn: async (role: "off" | "controller") => unwrap(await api.PUT("/api/v1/fleet/role", { body: { role } })),
    onSettled: invalidateFleet,
  });
}

export function useUpdateFleetSettings() {
  return useMutation({
    mutationFn: async (body: { name?: string; offline_delay_minutes: number }) =>
      unwrap(await api.PUT("/api/v1/fleet/settings", { body })),
    onSettled: invalidateFleet,
  });
}

export function useAddInstance() {
  return useMutation({
    mutationFn: async (body: { text: string; name?: string }) => unwrap(await api.POST("/api/v1/fleet/instances", { body })),
    onSettled: invalidateFleet,
  });
}

/** Renames an instance or changes its priority. */
export function useUpdateInstance() {
  return useMutation({
    mutationFn: async ({ id, ...body }: { id: string; name?: string; priority?: number }) =>
      unwrap(await api.PATCH("/api/v1/fleet/instances/{id}", { params: { path: { id } }, body })),
    onSettled: invalidateFleet,
  });
}

export function useReconnectInstance() {
  return useMutation({
    mutationFn: async (id: string) =>
      unwrap(await api.POST("/api/v1/fleet/instances/{id}/reconnect", { params: { path: { id } } })),
    onSettled: invalidateFleet,
  });
}

export function useRemoveInstance() {
  return useMutation({
    mutationFn: async (id: string) => unwrap(await api.DELETE("/api/v1/fleet/instances/{id}", { params: { path: { id } } })),
    onSettled: invalidateFleet,
  });
}

export function useUpdateController() {
  return useMutation({
    mutationFn: async (preset: string) => unwrap(await api.PUT("/api/v1/fleet/controller", { body: { preset } })),
    onSettled: invalidateFleet,
  });
}

export function useRemoveController() {
  return useMutation({
    mutationFn: async () => unwrap(await api.DELETE("/api/v1/fleet/controller")),
    onSettled: invalidateFleet,
  });
}

/**
 * Creates a connection text. A plain function on purpose: useMutation would keep the answer (with the text, a secret)
 * in the mutation cache. The caller holds the result in state and drops it when the dialog closes.
 */
export async function createConnectionText(preset: string): Promise<FleetConnText> {
  const res = unwrap(await api.POST("/api/v1/fleet/connection-text", { body: { preset } }));
  void invalidateFleet();
  return res;
}

export type FleetShare = components["schemas"]["FleetShareBody"];
export type ShareKind = FleetShare["kind"];
export type ShareMode = FleetShare["mode"];

/** Share settings of every object the caller can read (the Fleet page summary). */
export function useFleetShares(enabled: boolean) {
  return useQuery({
    queryKey: qk.fleetShares,
    enabled,
    queryFn: async (): Promise<FleetShare[]> => (unwrap(await api.GET("/api/v1/fleet/shares")).shares ?? []),
    refetchInterval: 15_000,
  });
}

/** The share settings and per-instance state of one controller object. */
export function useFleetShare(kind: ShareKind, id: string, enabled: boolean) {
  return useQuery({
    queryKey: qk.fleetShare(kind, id),
    enabled,
    queryFn: async (): Promise<FleetShare> =>
      unwrap(await api.GET("/api/v1/fleet/shares/{kind}/{id}", { params: { path: { kind, id } } })).share,
    refetchInterval: 10_000,
  });
}

export function useUpdateFleetShare(kind: ShareKind, id: string) {
  return useMutation({
    mutationFn: async (body: { mode: ShareMode; instances?: string[] }) =>
      unwrap(await api.PUT("/api/v1/fleet/shares/{kind}/{id}", { params: { path: { kind, id } }, body })).share,
    onSettled: invalidateFleet,
  });
}
