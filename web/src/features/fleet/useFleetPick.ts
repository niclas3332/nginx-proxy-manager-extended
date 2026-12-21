// Hooks of the pickers that also offer the controller's objects on another fleet instance (see fleetPick.ts).
import { useQuery } from "@tanstack/react-query";
import { useCallback } from "react";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import { can } from "../../lib/grants";
import { useMe } from "../auth/useMe";
import { useFleetShares, type FleetShare } from "./api";
import { useInstance } from "./context";
import { invalidateFor } from "./instance";
import { fleetIdOf, fleetOffers, pickShareScope, shareAndUse, type FleetOffer, type PickKind, type ShareDeps } from "./fleetPick";
import { useFleetInstances } from "./lists";

/** Read scope of a kind on the controller (its list is asked only with it). */
const readScope: Record<PickKind, string> = {
  certificate: "certs:read",
  dns_credential: "certs:read",
  access_list: "hosts:read",
  notify_channel: "notifications:read",
};

/** The list of the instance that holds the copies of a kind (refreshed after a share). */
const listKey: Record<PickKind, readonly unknown[]> = {
  certificate: qk.certificates,
  dns_credential: qk.dnsCredentials,
  access_list: qk.accessLists,
  notify_channel: qk.notifyChannels,
};

const listPath = {
  certificate: "/api/v1/certificates",
  dns_credential: "/api/v1/dns-credentials",
  access_list: "/api/v1/access-lists",
  notify_channel: "/api/v1/notifications/channels",
} as const;

const listField = {
  certificate: "certificates",
  dns_credential: "dns_credentials",
  access_list: "access_lists",
  notify_channel: "channels",
} as const;

/** Whether the caller holds scope on the resources a share of kind needs (access lists: all hosts). */
function canKind(grants: { scope: string; kind: string; id: string }[], kind: PickKind, scope: string): boolean {
  return kind === "access_list" ? can(grants, scope, "host", "*") : can(grants, scope, "*");
}

/**
 * The controller's objects of kind that the picker of the current instance offers next to the instance's own, with
 * the group heading. Nothing (no request) on this instance or without a fleet. copies = the instance's own list.
 */
export function useFleetOffers<T extends { id: string; name: string }>(
  kind: PickKind,
  copies: { name: string; fleet_managed?: boolean }[] | undefined,
): { offers: FleetOffer<T>[]; group: string; controllerName: string; instanceName: string } {
  const inst = useInstance();
  const fleet = useFleetInstances();
  const grants = useMe().data?.grants ?? [];
  const active = inst !== null && fleet.isController;
  const canList = active && can(grants, "settings:write", "*");
  const canShare = canList && canKind(grants, kind, pickShareScope[kind]);
  const canRead = active && canKind(grants, kind, readScope[kind]);
  const shares = useFleetShares(canList && canRead);
  const items = useQuery({
    // the same key as the controller's own list of the kind, so both share one cache entry
    queryKey: listKey[kind],
    enabled: canRead,
    queryFn: async (): Promise<T[]> => {
      const body = unwrap(await api.GET(listPath[kind])) as Record<string, unknown>;
      return (body[listField[kind]] as T[] | null) ?? [];
    },
  });
  const controllerName = fleet.localName;
  const instanceName = inst === null ? "" : fleet.nameOf(inst);
  const denied = canShare
    ? undefined
    : `Sharing it with ${instanceName} needs settings:write and ${pickShareScope[kind]} on ${controllerName}.`;
  const offers =
    active && copies && items.data && (!canList || shares.data)
      ? fleetOffers<T>({ kind, items: items.data, shares: shares.data, instanceId: inst, instanceName, copies, denied })
      : [];
  return { offers, group: `From ${controllerName} — shared with ${instanceName} when you save`, controllerName, instanceName };
}

const liveDeps: ShareDeps = {
  getShare: async (kind, id) =>
    unwrap(await api.GET("/api/v1/fleet/shares/{kind}/{id}", { params: { path: { kind, id } } })).share as FleetShare,
  putShare: async (kind, id, body) =>
    unwrap(await api.PUT("/api/v1/fleet/shares/{kind}/{id}", { params: { path: { kind, id } }, body })).share as FleetShare,
  sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
  now: () => Date.now(),
};

/**
 * Returns resolve(kind, value, onProgress): a value made by fleetValue is shared with the current instance, the copy
 * awaited and its ID returned (see shareAndUse); every other value comes back unchanged.
 */
export function useFleetResolve(): (kind: PickKind, value: string, onProgress?: (text: string) => void) => Promise<string> {
  const inst = useInstance();
  const fleet = useFleetInstances();
  const name = inst === null ? "" : fleet.nameOf(inst);
  return useCallback(
    async (kind, value, onProgress) => {
      const origin = fleetIdOf(value);
      if (origin === null || inst === null) return value;
      const id = await shareAndUse(kind, origin, { id: inst, name }, liveDeps, onProgress);
      // the instance's list now holds the copy; the share state (also the Fleet page) changed
      await Promise.all([invalidateFor(inst, listKey[kind]), queryClient.invalidateQueries({ queryKey: qk.fleet })]);
      return id;
    },
    [inst, name],
  );
}
