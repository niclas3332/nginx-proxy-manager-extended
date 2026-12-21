import { queryOptions, useInfiniteQuery, useMutation, useQuery } from "@tanstack/react-query";
import { api, clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { ikey, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";

export type ScannerStatus = components["schemas"]["GetScannerStatusOutputBody"];
export type ScannerSuspect = components["schemas"]["ScannerSuspectBody"];
export type ScannerBlock = components["schemas"]["ScannerBlockBody"];

/**
 * The origin label of a block: manual, auto, or for a fleet block copy (reason fleet:<rule>) "fleet · manual" when an
 * admin made it for all instances and "fleet · auto" when an instance reported an automatic block.
 */
export function blockOrigin(b: Pick<ScannerBlock, "reason">): { label: string; auto: boolean } {
  if (b.reason.startsWith("fleet:")) {
    const manual = b.reason === "fleet:manual";
    return { label: manual ? "fleet · manual" : "fleet · auto", auto: !manual };
  }
  return { label: b.reason === "manual" ? "manual" : "auto", auto: b.reason !== "manual" };
}
export type BlockInput = components["schemas"]["BlockIPInputBody"];
export type ScannerSettings = components["schemas"]["ScannerSettingsOutputBody"];
export type ScannerSettingsInput = components["schemas"]["ScannerSettingsBody"];

/** Lists refetch every 30 s (Ruling 25). */
const refetchInterval = 30_000;

/** Whether the blocker runs, block counts and the addresses below the threshold; needs logs:read on all resources. */
export function useScannerStatus(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.scannerStatus),
    enabled,
    queryFn: async ({ signal }): Promise<ScannerStatus> => unwrap(await clientFor(inst).GET("/api/v1/scanner/status", { signal })),
    refetchInterval,
  });
}

export const blocksPageSize = 100;

/** The first page of active blocks of one instance: its newest 500 and where "Load more" continues (empty = no more). */
export type BlocksPage = { blocks: ScannerBlock[]; next_cursor: string };

/** Picks the first page of one instance's list-scanner-blocks answer (one item per instance). */
export const pickBlocksPage = (b: unknown): BlocksPage[] => {
  const body = b as { blocks?: ScannerBlock[] | null; next_cursor?: string };
  return [{ blocks: body.blocks ?? [], next_cursor: body.next_cursor ?? "" }];
};

/** The newest 500 active blocks of this instance, as the fleet cache holds them (the local part of a merged list). */
export const scannerBlocksPageQuery = queryOptions({
  queryKey: qk.scannerBlocks({ state: "active", limit: "500" }),
  queryFn: async ({ signal }): Promise<BlocksPage[]> =>
    pickBlocksPage(unwrap(await api.GET("/api/v1/scanner/blocks", { params: { query: { state: "active", limit: 500 } }, signal }))),
  refetchInterval,
});

/** Active or released blocks, newest first, in pages of 100; "Load more" continues with next_cursor. */
export function useScannerBlocks(state: "active" | "released", enabled = true) {
  const inst = useInstance();
  return useInfiniteQuery({
    queryKey: ikey(inst, qk.scannerBlocks({ state })),
    enabled,
    initialPageParam: "",
    queryFn: async ({ pageParam, signal }) => {
      const query = { state, limit: blocksPageSize, ...(pageParam ? { cursor: pageParam } : {}) };
      const body = unwrap(await clientFor(inst).GET("/api/v1/scanner/blocks", { params: { query }, signal }));
      return { blocks: body.blocks ?? [], next: body.next_cursor };
    },
    getNextPageParam: (last) => last.next || undefined,
    // After "Load more" the list stays as loaded (no refetch of every page every 30 s).
    refetchInterval: (q) => ((q.state.data?.pages.length ?? 0) > 1 ? false : refetchInterval),
  });
}

const invalidateScanner = (inst: InstanceRef) => invalidateFor(inst, qk.scanner);

/**
 * Blocks an address (or gives its active block the new duration and note) on the current instance; fleet true = a
 * fleet block of this controller for every instance.
 */
export function useBlockIP() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (body: BlockInput) => unwrap(await clientFor(body.fleet ? null : inst).POST("/api/v1/scanner/blocks", { body })),
    onSettled: (_d, _e, body) => Promise.all([invalidateScanner(inst), body.fleet && inst !== null ? invalidateScanner(null) : undefined]),
  });
}

/**
 * Releases an active block on the current instance (also its CrowdSec decisions, so the CrowdSec lists refetch too).
 * fleet: the row is a fleet block; it is ended on this controller by its ID, on every instance.
 */
export function useUnblockIP() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async ({ id, fleet }: { id: string; fleet?: boolean }) =>
      unwrap(await clientFor(fleet ? null : inst).DELETE("/api/v1/scanner/blocks/{id}", { params: { path: { id } } })),
    onSettled: (_d, _e, v) =>
      Promise.all([invalidateScanner(inst), invalidateFor(inst, ["crowdsec"]), v.fleet && inst !== null ? invalidateScanner(null) : undefined]),
  });
}

export type IPBlockCheck = components["schemas"]["CheckIPBlockOutputBody"];

/** Whether an address is blocked by the scanner (also by a range), by CrowdSec or gets the captcha page. ip "" = off. */
export function useCheckIPBlock(ip: string) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, [...qk.scanner, "check", ip]),
    enabled: ip !== "",
    retry: false,
    queryFn: async ({ signal }): Promise<IPBlockCheck> => unwrap(await clientFor(inst).GET("/api/v1/scanner/check", { params: { query: { ip } }, signal })),
  });
}

/** Scanner blocker settings and the built-in patterns; needs logs:read on all resources (enabled false skips it). */
export function useScannerSettings(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.scannerSettings),
    enabled,
    queryFn: async (): Promise<ScannerSettings> => unwrap(await clientFor(inst).GET("/api/v1/settings/scanner")),
    staleTime: 5 * 60_000,
  });
}

/** Replaces the scanner blocker settings. The refetched settings carry the stored form (canonical CIDRs). */
export async function saveScannerSettings(body: ScannerSettingsInput, instance: InstanceRef = null): Promise<void> {
  try {
    unwrap(await clientFor(instance).PUT("/api/v1/settings/scanner", { body }));
  } finally {
    await Promise.all([invalidateFor(instance, qk.scannerSettings), invalidateFor(instance, qk.scanner)]);
  }
}

/** Forgets a watched address on the current instance: its score starts at zero with its next hit. */
export function useForgetSuspect() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (ip: string) => unwrap(await clientFor(inst).DELETE("/api/v1/scanner/suspects/{ip}", { params: { path: { ip } } })),
    onSettled: () => invalidateScanner(inst),
  });
}

export type AllowEntry = components["schemas"]["ScannerAllowEntryBody"];
export type AllowAdded = components["schemas"]["AddScannerAllowEntryOutputBody"];

/** Key of the allow lists (under the scanner prefix, so every scanner refresh and change refetches it). */
export const allowListKey = [...qk.scanner, "allow-list"] as const;

/** What an allow-list change refetches on an instance: the scanner lists, its settings (allow_cidrs) and CrowdSec. */
const invalidateAllow = (inst: InstanceRef) =>
  Promise.all([invalidateScanner(inst), invalidateFor(inst, qk.scannerSettings), invalidateFor(inst, ["crowdsec"])]);

/** One allow-list entry: an address or CIDR, or a host name whose addresses are never blocked. */
export type AllowTarget = { cidr: string } | { hostname: string };

/**
 * Adds an address, range or host name to an allow list: fleet true = the fleet allow list of this controller (always
 * this instance), else the local list of instance.
 */
export function useAddAllowEntry() {
  return useMutation({
    mutationFn: async ({ target, fleet, instance }: { target: AllowTarget; fleet: boolean; instance: InstanceRef }) =>
      unwrap(await clientFor(fleet ? null : instance).POST("/api/v1/scanner/allow-list", { body: fleet ? { ...target, fleet } : target })),
    onSettled: (_d, _e, v) => invalidateAllow(v.fleet ? null : v.instance),
  });
}

/** Removes an entry of the current instance's allow list (fleet true: of the fleet allow list of this controller). */
export function useRemoveAllowEntry() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async ({ target, fleet }: { target: AllowTarget; fleet: boolean }) =>
      unwrap(await clientFor(inst).DELETE("/api/v1/scanner/allow-list", { params: { query: fleet ? { ...target, fleet } : target } })),
    onSettled: () => invalidateAllow(inst),
  });
}
