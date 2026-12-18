import { useInfiniteQuery, useMutation, useQuery } from "@tanstack/react-query";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";

export type ScannerStatus = components["schemas"]["GetScannerStatusOutputBody"];
export type ScannerSuspect = components["schemas"]["ScannerSuspectBody"];
export type ScannerBlock = components["schemas"]["ScannerBlockBody"];
export type BlockInput = components["schemas"]["BlockIPInputBody"];
export type ScannerSettings = components["schemas"]["ScannerSettingsOutputBody"];
export type ScannerSettingsInput = components["schemas"]["ScannerSettingsBody"];

/** Lists refetch every 30 s (Ruling 25). */
const refetchInterval = 30_000;

/** Whether the blocker runs, block counts and the addresses below the threshold; needs logs:read on all resources. */
export function useScannerStatus(enabled = true) {
  return useQuery({
    queryKey: qk.scannerStatus,
    enabled,
    queryFn: async ({ signal }): Promise<ScannerStatus> => unwrap(await api.GET("/api/v1/scanner/status", { signal })),
    refetchInterval,
  });
}

export const blocksPageSize = 100;

/** Active or released blocks, newest first, in pages of 100; "Load more" continues with next_cursor. */
export function useScannerBlocks(state: "active" | "released", enabled = true) {
  return useInfiniteQuery({
    queryKey: qk.scannerBlocks({ state }),
    enabled,
    initialPageParam: "",
    queryFn: async ({ pageParam, signal }) => {
      const query = { state, limit: blocksPageSize, ...(pageParam ? { cursor: pageParam } : {}) };
      const body = unwrap(await api.GET("/api/v1/scanner/blocks", { params: { query }, signal }));
      return { blocks: body.blocks ?? [], next: body.next_cursor };
    },
    getNextPageParam: (last) => last.next || undefined,
    // After "Load more" the list stays as loaded (no refetch of every page every 30 s).
    refetchInterval: (q) => ((q.state.data?.pages.length ?? 0) > 1 ? false : refetchInterval),
  });
}

const invalidateScanner = () => queryClient.invalidateQueries({ queryKey: qk.scanner });

/** Blocks an address (or gives its active block the new duration and note). */
export function useBlockIP() {
  return useMutation({
    mutationFn: async (body: BlockInput) => unwrap(await api.POST("/api/v1/scanner/blocks", { body })),
    onSettled: invalidateScanner,
  });
}

/** Releases an active block. */
export function useUnblockIP() {
  return useMutation({
    mutationFn: async (id: string) => unwrap(await api.DELETE("/api/v1/scanner/blocks/{id}", { params: { path: { id } } })),
    onSettled: invalidateScanner,
  });
}

export type IPBlockCheck = components["schemas"]["CheckIPBlockOutputBody"];

/** Whether an address is blocked by the scanner (also by a range), by CrowdSec or gets the captcha page. ip "" = off. */
export function useCheckIPBlock(ip: string) {
  return useQuery({
    queryKey: [...qk.scanner, "check", ip],
    enabled: ip !== "",
    retry: false,
    queryFn: async ({ signal }): Promise<IPBlockCheck> => unwrap(await api.GET("/api/v1/scanner/check", { params: { query: { ip } }, signal })),
  });
}

/** Scanner blocker settings and the built-in patterns; needs logs:read on all resources (enabled false skips it). */
export function useScannerSettings(enabled = true) {
  return useQuery({
    queryKey: qk.scannerSettings,
    enabled,
    queryFn: async (): Promise<ScannerSettings> => unwrap(await api.GET("/api/v1/settings/scanner")),
    staleTime: 5 * 60_000,
  });
}

/** Replaces the scanner blocker settings. The refetched settings carry the stored form (canonical CIDRs). */
export async function saveScannerSettings(body: ScannerSettingsInput): Promise<void> {
  try {
    unwrap(await api.PUT("/api/v1/settings/scanner", { body }));
  } finally {
    await Promise.all([queryClient.invalidateQueries({ queryKey: qk.scannerSettings }), queryClient.invalidateQueries({ queryKey: qk.scannerStatus })]);
  }
}
