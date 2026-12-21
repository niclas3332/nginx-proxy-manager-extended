import { useMutation, useQuery } from "@tanstack/react-query";
import { clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { ikey, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";
import { useLiveFleet } from "../fleet/lists";

export type RulesView = components["schemas"]["GetScannerRulesOutputBody"];
export type RuleItem = components["schemas"]["ScannerRuleBody"];
export type HostLimitCount = components["schemas"]["ScannerHostLimitBody"];

/** Key of the rules view (under the scanner prefix, so every scanner change refetches it). */
export const rulesKey = [...qk.scanner, "rules"] as const;

/** The rules, their counters and the settings in use of the current instance; needs logs:read on all resources. */
export function useScannerRules(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, rulesKey),
    enabled,
    queryFn: async ({ signal }): Promise<RulesView> => unwrap(await clientFor(inst).GET("/api/v1/scanner/rules", { signal })),
    refetchInterval: 30_000,
  });
}

const pickRules = (b: unknown) => [b as RulesView];

/** The rules view of every instance (a controller with All selected), live. */
export function useFleetRules(enabled: boolean) {
  return useLiveFleet<RulesView>("get-scanner-rules", {}, pickRules, { key: rulesKey, refetchInterval: 30_000, enabled });
}

/** Replaces the rules turned off on the current instance (only while it uses the shared rules). */
export function useSetRuleOverrides() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (off: string[]) => unwrap(await clientFor(inst).PUT("/api/v1/scanner/rules/overrides", { body: { off } })),
    onSettled: () => Promise.all([invalidateFor(inst, qk.scanner), invalidateFor(inst, qk.scannerSettings)]),
  });
}

/** Turns the CrowdSec AppSec check of one host on or off on its instance (an nginx change). */
export function useSetHostAppSec() {
  return useMutation({
    mutationFn: async ({ id, enabled, instance }: { id: string; enabled: boolean; instance: InstanceRef }) =>
      unwrap(await clientFor(instance).PUT("/api/v1/hosts/{id}/crowdsec-appsec", { params: { path: { id } }, body: { enabled } })),
    // Also after an error: nginx_reload_failed means the change is saved.
    onSettled: (_d, _e, v) => invalidateFor(v.instance, qk.hosts),
  });
}
