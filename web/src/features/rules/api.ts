import { useMutation, useQuery } from "@tanstack/react-query";
import { clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { ikey, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";
import { useLiveFleet } from "../fleet/lists";
import { rulesOf } from "./compare";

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

/** Replaces the rules turned off on an instance (see useSetRuleOverrides), outside a component. */
export async function setRuleOverridesOn(instance: InstanceRef, off: string[]): Promise<void> {
  try {
    unwrap(await clientFor(instance).PUT("/api/v1/scanner/rules/overrides", { body: { off } }));
  } finally {
    await Promise.all([invalidateFor(instance, qk.scanner), invalidateFor(instance, qk.scannerSettings)]);
  }
}

/**
 * "Apply to all instances" of the rules on one instance: target (its current view) takes the rules of source. A
 * target that uses the shared rules only drops its own overrides, and only when source has the controller's rules
 * (controller: the rules the controller shares); it cannot take other rules (the error says why). A target with own
 * rules gets source's rules stored, its never_block_private and allow list kept.
 */
export async function applyRules(instance: InstanceRef, target: RulesView, source: RulesView, controller: RulesView | undefined): Promise<void> {
  if (target.source === "fleet") {
    const same = controller !== undefined && JSON.stringify(rulesOf(source.settings)) === JSON.stringify(rulesOf(controller.settings));
    if (!same) throw new Error(`uses the rules shared by ${target.controller || "the controller"}; apply from the controller or stop sharing the rules first`);
    if ((target.overrides ?? []).length > 0) await setRuleOverridesOn(instance, []);
    return;
  }
  const client = clientFor(instance);
  try {
    const stored = unwrap(await client.GET("/api/v1/settings/scanner"));
    unwrap(
      await client.PUT("/api/v1/settings/scanner", {
        body: {
          ...rulesOf(source.settings),
          ipv6_prefix_block: source.settings.ipv6_prefix_block === "64" ? "64" : "off",
          never_block_private: stored.never_block_private,
          allow_cidrs: stored.allow_cidrs ?? [],
        },
      }),
    );
  } finally {
    await Promise.all([invalidateFor(instance, qk.scanner), invalidateFor(instance, qk.scannerSettings)]);
  }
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

/** The answers to blocked addresses and limited requests of the current instance; needs logs:read on all resources. */
export function useBlockResponses(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.blockResponses),
    enabled,
    queryFn: async ({ signal }) => unwrap(await clientFor(inst).GET("/api/v1/settings/responses", { signal })),
  });
}

export type ResponseSettingsInput = components["schemas"]["ResponseSettingsInputBody"];

/** Saves the answers of an instance (nginx reloads); refreshes its answers and hosts. */
export async function saveBlockResponses(instance: InstanceRef, body: ResponseSettingsInput, dryRun = false) {
  try {
    return unwrap(await clientFor(instance).PUT("/api/v1/settings/responses", { body, params: { query: { dry_run: dryRun } } }));
  } finally {
    if (!dryRun) await Promise.all([invalidateFor(instance, qk.blockResponses), invalidateFor(instance, qk.hosts)]);
  }
}
