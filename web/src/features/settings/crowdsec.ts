import { useMutation, useQuery } from "@tanstack/react-query";
import { api, ApiError, clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { ikey, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";
import { invalidateBlockState } from "../scanner/invalidateBlockState";

export type CrowdSecSettings = components["schemas"]["CrowdSecSettingsBody"];
export type CrowdSecSettingsInput = components["schemas"]["UpdateCrowdSecSettingsInputBody"];
export type CrowdSecStatus = components["schemas"]["CrowdSecStatusBody"];

/** Texts of the skip reasons of decisions that block nothing. */
export const skipText: Record<string, string> = {
  unsupported_type: "not a ban (or a captcha without a captcha provider)",
  unsupported_scope: "not an address or range",
  invalid_value: "invalid value",
  range_too_large: "range too large",
  protected: "protected address",
  limit: "limit reached",
};

export function useCrowdSecSettings(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.crowdsecSettings),
    enabled,
    queryFn: async (): Promise<CrowdSecSettings> => unwrap(await clientFor(inst).GET("/api/v1/settings/crowdsec")),
  });
}

export async function saveCrowdSecSettings(body: CrowdSecSettingsInput, instance: InstanceRef = null) {
  try {
    return unwrap(await clientFor(instance).PUT("/api/v1/settings/crowdsec", { body }));
  } finally {
    await invalidateFor(instance, qk.crowdsecSettings);
    await invalidateFor(instance, qk.crowdsecStatus);
  }
}

/**
 * Writes the captcha provider, site key and secret of instance from to instance to (IDs, "local" = this controller)
 * with copy-captcha-secret on this controller: the secret stays on the servers. A failed target throws its problem.
 * Returns the provider and site key written.
 */
export async function copyCaptchaSecret(from: string, to: string): Promise<{ provider: string; site_id: string }> {
  const out = unwrap(await api.POST("/api/v1/fleet/captcha-secret/copy", { body: { from, to: [to] } }));
  const r = out.results?.[0];
  if (!r?.ok) {
    throw new ApiError({ status: 422, code: r?.code || "captcha_copy_failed", detail: r?.detail || "The captcha secret could not be copied.", hint: r?.hint });
  }
  return { provider: out.provider, site_id: out.site_id };
}

/** Refetched every 15 s: the sync runs in the background. */
export function useCrowdSecStatus(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.crowdsecStatus),
    enabled,
    refetchInterval: 15_000,
    queryFn: async (): Promise<CrowdSecStatus> => unwrap(await clientFor(inst).GET("/api/v1/crowdsec/status")),
  });
}

export function useSyncCrowdSec() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async () => unwrap(await clientFor(inst).POST("/api/v1/crowdsec/sync")),
    onSettled: () => invalidateFor(inst, qk.crowdsecStatus),
  });
}

/** Deletes a CrowdSec decision at the Local API (machine login needed); the lists and the address check refetch. */
export function useDeleteCrowdSecDecision() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (id: number) => unwrap(await clientFor(inst).DELETE("/api/v1/crowdsec/decisions/{id}", { params: { path: { id } } })),
    onSettled: () => invalidateBlockState([inst]),
  });
}

export type DecisionScope = "" | "ip" | "range" | "other";
export type DecisionType = "" | "ban" | "captcha" | "other";

export function useCrowdSecDecisions(ip: string, scope: DecisionScope = "", type: DecisionType = "", cursor = "", enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, [...qk.crowdsecDecisions(ip), scope, type, cursor]),
    enabled,
    queryFn: async () =>
      unwrap(
        await clientFor(inst).GET("/api/v1/crowdsec/decisions", {
          params: { query: { ...(ip && { ip }), ...(scope && { scope }), ...(type && { type }), ...(cursor && { cursor }), limit: 200 } },
        }),
      ),
  });
}

/** Same rule as crowdsec.InsecureTransport in Go: http to a public host name or address (the key crosses the network in plain text). */
export function insecureTransport(raw: string): boolean {
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    return false;
  }
  if (u.protocol !== "http:") return false;
  const h = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  const v4 = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(h);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    return !(a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127));
  }
  if (h.includes(":")) return !(h === "::1" || /^f[cd]/.test(h) || /^fe[89ab]/.test(h));
  return h.includes(".") && !/\.(local|internal|lan)$/.test(h) && !h.endsWith(".home.arpa");
}
