import { useMutation, useQuery } from "@tanstack/react-query";
import { clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { ikey, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";

export type Token = components["schemas"]["TokenBody"];
export type TokenInput = components["schemas"]["CreateTokenInputBody"];
export type Preset = components["schemas"]["PresetBody"];
export type ScopeInfo = components["schemas"]["ScopeBody"];

/** The answer of a create request. Holds the plaintext token: keep it only in component state, never in the query cache. */
export type CreatedToken = components["schemas"]["CreateTokenOutputBody"];

/** Suffix of the descriptions of scopes that nothing uses yet (shown in the collapsed "Planned" group). */
const plannedSuffix = "Not used yet (planned feature).";

export function isPlanned(s: ScopeInfo): boolean {
  return s.description.endsWith(plannedSuffix);
}

/** Description without the "Not used yet" suffix, for the Planned group that already says so. */
export function plainDescription(s: ScopeInfo): string {
  return isPlanned(s) ? s.description.slice(0, -plannedSuffix.length).trim() : s.description;
}

/** Scopes the API also checks per host; only these can be limited to single hosts. */
export const hostScopes = new Set(["hosts:read", "hosts:write", "hosts:snippets", "hosts:delete", "analytics:read", "logs:read"]);

/**
 * Scopes the API also checks per static site; only these can be limited to single sites. analytics:read on a site
 * covers the analytics of the hosts that serve it.
 */
export const siteScopes = new Set(["sites:read", "sites:deploy", "sites:write", "sites:delete", "analytics:read"]);

/**
 * Scopes the API also checks per app; only these can be limited to single apps. analytics:read on an app covers the
 * analytics of the hosts that serve it.
 */
export const appScopes = new Set(["apps:read", "apps:deploy", "apps:write", "apps:delete", "analytics:read"]);

// The token hooks work on the current instance (InstanceProvider; this instance without one).
export function useTokens(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.tokens),
    queryFn: async (): Promise<Token[]> => unwrap(await clientFor(inst).GET("/api/v1/tokens")).tokens ?? [],
    enabled,
  });
}

/**
 * Key of the tokens of every instance (get-fleet-live list-tokens under All on a controller). Under qk.tokens, so
 * every token change (invalidateFor) refreshes it as well.
 */
export const tokensLiveKey = [...qk.tokens, "live"] as const;

export function useTokenPresets() {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.tokenPresets),
    queryFn: async (): Promise<Preset[]> => unwrap(await clientFor(inst).GET("/api/v1/tokens/presets")).presets ?? [],
    staleTime: Infinity,
  });
}

export function useTokenScopes() {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.tokenScopes),
    queryFn: async (): Promise<ScopeInfo[]> => unwrap(await clientFor(inst).GET("/api/v1/tokens/scopes")).scopes ?? [],
    staleTime: Infinity,
  });
}

export function invalidateTokens(instance: InstanceRef) {
  return invalidateFor(instance, qk.tokens);
}

/**
 * Creates a token. A plain function on purpose: useMutation would keep the answer (with the plaintext token) in the
 * mutation cache. The caller holds the result in state and drops it when the "token created" dialog closes.
 */
export async function createToken(body: TokenInput, instance: InstanceRef = null): Promise<CreatedToken> {
  const res = unwrap(await clientFor(instance).POST("/api/v1/tokens", { body }));
  void invalidateTokens(instance);
  return res;
}

/** Revokes a token on instance (default: the current instance). */
export function useRevokeToken(instance?: InstanceRef) {
  const ctx = useInstance();
  const inst = instance === undefined ? ctx : instance;
  return useMutation({
    mutationFn: async (id: string) => unwrap(await clientFor(inst).DELETE("/api/v1/tokens/{id}", { params: { path: { id } } })),
    onSettled: () => invalidateTokens(inst),
  });
}
