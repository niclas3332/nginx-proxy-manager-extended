import { useMutation, useQuery } from "@tanstack/react-query";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";
import type { Grant } from "../../lib/grants";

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
export const hostScopes = new Set(["hosts:read", "hosts:write", "hosts:snippets", "hosts:delete", "analytics:read"]);

/** Same rule as Principal.Covers in Go: whether own grants include g (a new token never gets more than its creator). */
export function covers(own: Grant[], g: Grant): boolean {
  return own.some((o) => o.scope === g.scope && (o.kind === "*" || (o.kind === g.kind && (o.id === "*" || o.id === g.id))));
}

export function useTokens() {
  return useQuery({
    queryKey: qk.tokens,
    queryFn: async (): Promise<Token[]> => unwrap(await api.GET("/api/v1/tokens")).tokens ?? [],
  });
}

export function useTokenPresets() {
  return useQuery({
    queryKey: qk.tokenPresets,
    queryFn: async (): Promise<Preset[]> => unwrap(await api.GET("/api/v1/tokens/presets")).presets ?? [],
    staleTime: Infinity,
  });
}

export function useTokenScopes() {
  return useQuery({
    queryKey: qk.tokenScopes,
    queryFn: async (): Promise<ScopeInfo[]> => unwrap(await api.GET("/api/v1/tokens/scopes")).scopes ?? [],
    staleTime: Infinity,
  });
}

function invalidateTokens() {
  return queryClient.invalidateQueries({ queryKey: qk.tokens, exact: true });
}

/**
 * Creates a token. A plain function on purpose: useMutation would keep the answer (with the plaintext token) in the
 * mutation cache. The caller holds the result in state and drops it when the "token created" dialog closes.
 */
export async function createToken(body: TokenInput): Promise<CreatedToken> {
  const res = unwrap(await api.POST("/api/v1/tokens", { body }));
  void invalidateTokens();
  return res;
}

export function useRevokeToken() {
  return useMutation({
    mutationFn: async (id: string) => unwrap(await api.DELETE("/api/v1/tokens/{id}", { params: { path: { id } } })),
    onSettled: invalidateTokens,
  });
}
