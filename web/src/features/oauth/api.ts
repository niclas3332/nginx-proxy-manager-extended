import { useMutation, useQuery } from "@tanstack/react-query";
import { api, clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { ikey, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";

export type OAuthRequest = components["schemas"]["OauthRequestOutputBody"];
export type OAuthClient = components["schemas"]["OauthClientItem"];
export type OAuthSettings = components["schemas"]["OAuthSettingsBody"];
export type OAuthSettingsInput = components["schemas"]["UpdateOAuthSettingsInputBody"];
export type OAuthClientInput = components["schemas"]["CreateOAuthClientInputBody"];

export function useOAuthRequest(id: string) {
  return useQuery({
    queryKey: qk.oauthRequest(id),
    enabled: id !== "",
    retry: false,
    staleTime: Infinity,
    queryFn: async (): Promise<OAuthRequest> => unwrap(await api.GET("/api/v1/oauth/requests/{id}", { params: { path: { id } } })),
  });
}

/** Approve or deny: the answer holds the address the browser goes to next. */
export function useDecideOAuthRequest(id: string) {
  return useMutation({
    mutationFn: async (v: { approve: false } | { approve: true; scopes: string[]; days: number }) =>
      v.approve
        ? unwrap(
            await api.POST("/api/v1/oauth/requests/{id}/approve", {
              params: { path: { id } },
              body: { scopes: v.scopes, expires_in_days: v.days },
            }),
          )
        : unwrap(await api.POST("/api/v1/oauth/requests/{id}/deny", { params: { path: { id } } })),
    onSuccess: (r) => window.location.assign(r.redirect_to),
  });
}

/** OAuth settings of the current instance (InstanceProvider; this instance without one). */
export function useOAuthSettings(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.oauthSettings),
    enabled,
    queryFn: async (): Promise<OAuthSettings> => unwrap(await clientFor(inst).GET("/api/v1/settings/oauth")),
  });
}

export async function saveOAuthSettings(body: OAuthSettingsInput, instance: InstanceRef = null) {
  try {
    return unwrap(await clientFor(instance).PUT("/api/v1/settings/oauth", { body }));
  } finally {
    await invalidateFor(instance, qk.oauthSettings);
  }
}

/** OAuth clients of the current instance. */
export function useOAuthClients(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.oauthClients),
    enabled,
    queryFn: async (): Promise<OAuthClient[]> => unwrap(await clientFor(inst).GET("/api/v1/oauth/clients")).clients ?? [],
  });
}

/** Creates a confidential client; the answer holds the client secret, which is shown once and never cached. */
export function useCreateOAuthClient() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (body: OAuthClientInput) => unwrap(await clientFor(inst).POST("/api/v1/oauth/clients", { body })),
    onSettled: () => invalidateFor(inst, qk.oauthClients),
  });
}

export function useDeleteOAuthClient() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (id: string) => unwrap(await clientFor(inst).DELETE("/api/v1/oauth/clients/{id}", { params: { path: { id } } })),
    onSettled: async () => {
      await invalidateFor(inst, qk.oauthClients);
      await invalidateFor(inst, qk.tokens);
    },
  });
}
