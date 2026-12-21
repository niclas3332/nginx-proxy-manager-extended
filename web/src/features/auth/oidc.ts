import { useMutation, useQuery } from "@tanstack/react-query";
import { api, clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";
import { ikey, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";

export type OidcLoginInfo = components["schemas"]["OidcLoginInfoOutputBody"];
export type OidcLink = components["schemas"]["OidcLinkBody"];
export type OidcSettings = components["schemas"]["OIDCSettingsBody"];
export type OidcSettingsInput = components["schemas"]["UpdateOIDCSettingsInputBody"];

/** Texts for ?oidc_error=<code> (the callback redirects to /login or /account with it). */
export function oidcErrorText(code: string, name: string): string {
  switch (code) {
    case "oidc_not_linked":
      return `This ${name} account is not linked. Sign in with your password and link it on the Account page.`;
    case "oidc_state_invalid":
      return "The sign-in took too long or was opened in another browser. Start it again.";
    case "oidc_provider_error":
      return `${name} refused the sign-in. Try again or use your password.`;
    case "oidc_group_missing":
      return `Your ${name} account is not in a group that may sign in to npme. Ask the admin of ${name} to add it.`;
    case "oidc_unavailable":
      return `Single sign-on is not available on this address. Open npme through its admin domain.`;
    default:
      return `The sign-in with ${name} failed. Try again or use your password.`;
  }
}

/** Whether the sign-in button is shown (OIDC on and the request came through the admin domain), of instance. */
export function useOidcInfo(instance: InstanceRef = null) {
  return useQuery({
    queryKey: ikey(instance, qk.oidcLoginInfo),
    queryFn: async (): Promise<OidcLoginInfo> => unwrap(await clientFor(instance).GET("/api/v1/auth/oidc")),
    staleTime: 60_000,
  });
}

/** Asks the API for the provider URL and opens it. */
export function useBeginOidcLogin() {
  return useMutation({
    mutationFn: async (next: string) => unwrap(await api.POST("/api/v1/auth/oidc/login", { body: { next } })),
    onSuccess: (r) => window.location.assign(r.redirect_to),
  });
}

export function useBeginOidcLink() {
  return useMutation({
    mutationFn: async () => unwrap(await api.POST("/api/v1/auth/oidc/link")),
    onSuccess: (r) => window.location.assign(r.redirect_to),
  });
}

export function useOidcLinks(instance: InstanceRef = null) {
  return useQuery({
    queryKey: ikey(instance, qk.oidcLinks),
    queryFn: async (): Promise<OidcLink[]> => unwrap(await clientFor(instance).GET("/api/v1/auth/oidc/links")).links ?? [],
  });
}

export function useDeleteOidcLink(instance: InstanceRef = null) {
  return useMutation({
    mutationFn: async (id: string) => unwrap(await clientFor(instance).DELETE("/api/v1/auth/oidc/links/{id}", { params: { path: { id } } })),
    onSettled: () => queryClient.invalidateQueries({ queryKey: ikey(instance, qk.oidcLinks) }),
  });
}

/** OIDC settings of the current instance (InstanceProvider; this instance without one). */
export function useOidcSettings(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.oidcSettings),
    enabled,
    queryFn: async (): Promise<OidcSettings> => unwrap(await clientFor(inst).GET("/api/v1/settings/oidc")),
  });
}

/** Saves the OIDC settings of an instance (null = this one); also refreshes its login info and links. */
export async function saveOidcSettings(body: OidcSettingsInput, instance: InstanceRef = null) {
  try {
    return unwrap(await clientFor(instance).PUT("/api/v1/settings/oidc", { body }));
  } finally {
    await invalidateFor(instance, qk.oidcSettings);
    await queryClient.invalidateQueries({ queryKey: ikey(instance, qk.oidcLoginInfo) });
    await queryClient.invalidateQueries({ queryKey: ikey(instance, qk.oidcLinks) });
  }
}
