import { useMutation, useQuery } from "@tanstack/react-query";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";

export type DNSCredential = components["schemas"]["DnsCredentialBody"];
export type DNSCredentialInput = components["schemas"]["DnsCredentialInputBody"];
export type DNSCredentialChange = components["schemas"]["DnsCredentialChangeOutputBody"];
export type DNSProvider = components["schemas"]["DnsProviderBody"];
export type DNSField = components["schemas"]["DnsFieldBody"];

function invalidate() {
  return queryClient.invalidateQueries({ queryKey: qk.dnsCredentials });
}

export function useDNSCredentials() {
  return useQuery({
    queryKey: qk.dnsCredentials,
    queryFn: async (): Promise<DNSCredential[]> => unwrap(await api.GET("/api/v1/dns-credentials")).dns_credentials ?? [],
  });
}

/** The provider catalog is part of the binary: it changes only with an update, so it is loaded once per session. */
export function useDNSProviders() {
  return useQuery({
    queryKey: qk.dnsProviders,
    queryFn: async (): Promise<DNSProvider[]> => unwrap(await api.GET("/api/v1/dns-providers")).providers ?? [],
    staleTime: Infinity,
  });
}

/**
 * Creates (id undefined) or updates a DNS credential. values replace all stored values; without values (update only)
 * the stored ones stay. The values are never cached and never come back from the API.
 */
export async function saveDNSCredential(body: DNSCredentialInput, id: string | undefined): Promise<DNSCredentialChange> {
  const res = id
    ? unwrap(await api.PUT("/api/v1/dns-credentials/{id}", { params: { path: { id } }, body }))
    : unwrap(await api.POST("/api/v1/dns-credentials", { body }));
  await invalidate();
  return res;
}

/** DELETE; answers 409 in_use while a certificate uses the credential. */
export function useDeleteDNSCredential() {
  return useMutation({
    mutationFn: async (id: string) => unwrap(await api.DELETE("/api/v1/dns-credentials/{id}", { params: { path: { id } } })),
    onSettled: invalidate,
  });
}
