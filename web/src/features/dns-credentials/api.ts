import { queryOptions, useMutation, useQuery } from "@tanstack/react-query";
import { api, clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { ikey, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";

export type DNSCredential = components["schemas"]["DnsCredentialBody"];
export type DNSCredentialInput = components["schemas"]["DnsCredentialInputBody"];
export type DNSCredentialChange = components["schemas"]["DnsCredentialChangeOutputBody"];
export type DNSProvider = components["schemas"]["DnsProviderBody"];
export type DNSField = components["schemas"]["DnsFieldBody"];

export type DNSCredentialCheck = DNSCredential["check"];

/** A background test runs after a save with values: poll while one is waiting (untested, no reason, saved recently). */
function testPending(list: DNSCredential[] | undefined): boolean {
  const recent = Date.now() - 2 * 60_000;
  return (list ?? []).some((c) => c.check.state === "untested" && !c.check.error && Date.parse(c.updated_at) > recent);
}

/** The DNS credential list of this instance (the local part of a merged list). */
export const dnsCredentialsQuery = queryOptions({
  queryKey: qk.dnsCredentials,
  queryFn: async (): Promise<DNSCredential[]> => unwrap(await api.GET("/api/v1/dns-credentials")).dns_credentials ?? [],
  refetchInterval: (q) => (testPending(q.state.data) ? 5000 : false),
});

/** The DNS credentials of the current instance (InstanceProvider; this instance without one). */
export function useDNSCredentials() {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.dnsCredentials),
    queryFn: async (): Promise<DNSCredential[]> => unwrap(await clientFor(inst).GET("/api/v1/dns-credentials")).dns_credentials ?? [],
    refetchInterval: (q) => (testPending(q.state.data) ? 5000 : false),
  });
}

/** Creates and removes a TXT record with the stored values (at most 10 per minute). A refused value is state invalid. */
export function useTestDNSCredential() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async ({ id, domain }: { id: string; domain: string }): Promise<DNSCredentialCheck> =>
      unwrap(
        await clientFor(inst).POST("/api/v1/dns-credentials/{id}/test", {
          params: { path: { id } },
          body: domain.trim() ? { domain: domain.trim() } : {},
        }),
      ).check,
    onSettled: () => invalidateFor(inst, qk.dnsCredentials),
  });
}

/** The provider catalog is part of the binary: it changes only with an update, so it is loaded once per session. */
export function useDNSProviders() {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.dnsProviders),
    queryFn: async (): Promise<DNSProvider[]> => unwrap(await clientFor(inst).GET("/api/v1/dns-providers")).providers ?? [],
    staleTime: Infinity,
  });
}

/**
 * Creates (id undefined) or updates a DNS credential on an instance (null = this one). values replace all stored
 * values; without values (update only) the stored ones stay. The values are never cached and never come back from the API.
 */
export async function saveDNSCredential(
  body: DNSCredentialInput,
  id: string | undefined,
  instance: InstanceRef = null,
): Promise<DNSCredentialChange> {
  const client = clientFor(instance);
  const res = id
    ? unwrap(await client.PUT("/api/v1/dns-credentials/{id}", { params: { path: { id } }, body }))
    : unwrap(await client.POST("/api/v1/dns-credentials", { body }));
  await invalidateFor(instance, qk.dnsCredentials);
  return res;
}

/** DELETE; answers 409 in_use while a certificate uses the credential. Instance as for useDeleteCertificate. */
export function useDeleteDNSCredential(instance?: InstanceRef) {
  const ctx = useInstance();
  const inst = instance === undefined ? ctx : instance;
  return useMutation({
    mutationFn: async (id: string) =>
      unwrap(await clientFor(inst).DELETE("/api/v1/dns-credentials/{id}", { params: { path: { id } } })),
    onSettled: () => invalidateFor(inst, qk.dnsCredentials),
  });
}
