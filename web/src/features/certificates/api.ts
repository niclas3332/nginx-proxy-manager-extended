import { queryOptions, useMutation, useQuery } from "@tanstack/react-query";
import { api, ApiError, clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";
import type { Certificate } from "../../lib/certs";
import { ikey, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";

export type { Certificate };
export type CertificateInput = components["schemas"]["CertificateInputBody"];
export type CertificateChange = components["schemas"]["CertificateChangeOutputBody"];

/** Orders run in the background: while one is pending, the lists poll until it is valid or failed. */
const pollMs = 5000;

const pendingPoll = (q: { state: { data?: Certificate[] } }) => (q.state.data?.some((c) => c.status === "pending") ? pollMs : false);

/** The certificate list of this instance (the local part of a merged list). */
export const certificatesQuery = queryOptions({
  queryKey: qk.certificates,
  queryFn: async (): Promise<Certificate[]> => unwrap(await api.GET("/api/v1/certificates")).certificates ?? [],
  refetchInterval: pendingPoll,
});

/**
 * The certificates of the current instance (InstanceProvider; this instance without one); polls every 5 s while any
 * is pending. Same key and data as the host form's list.
 */
export function useCertificateList(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.certificates),
    enabled,
    queryFn: async (): Promise<Certificate[]> => unwrap(await clientFor(inst).GET("/api/v1/certificates")).certificates ?? [],
    refetchInterval: pendingPoll,
  });
}

/** One certificate; polls every 5 s while its order is pending. */
export function useCertificate(id: string) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.certificate(id)),
    queryFn: async (): Promise<Certificate> =>
      unwrap(await clientFor(inst).GET("/api/v1/certificates/{id}", { params: { path: { id } } })).certificate,
    // A deleted certificate (404) stops the polling even though the last data said pending.
    refetchInterval: (q) =>
      q.state.data?.status === "pending" && !(q.state.error instanceof ApiError && q.state.error.status === 404) ? pollMs : false,
  });
}

/**
 * Creates (id undefined) or replaces a certificate. dryRun only validates (and, for a new upload of a certificate in
 * use, tests it with nginx); nothing is saved. The request body (it may hold a private key) is never cached.
 */
export async function saveCertificate(
  body: CertificateInput,
  id: string | undefined,
  dryRun: boolean,
  instance: InstanceRef = null,
): Promise<CertificateChange> {
  const query = { dry_run: dryRun };
  const client = clientFor(instance);
  const res = id
    ? unwrap(await client.PUT("/api/v1/certificates/{id}", { params: { path: { id }, query }, body }))
    : unwrap(await client.POST("/api/v1/certificates", { params: { query }, body }));
  if (!dryRun) await invalidateFor(instance, qk.certificates);
  return res;
}

/** Orders the ACME certificate again now (status pending). 422 not_renewable for uploads, 503 issuance_busy. */
export function useRenewCertificate() {
  const inst = useInstance();
  return useMutation({
    mutationFn: async (id: string) =>
      unwrap(await clientFor(inst).POST("/api/v1/certificates/{id}/renew", { params: { path: { id } } })).certificate,
    onSettled: () => invalidateFor(inst, qk.certificates),
  });
}

/** DELETE; answers 409 in_use while a host uses the certificate. The instance is the one of the surrounding provider unless given. */
export function useDeleteCertificate(instance?: InstanceRef) {
  const ctx = useInstance();
  const inst = instance === undefined ? ctx : instance;
  return useMutation({
    mutationFn: async (id: string) => unwrap(await clientFor(inst).DELETE("/api/v1/certificates/{id}", { params: { path: { id } } })),
    // The open detail page must not refetch the deleted certificate (404) before it navigates away.
    onSuccess: (_, id) => queryClient.removeQueries({ queryKey: ikey(inst, qk.certificate(id)) }),
    onSettled: () => invalidateFor(inst, qk.certificates),
  });
}
