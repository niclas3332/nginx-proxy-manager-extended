import { useMutation, useQuery } from "@tanstack/react-query";
import { api, clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";
import { setMeWizard } from "../auth/useMe";
import { ikey, useInstance } from "../fleet/instance";

export type Wizard = components["schemas"]["WizardBody"];
export type WizardStatus = Wizard["status"];
export type DomainCheck = components["schemas"]["DomainCheckOutputBody"];
export type HttpsCheck = components["schemas"]["HttpsCheckOutputBody"];
export type AdminPortAccess = components["schemas"]["AdminPortSettingsBody"]["access"];

/** Polls every 3 s while the certificate is being issued (until valid or failed). */
const pollMs = 3000;

/** Wizard state combined with live facts (TOTP, admin host, certificate, admin port). */
export function useWizard() {
  return useQuery({
    queryKey: qk.setupWizard,
    queryFn: async (): Promise<Wizard> => unwrap(await api.GET("/api/v1/setup/wizard")),
    refetchInterval: (q) => (q.state.data?.status === "in_progress" && q.state.data.certificate?.status === "pending" ? pollMs : false),
  });
}

export function invalidateWizard() {
  return queryClient.invalidateQueries({ queryKey: qk.setupWizard });
}

/** PUT /setup/wizard; an omitted domain or certificate_id keeps the stored value. Updates the cached user too (redirect guard). */
export function useUpdateWizard() {
  return useMutation({
    mutationFn: async (body: { status: WizardStatus; domain?: string; certificate_id?: string }) =>
      unwrap(await api.PUT("/api/v1/setup/wizard", { body })),
    onSuccess: (w) => {
      queryClient.setQueryData(qk.setupWizard, w);
      setMeWizard(w.status);
    },
  });
}

/** Self-probe of the domain through port 80; can take up to ~10 s. */
export function useDomainCheck() {
  return useMutation({
    mutationFn: async (domain: string): Promise<DomainCheck> =>
      unwrap(await api.POST("/api/v1/setup/wizard/domain-check", { body: { domain } })),
  });
}

export function useHttpsCheck() {
  return useMutation({
    mutationFn: async (domain: string): Promise<HttpsCheck> =>
      unwrap(await api.POST("/api/v1/setup/wizard/https-check", { body: { domain } })),
  });
}

/** Who may use the admin port (8081) of the current instance (InstanceProvider; this one without). Needs settings:write. */
export function useAdminPort(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.adminPort),
    enabled,
    queryFn: async () => unwrap(await clientFor(inst).GET("/api/v1/settings/admin-port")),
  });
}

/** PUT /settings/admin-port; loopback answers 409 admin_host_required without a working admin host or off the admin domain. */
export function useSetAdminPort() {
  // The instance of the surrounding provider (another one through the fleet with a controller session).
  const inst = useInstance();
  return useMutation({
    mutationFn: async (access: AdminPortAccess) => unwrap(await clientFor(inst).PUT("/api/v1/settings/admin-port", { body: { access } })),
    onSuccess: (r) => {
      queryClient.setQueryData(ikey(inst, qk.adminPort), r);
      // The overview of every instance (Settings under All) lives under the same key.
      void queryClient.invalidateQueries({ queryKey: [...qk.adminPort, "fleet"] });
    },
    onSettled: () => (inst === null ? invalidateWizard() : queryClient.invalidateQueries({ queryKey: ikey(inst, qk.setupWizard) })),
  });
}
