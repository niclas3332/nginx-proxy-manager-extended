import { useQuery } from "@tanstack/react-query";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";

/** First non-wildcard domain of the enabled admin host, to link to features that work only there. */
export function useAdminDomain(enabled: boolean): string | undefined {
  const wizard = useQuery({
    queryKey: qk.setupWizard,
    enabled,
    queryFn: async () => unwrap(await api.GET("/api/v1/setup/wizard")),
  });
  const host = wizard.data?.admin_host;
  return host?.enabled ? host.domains?.find((d) => !d.includes("*")) : undefined;
}
