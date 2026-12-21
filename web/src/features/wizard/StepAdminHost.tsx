import { useMutation } from "@tanstack/react-query";
import { LoaderCircle, TriangleAlert } from "lucide-react";
import { clientFor, unwrap } from "../../api/client";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { problemCode, toProblem } from "../../lib/problem";
import { savedButNotLoaded } from "../../lib/useDryRunSave";
import { useCan } from "../auth/useMe";
import { useRenewCertificate } from "../certificates/api";
import { saveHost, useSetHostEnabled } from "../hosts/api";
import { toBody, toForm } from "../hosts/model";
import { useInstance } from "../fleet/instance";
import { invalidateWizard, type Wizard } from "./api";
import { Mono, Note, StepCard } from "./StepCard";

/** A failed nginx reload still saved the host: the toast says so, the step goes on. */
function shownProblem(e: unknown) {
  return e && problemCode(e) !== "nginx_reload_failed" ? toProblem(e) : null;
}

/**
 * Step 4: create the admin host (or reuse the existing one) with the wizard's certificate, then wait until the
 * certificate is issued. The page polls the wizard state every 3 s while the certificate is pending.
 */
export function StepAdminHost({ wizard, onUseDNS, onChangeDomain }: { wizard: Wizard; onUseDNS: () => void; onChangeDomain: () => void }) {
  const can = useCan();
  const inst = useInstance();
  const cert = wizard.certificate;
  const host = wizard.admin_host;
  const domain = wizard.domain;

  const create = useMutation({
    mutationFn: async () =>
      saveHost({ name: "Admin", kind: "admin", domains: [domain], certificate_id: cert?.id ?? "", network: { mode: "local" } }, undefined, false, inst),
    onError: (e) => savedButNotLoaded(e, "admin host"),
    onSettled: () => invalidateWizard(inst),
  });
  // An admin host from before the wizard that uses another certificate (or none) gets the wizard's certificate.
  const attach = useMutation({
    mutationFn: async () => {
      if (!host || !cert) return;
      const h = unwrap(await clientFor(inst).GET("/api/v1/hosts/{id}", { params: { path: { id: host.id } } })).host;
      await saveHost(toBody({ ...toForm(h), certificate_id: cert.id }, can("hosts:snippets")), h.id, false, inst);
    },
    onError: (e) => savedButNotLoaded(e, "admin host"),
    onSettled: () => invalidateWizard(inst),
  });
  const renew = useRenewCertificate();
  const enable = useSetHostEnabled();

  if (!cert) return null;
  const usesCert = host?.certificate_id === cert.id;

  return (
    <StepCard
      title="Admin host"
      why="The admin host makes nginx serve this admin UI under your domain with the certificate. It is reachable only from your local network, not from the internet."
    >
      {wizard.stream_hosts > 0 && (
        <Note tone="warn">
          <p className="flex items-center gap-2 font-medium">
            <TriangleAlert className="size-4 shrink-0 text-warn" aria-hidden />
            {wizard.stream_hosts === 1 ? "You have 1 stream host." : `You have ${wizard.stream_hosts} stream hosts.`}
          </p>
          <p>
            A stream that forwards to npme's own HTTP or HTTPS port (inside the container {wizard.http_port} or {wizard.https_port}) skips the admin
            host's network rule: whoever reaches that stream port reaches the admin UI. Check your streams on the Hosts page after the wizard.
          </p>
        </Note>
      )}

      {!host ? (
        <div className="space-y-3">
          <p className="text-sm">
            npme creates the host <q>Admin</q> for <Mono>{domain}</Mono> with the certificate <q>{cert.name}</q>. It is reachable only from your local
            network (private addresses such as 192.168.x.x or 10.x.x.x). You can change that later on the Hosts page.
          </p>
          <ProblemAlert problem={shownProblem(create.error)} />
          <div className="flex flex-wrap gap-2">
            <Button pending={create.isPending} onClick={() => create.mutate()}>
              Create admin host
            </Button>
            <Button variant="secondary" onClick={onChangeDomain}>
              Change domain
            </Button>
          </div>
        </div>
      ) : (
        <div className="space-y-3">
          <p className="text-sm">
            Admin host <q>{host.name}</q> for <Mono>{(host.domains ?? []).join(", ")}</Mono>
            {host.enabled ? "." : " is turned off, so nginx does not serve it."}
          </p>
          {!host.enabled && (
            <>
              <ProblemAlert problem={shownProblem(enable.error)} />
              <Button
                pending={enable.isPending}
                onClick={() =>
                  enable.mutate(
                    { id: host.id, enabled: true },
                    { onError: (e) => savedButNotLoaded(e, "admin host"), onSettled: () => invalidateWizard(inst) },
                  )
                }
              >
                Turn on
              </Button>
            </>
          )}
          {!usesCert && (
            <>
              <p className="text-sm">
                It does not use the certificate <q>{cert.name}</q> yet.
              </p>
              <ProblemAlert problem={shownProblem(attach.error)} />
              <Button pending={attach.isPending} onClick={() => attach.mutate()}>
                Use the certificate for the admin host
              </Button>
            </>
          )}
        </div>
      )}

      <div className="border-t border-line pt-4">
        {cert.status === "pending" && (
          <p role="status" className="flex items-center gap-2 text-sm">
            <LoaderCircle className="size-4 shrink-0 animate-spin text-muted" aria-hidden />
            Let's Encrypt is checking <Mono>{domain}</Mono>. This usually takes less than a minute.
          </p>
        )}
        {cert.status === "valid" && <Note tone="ok">The certificate is issued.</Note>}
        {cert.status === "failed" && (
          <div className="space-y-3">
            <Note tone="warn">
              <p className="font-medium">Let's Encrypt did not issue the certificate.</p>
              {cert.last_error && <p className="text-[13px] break-words whitespace-pre-wrap">{cert.last_error}</p>}
            </Note>
            <ProblemAlert problem={renew.error ? toProblem(renew.error) : null} />
            <div className="flex flex-wrap gap-2">
              <Button pending={renew.isPending} onClick={() => renew.mutate(cert.id, { onSettled: () => invalidateWizard(inst) })}>
                Try again
              </Button>
              <Button variant="secondary" onClick={onUseDNS}>
                Use DNS instead
              </Button>
            </div>
          </div>
        )}
      </div>
    </StepCard>
  );
}
