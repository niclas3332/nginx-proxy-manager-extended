import { useQuery } from "@tanstack/react-query";
import { ExternalLink } from "lucide-react";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { formatDateTime } from "../../lib/format";
import { passkeysSupported } from "../../lib/passkeys";
import { toProblem } from "../../lib/problem";
import { AddPasskey } from "../auth/AccountPage";
import { useInstance } from "../fleet/instance";
import { useHttpsCheck, type Wizard } from "./api";
import { Mono, Note, StepCard } from "./StepCard";

/**
 * Step 5 (on port 8081): test HTTPS on the admin domain, then open it there. Another instance (through the
 * controller, onContinue set): after a good test the wizard goes on here, this browser keeps using the controller.
 */
export function StepSwitch({ wizard, onContinue }: { wizard: Wizard; onContinue?: () => void }) {
  const remote = useInstance() !== null;
  const domain = wizard.domain;
  const check = useHttpsCheck();
  const result = check.data && check.variables === domain ? check.data : null;
  const url = `https://${domain}`;

  return (
    <StepCard
      title="Switch to HTTPS"
      why="This browser still uses port 8081. Open npme on your domain once: the rest of the wizard runs there, with the trusted certificate."
    >
      <div className="space-y-3">
        <p className="text-sm">
          npme first checks that nginx serves the certificate for <Mono>{domain}</Mono> and that the admin host answers.
        </p>
        <Button variant={result?.ok ? "secondary" : "primary"} pending={check.isPending} onClick={() => check.mutate(domain)}>
          {result && !result.ok ? "Test again" : "Test"}
        </Button>
        <ProblemAlert problem={check.error ? toProblem(check.error) : null} />
        {result && !result.ok && (
          <Note tone="warn">
            <p>Not ready yet: {result.detail}</p>
            <p className="text-[13px] text-muted">If the certificate was issued only seconds ago, wait a moment and test again.</p>
          </Note>
        )}
        {result?.ok && (
          <Note tone="ok">
            <p>
              nginx serves a trusted certificate for <Mono>{domain}</Mono>
              {result.not_after ? `, valid until ${formatDateTime(result.not_after)}.` : "."}
            </p>
          </Note>
        )}
      </div>
      {result?.ok && remote && onContinue && (
        <div className="space-y-2 border-t border-line pt-4">
          <Button onClick={onContinue}>Continue</Button>
          <p className="text-[13px] text-muted">
            The instance answers on <Mono>{url}</Mono>. You keep managing it through this controller; open that address to use its own UI.
          </p>
        </div>
      )}
      {result?.ok && !remote && (
        <div className="space-y-2 border-t border-line pt-4">
          <Button onClick={() => window.location.assign(`${url}/wizard`)}>
            Open {url}
            <ExternalLink aria-hidden />
          </Button>
          <p className="text-[13px] text-muted">Log in again there. Your browser treats the new address as a new site.</p>
        </div>
      )}
    </StepCard>
  );
}

/** Shown on the admin domain: the switch worked; a passkey can be added now (optional, only where supported). */
export function SwitchedNote({ domain }: { domain: string }) {
  const supported = passkeysSupported();
  const list = useQuery({
    queryKey: qk.passkeys,
    enabled: supported,
    queryFn: async () => unwrap(await api.GET("/api/v1/auth/passkeys")),
  });
  const offer = supported && list.data?.available === true;
  const existing = list.data?.passkeys?.length ?? 0;
  return (
    <div className="space-y-4">
      <Note tone="ok">
        <p>
          This browser now uses <Mono>{domain}</Mono>.
        </p>
      </Note>
      {offer && list.data && (
        <div className="space-y-3 rounded-lg border border-line p-4">
          <div>
            <p className="text-sm font-medium">Add a passkey (optional)</p>
            <p className="text-[13px] text-muted">
              Sign in with the fingerprint, face or PIN of this device instead of a password. It works only on <Mono>{list.data.rp_id}</Mono>.
            </p>
          </div>
          {existing > 0 ? (
            <p className="text-sm text-muted">
              {existing === 1 ? "You already have 1 passkey." : `You already have ${existing} passkeys.`} Manage them on the Account page.
            </p>
          ) : (
            <AddPasskey rpId={list.data.rp_id} />
          )}
        </div>
      )}
    </div>
  );
}
