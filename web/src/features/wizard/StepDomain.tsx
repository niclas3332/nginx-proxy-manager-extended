import { useState, type ReactNode } from "react";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { fieldErrors, toProblem } from "../../lib/problem";
import { useDomainCheck, useUpdateWizard, type DomainCheck, type Wizard } from "./api";
import { Mono, Note, StepCard } from "./StepCard";

/** The result of the domain check in plain words. Every result lets the user continue (the check is advisory). */
function CheckResult({ r }: { r: DomainCheck }) {
  const d = <Mono>{r.domain}</Mono>;
  const addresses = (r.addresses ?? []).join(", ");
  const text: Record<DomainCheck["result"], ReactNode> = {
    ok: <>npme answered through {d}.</>,
    dns_not_found: (
      <>
        {d} has no DNS record yet. At the company that manages your domain's DNS, create an A record (IPv4) or AAAA record (IPv6) for {d} that points
        to your public IP address. New records can take a few minutes to work.
      </>
    ),
    not_reachable: (
      <>
        {d} points to {addresses ? <Mono>{addresses}</Mono> : "an address"}, but nothing answered on port 80. Forward port 80 (and 443) on your router to
        this server. If your router has no NAT loopback (it cannot reach its own public IP from inside your network), this check fails even when the
        setup works from the internet: then you can continue.
      </>
    ),
    other_server: (
      <>
        Another server answered for {d}: the domain or the port forwarding on your router points to a different server, for example your old Nginx Proxy
        Manager. Point it to this server.
      </>
    ),
    nginx_off: <>nginx does not run in this npme (NPME_NGINX=off), so the check could not run.</>,
  };
  return (
    <Note tone={r.result === "ok" ? "ok" : "warn"}>
      <p>{text[r.result]}</p>
      {r.detail && <p className="text-[13px] text-muted">Details: {r.detail}</p>}
      {r.result !== "ok" && <p className="text-[13px] text-muted">The check is only a hint: you can continue anyway.</p>}
    </Note>
  );
}

function notHostDomain(domains: string[]): string {
  if (domains.length === 0) {
    return "The existing admin host has only wildcard domains. Skip the wizard and add a full domain name to the admin host on the Hosts page, then run the wizard again.";
  }
  return `Use a domain of the existing admin host: ${domains.join(", ")}.`;
}

/** Step 2: choose the admin domain, check it through port 80, then store it. */
export function StepDomain({ wizard, onDone, onCancel }: { wizard: Wizard; onDone: () => void; onCancel?: () => void }) {
  const hostDomains = (wizard.admin_host?.domains ?? []).filter((x) => !x.includes("*"));
  const [value, setValue] = useState(wizard.domain || hostDomains[0] || "");
  const check = useDomainCheck();
  const update = useUpdateWizard();
  const typed = value.trim();
  // An existing admin host is reused, so the wizard must run on a domain that host serves.
  const hasHost = wizard.admin_host !== null;
  const allowed = !hasHost || hostDomains.includes(typed.toLowerCase().replace(/\.$/, ""));
  const [tried, setTried] = useState(false);
  const hostError = hasHost && tried && typed && !allowed ? notHostDomain(hostDomains) : undefined;
  // The result holds only for the domain that was checked.
  const result = check.data && check.variables === typed ? check.data : null;
  const checkProblem = check.error && check.variables === typed ? toProblem(check.error) : null;
  const fieldError = checkProblem ? fieldErrors(checkProblem).domain : undefined;
  // The check is only a hint: after a result, a server error or a network error the user may continue.
  const checkFailed = checkProblem !== null && !fieldError && (checkProblem.status === 0 || checkProblem.status >= 500);
  const canContinue = allowed && !check.isPending && (result !== null || checkFailed);

  return (
    <StepCard
      title="Your domain"
      why="Right now you use npme on port 8081 with a self-signed certificate, so your browser warns you. With your own domain npme gets a trusted certificate and opens like any other website."
    >
      {hasHost && hostDomains.length > 0 && (
        <Note>
          <p>
            npme already has an admin host for <Mono>{hostDomains.join(", ")}</Mono>. The wizard keeps it, so use one of its domains.
          </p>
        </Note>
      )}
      <form
        noValidate
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          setTried(true);
          if (typed && allowed) check.mutate(typed);
        }}
      >
        <FormField
          label="Domain"
          required
          error={hostError ?? (fieldError ? `${fieldError.charAt(0).toUpperCase()}${fieldError.slice(1)}. ${checkProblem?.hint ?? ""}`.trim() : undefined)}
          help="The address you want to open npme at, for example npme.example.com. It must be a name of a domain you own."
        >
          <Input
            mono
            autoFocus
            autoComplete="off"
            spellCheck={false}
            placeholder="npme.example.com"
            value={value}
            onChange={(e) => {
              setValue(e.target.value);
              setTried(false);
            }}
          />
        </FormField>
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" variant={result ? "secondary" : "primary"} pending={check.isPending} disabled={!typed}>
            Check
          </Button>
          {onCancel && (
            <Button variant="ghost" onClick={onCancel}>
              Cancel
            </Button>
          )}
        </div>
      </form>
      {check.isPending && (
        <p role="status" className="text-sm text-muted">
          Checking {check.variables}. This can take up to 10 seconds.
        </p>
      )}
      {!check.isPending && result && <CheckResult r={result} />}
      {!check.isPending && checkProblem && !fieldError && <ProblemAlert problem={checkProblem} />}
      {canContinue && (
        <div className="space-y-3 border-t border-line pt-4">
          <ProblemAlert problem={update.error ? toProblem(update.error) : null} />
          <Button pending={update.isPending} onClick={() => update.mutate({ status: "in_progress", domain: result?.domain ?? typed }, { onSuccess: onDone })}>
            Continue
          </Button>
        </div>
      )}
    </StepCard>
  );
}
