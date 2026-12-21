import { Check } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { cn } from "../../lib/cn";
import { toProblem } from "../../lib/problem";
import { setMeWizard, useMe } from "../auth/useMe";
import { useInstance } from "../fleet/instance";
import { useFleetInstances } from "../fleet/lists";
import { withHint } from "../fleet/selection";
import { useUpdateWizard, useWizard, type Wizard } from "./api";
import { StepAdminHost } from "./StepAdminHost";
import { StepAdminPort } from "./StepAdminPort";
import { StepCard } from "./StepCard";
import { StepCertificate } from "./StepCertificate";
import { StepDomain } from "./StepDomain";
import { currentStep, stepItems, type WizardStep } from "./steps";
import { StepSwitch } from "./StepSwitch";
import { StepTwoFactor } from "./StepTwoFactor";

function StepList({ step }: { step: WizardStep }) {
  const current = step === "done" ? stepItems.length : stepItems.findIndex((i) => i.steps.includes(step));
  return (
    <ol className="mb-6 grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6" aria-label="Steps">
      {stepItems.map((item, i) => {
        // The account exists since the claim, so "Account" is done also while its two-factor step shows.
        const done = i === 0 || i < current;
        const active = i === current;
        return (
          <li
            key={item.label}
            aria-current={active ? "step" : undefined}
            className={cn(
              "flex items-center gap-2 rounded-lg border px-2.5 py-2 text-[13px]",
              active ? "border-accent bg-accent-soft/60 font-medium" : "border-line text-muted",
            )}
          >
            <span
              className={cn(
                "grid size-5 shrink-0 place-items-center rounded-full text-[11px] font-semibold",
                done ? "bg-ok-soft text-ok" : active ? "bg-accent text-accent-ink" : "bg-raised",
              )}
            >
              {done ? <Check className="size-3" aria-label="done" /> : i + 1}
            </span>
            <span className={cn("min-w-0 truncate", active && "text-ink")}>{item.label}</span>
          </li>
        );
      })}
    </ol>
  );
}

/**
 * Where the wizard of instance goes when it ends: the dashboard here, the Settings page with the hint of another
 * instance (the selection stays the user's).
 */
const endPath = (inst: string | null) => (inst === null ? "/" : withHint("/settings", inst));

function SkipWizard() {
  const navigate = useNavigate();
  const inst = useInstance();
  const update = useUpdateWizard();
  return (
    <ConfirmDialog
      trigger={<Button variant="secondary">Skip the wizard</Button>}
      title="Skip the wizard?"
      description="You can run it again from Settings."
      confirmLabel="Skip the wizard"
      onConfirm={async () => {
        await update.mutateAsync({ status: "skipped" });
        navigate(endPath(inst), { replace: true });
      }}
      pending={update.isPending}
      problem={update.error ? toProblem(update.error) : null}
    />
  );
}

function Steps({ wizard }: { wizard: Wizard }) {
  const inst = useInstance();
  // The logged-in user here is not the user of another instance: its TOTP state comes from the wizard state only.
  const me = useMe().data;
  const meTotp = inst === null && me?.totp_enabled === true;
  // Another instance never runs on its admin domain in this browser: a good HTTPS test there ends the switch step.
  const [switched, setSwitched] = useState(false);
  // Local state of this visit: a skipped TOTP step, a domain being changed, "Use DNS instead" after a failed order.
  const [totpSkipped, setTotpSkipped] = useState(false);
  const [editDomain, setEditDomain] = useState(false);
  const [redoCert, setRedoCert] = useState(false);
  const cert = wizard.certificate;
  // An admin host that does not use the wizard's certificate is not done yet (step 4 offers to switch it).
  const adminHost = wizard.admin_host && (!cert || wizard.admin_host.certificate_id === cert.id) ? wizard.admin_host : null;
  const base = currentStep({
    status: wizard.status,
    totpEnabled: wizard.totp_enabled || meTotp,
    totpSkipped,
    domain: wizard.domain,
    domainConfirmed: !editDomain,
    certificate: cert,
    adminHost,
    httpsOk: false,
    viaAdminHost: wizard.via_admin_host || (inst !== null && switched),
  });
  const step: WizardStep = redoCert && base === "admin-host" ? "certificate" : base;
  // A new domain needs a new certificate: the server clears it when the domain changes.
  const changeDomain = () => {
    setRedoCert(false);
    setEditDomain(true);
  };

  return (
    <>
      <StepList step={step} />
      <div className="space-y-6">
        {step === "two-factor" && <StepTwoFactor onSkip={() => setTotpSkipped(true)} />}
        {step === "domain" && (
          <StepDomain wizard={wizard} onDone={() => setEditDomain(false)} onCancel={editDomain && wizard.domain ? () => setEditDomain(false) : undefined} />
        )}
        {step === "certificate" && (
          <StepCertificate
            wizard={wizard}
            redo={redoCert}
            onDone={() => setRedoCert(false)}
            onCancel={() => setRedoCert(false)}
            onChangeDomain={changeDomain}
          />
        )}
        {step === "admin-host" && <StepAdminHost wizard={wizard} onUseDNS={() => setRedoCert(true)} onChangeDomain={changeDomain} />}
        {step === "switch" && <StepSwitch wizard={wizard} onContinue={inst === null ? undefined : () => setSwitched(true)} />}
        {step === "admin-port" && <StepAdminPort wizard={wizard} />}
        {step === "done" && (
          <StepCard title="Setup finished" why="Nothing left to do here.">
            <p className="text-sm">
              {wizard.status === "skipped" ? "The setup wizard was skipped." : "The setup wizard is finished."} You can run it again from Settings.
            </p>
            <Button asChild>
              <Link to={endPath(inst)}>{inst === null ? "Go to the dashboard" : "Go to its settings"}</Link>
            </Button>
          </StepCard>
        )}
      </div>
    </>
  );
}

/**
 * Setup wizard: two-factor login, admin domain, certificate, admin host, switch to HTTPS, admin port. Under
 * /i/:instance/wizard the wizard of another instance through the controller session.
 */
export function WizardPage() {
  const inst = useInstance();
  const fleet = useFleetInstances();
  const wizard = useWizard();
  const localRunning = useMe().data?.setup_wizard === "in_progress";
  const status = wizard.data?.status;
  const running = inst === null ? localRunning : status === "in_progress";
  // Ended elsewhere (another tab or browser): the cached user must not keep sending pages here.
  useEffect(() => {
    if (inst === null && localRunning && status && status !== "in_progress") setMeWizard(status);
  }, [inst, localRunning, status]);
  return (
    <div className="max-w-3xl">
      <PageHeader
        title={inst === null ? "Set up npme" : `Set up ${fleet.nameOf(inst)}`}
        description="A few steps to reach npme under your own domain with HTTPS. Each step says why it matters."
        actions={running && <SkipWizard />}
      />
      <QueryState query={wizard}>{(w) => <Steps wizard={w} />}</QueryState>
    </div>
  );
}
