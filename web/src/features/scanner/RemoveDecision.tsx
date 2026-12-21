import { useState } from "react";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { Button } from "../../components/ui/button";
import { toast } from "../../components/ui/toast";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { useInstance } from "../fleet/instance";
import { useCrowdSecSettings, useDeleteCrowdSecDecision } from "../settings/crowdsec";
import { SettingsDialog } from "../settings/SettingsDialog";

/** Text of the 409 crowdsec_machine_required hint. */
export const machineHint = "Enter Machine ID and Machine password in the CrowdSec settings.";

/** Whether the current instance's CrowdSec has the machine login that removing a decision needs (undefined = not loaded). */
export function useMachineLogin(): boolean | undefined {
  const settings = useCrowdSecSettings();
  if (!settings.data) return undefined;
  return settings.data.machine_id !== "" && settings.data.machine_password_set;
}

/** "Remove" of one CrowdSec decision: deletes it at the Local API (scanner:write); disabled without the machine login. */
export function RemoveDecisionButton({ id, value }: { id: number; value: string }) {
  const can = useCan();
  const machine = useMachineLogin();
  const del = useDeleteCrowdSecDecision();
  const inst = useInstance();
  const [setup, setSetup] = useState(false);
  if (!can("scanner:write", "*")) return null;
  if (machine === false) {
    // The machine login is missing: Remove opens the CrowdSec settings of this instance to enter it, then works.
    return (
      <>
        <Button
          variant="secondary"
          size="sm"
          disabled={!can("settings:write", "*")}
          title={`Removing a CrowdSec block needs the machine login. ${machineHint}`}
          aria-label={`Remove the CrowdSec block of ${value}: enter the machine login first`}
          onClick={() => setSetup(true)}
        >
          Remove
        </Button>
        <SettingsDialog kind="crowdsec" instance={inst} open={setup} onOpenChange={setSetup} />
      </>
    );
  }
  return (
    <ConfirmDialog
      trigger={
        <Button variant="secondary" size="sm" disabled={machine === undefined} aria-label={`Remove the CrowdSec block of ${value}`}>
          Remove
        </Button>
      }
      title={`Remove the CrowdSec block of ${value}?`}
      description="Every npme that pulls from this CrowdSec lets it through again."
      confirmLabel="Remove"
      destructive
      onConfirm={() => del.mutateAsync(id).then(() => toast({ title: "CrowdSec block removed", description: value }))}
      pending={del.isPending}
      problem={del.error ? toProblem(del.error) : null}
    />
  );
}
