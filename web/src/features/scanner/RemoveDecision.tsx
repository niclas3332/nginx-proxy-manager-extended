import { ConfirmDialog } from "../../components/ConfirmDialog";
import { Button } from "../../components/ui/button";
import { toast } from "../../components/ui/toast";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { useCrowdSecSettings, useDeleteCrowdSecDecision } from "../settings/crowdsec";

/** Text of the 409 crowdsec_machine_required hint. */
export const machineHint = "Enter Machine ID and Machine password in Settings → CrowdSec.";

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
  if (!can("scanner:write", "*")) return null;
  if (machine === false) {
    return (
      <span title={`Removing a CrowdSec block needs the machine login. ${machineHint}`}>
        <Button variant="secondary" size="sm" disabled aria-label={`Remove the CrowdSec block of ${value}`}>
          Remove
        </Button>
      </span>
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
