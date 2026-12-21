import { Button } from "../../components/ui/button";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { toast } from "../../components/ui/toast";
import { toProblem } from "../../lib/problem";
import { useFleetInstances } from "../fleet/lists";
import { useUnblockIP, type ScannerBlock } from "./api";

/**
 * crowdsec null = not known (rows of several instances): the text names the case. A fleet block row is ended on the
 * fleet controller (by its ID, on every instance); a managed instance cannot release it.
 */
export function UnblockButton({ b, crowdsec }: { b: ScannerBlock; crowdsec: boolean | null }) {
  const unblock = useUnblockIP();
  // The fleet controller ends a fleet block by its ID (also a row of another instance); a managed instance cannot.
  const controller = useFleetInstances().query.data?.role === "controller";
  if (b.fleet && !controller) {
    return (
      <Button variant="secondary" size="sm" disabled title="Managed by the fleet controller: end it there.">
        Managed by the fleet controller
      </Button>
    );
  }
  return (
    <ConfirmDialog
      trigger={
        <Button variant="secondary" size="sm" aria-label={b.fleet ? `Unblock ${b.ip} on all instances` : `Unblock ${b.ip}`}>
          {b.fleet ? "Unblock on all instances" : "Unblock"}
        </Button>
      }
      title={b.fleet ? `Unblock ${b.ip} on all instances?` : `Unblock ${b.ip}?`}
      description={
        b.fleet
          ? "This is a fleet block. This controller ends it now and every instance releases it at its next sync."
          : crowdsec !== false
          ? "The scanner blocker releases this address from its next request on, and its scanner score starts from zero. With the CrowdSec machine login, npme also removes the CrowdSec decisions of exactly this address; other CrowdSec bans stay, check the CrowdSec tab."
          : "nginx answers this address again from its next request on, and its scanner score starts from zero."
      }
      confirmLabel={b.fleet ? "Unblock on all instances" : "Unblock"}
      onConfirm={() =>
        unblock.mutateAsync({ id: b.id, fleet: b.fleet }).then((r) => {
          if (r.crowdsec?.error) toast({ title: "Address unblocked", description: `${b.ip}. ${r.crowdsec.error}`, tone: "warn" });
          else if (r.crowdsec) toast({ title: `Unblocked. CrowdSec blocks removed: ${r.crowdsec.deleted}.`, description: b.ip });
          else toast({ title: b.fleet ? "Fleet block ended" : "Address unblocked", description: b.ip });
        })
      }
      pending={unblock.isPending}
      problem={unblock.error ? toProblem(unblock.error) : null}
    />
  );
}

