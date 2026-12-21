import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { useNavigate } from "react-router";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { RadioCards } from "../../components/ui/radio-cards";
import { toast } from "../../components/ui/toast";
import { toProblem } from "../../lib/problem";
import { useInstance } from "../fleet/instance";
import { withHint } from "../fleet/selection";
import { useSetAdminPort, useUpdateWizard, type AdminPortAccess, type Wizard } from "./api";
import { Note, StepCard } from "./StepCard";
import { SwitchedNote } from "./StepSwitch";

/** Step 6 (on the admin domain): limit port 8081 to this machine or keep it for the local network, then finish. */
export function StepAdminPort({ wizard }: { wizard: Wizard }) {
  const navigate = useNavigate();
  const inst = useInstance();
  const [access, setAccess] = useState<AdminPortAccess>(wizard.admin_port_access);
  const setPort = useSetAdminPort();
  const update = useUpdateWizard();
  const finish = useMutation({
    mutationFn: async () => {
      // Only a changed choice is sent (also network on an instance that is on loopback now).
      if (access !== wizard.admin_port_access) await setPort.mutateAsync(access);
      await update.mutateAsync({ status: "completed" });
    },
    onSuccess: () => {
      toast({ title: "Setup finished" });
      navigate(inst === null ? "/" : withHint("/settings", inst), { replace: true });
    },
  });
  const allow = (wizard.admin_allowlist ?? []).join(", ");

  return (
    <StepCard
      title="Admin port"
      why="Port 8081 has a self-signed certificate and is not needed anymore now that npme works on your domain. Closing it leaves one way in less."
    >
      {inst === null && <SwitchedNote domain={wizard.domain} />}
      <RadioCards
        aria-label="Who may use port 8081"
        value={access}
        onValueChange={(v) => setAccess(v as AdminPortAccess)}
        options={[
          {
            value: "network",
            title: "Keep port 8081 for my local network",
            description: (
              <>
                Addresses that may use it: <span className="font-mono text-[12px]">{allow || "this machine only"}</span>. A way in if the domain ever stops
                working.
              </>
            ),
          },
          {
            value: "loopback",
            title: "Only this machine (recommended)",
            description:
              inst === null
                ? "Only the Docker health check and commands inside the container use port 8081. You use npme through your domain."
                : "Only the Docker health check and commands inside the container use port 8081. The controller keeps reaching the instance over the fleet connection.",
          },
        ]}
      />
      <Note>
        <p>To close it completely, also remove the port mapping 8081 in Unraid or Compose.</p>
        <p className="text-[13px] text-muted">
          If your domain ever stops working, <span className="font-mono text-[12px]">{"docker exec <container> npme reset-admin --admin-port-only"}</span>{" "}
          (container: npme with Compose, nginx-proxy-manager-extended on Unraid) opens port 8081 for your local network again.
        </p>
      </Note>
      <ProblemAlert problem={finish.error ? toProblem(finish.error) : null} />
      <div className="border-t border-line pt-4">
        <Button pending={finish.isPending} onClick={() => finish.mutate()}>
          Finish setup
        </Button>
      </div>
    </StepCard>
  );
}
