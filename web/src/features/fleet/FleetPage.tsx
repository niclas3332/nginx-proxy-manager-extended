import { useState } from "react";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { useFleet, useSetFleetRole } from "./api";
import { ConnectionTextDialog } from "./ConnectionTextDialog";
import { ControllerView } from "./ControllerView";
import { ManagedView } from "./ManagedView";
import { RemoteOnly, useSelectedRemote } from "./RunsOn";

function RoleChoice() {
  const setRole = useSetFleetRole();
  const [text, setText] = useState(false);
  return (
    <div className="space-y-4">
      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader title="Make this instance the controller" description="Manage other npme instances from here: see their state and share notification channels and rules." />
          <CardContent>
            <Button pending={setRole.isPending} onClick={() => setRole.mutate("controller")}>
              Make this the controller
            </Button>
          </CardContent>
        </Card>
        <Card>
          <CardHeader title="Let a controller manage this instance" description="Create a connection text and paste it on the controller." />
          <CardContent>
            <Button variant="secondary" onClick={() => setText(true)}>
              Create connection text
            </Button>
          </CardContent>
        </Card>
      </div>
      <ProblemAlert problem={setRole.error ? toProblem(setRole.error) : null} />
      <ConnectionTextDialog open={text} onOpenChange={setText} />
    </div>
  );
}

/** Administration → Fleet: npme instances managing each other. */
export function FleetPage() {
  const can = useCan();
  const allowed = can("settings:write");
  const fleet = useFleet(allowed);
  const remote = useSelectedRemote();
  return (
    <>
      <PageHeader
        title="Fleet"
        description="Let npme instances watch each other and share notification channels and rules. One instance is the controller, the others are managed."
      />
      <RemoteOnly instance={remote} page="The fleet settings" />
      {!allowed ? (
        <p className="text-sm text-muted">The Fleet page needs the settings:write permission.</p>
      ) : (
        <QueryState query={fleet}>
          {(f) =>
            f.role === "controller" ? <ControllerView fleet={f} /> : f.role === "managed" ? <ManagedView fleet={f} /> : <RoleChoice />
          }
        </QueryState>
      )}
    </>
  );
}
