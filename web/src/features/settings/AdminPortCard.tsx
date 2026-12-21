import { ConfirmDialog } from "../../components/ConfirmDialog";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Skeleton } from "../../components/ui/skeleton";
import { toProblem } from "../../lib/problem";
import { useInstance } from "../fleet/instance";
import { useFleetInstances } from "../fleet/lists";
import { useAdminPort, useSetAdminPort } from "../wizard/api";

/**
 * Who may use the admin port 8081: the local network (NPME_ADMIN_ALLOW) or only this machine. On another instance
 * (InstanceProvider) the state is read through the fleet; a change needs a login on that instance (the API takes it
 * only from a session, and limiting the port needs a request through its admin domain).
 */
export function AdminPortCard() {
  const inst = useInstance();
  const fleet = useFleetInstances();
  const remote = inst === null ? undefined : fleet.find(inst);
  const port = useAdminPort();
  const set = useSetAdminPort();
  const loopback = port.data?.access === "loopback";
  const problem = set.error ? toProblem(set.error) : null;
  return (
    <Card>
      <CardHeader
        title="Admin port 8081"
        description="Who may open npme on port 8081 (self-signed certificate). Once npme works on your admin domain, you can limit the port to this machine."
        actions={
          port.data && (
            <Badge tone={loopback ? "ok" : "neutral"} dot>
              {loopback ? "Only this machine" : "Local network"}
            </Badge>
          )
        }
      />
      <CardContent className="space-y-4">
        <QueryState query={port} loading={<Skeleton className="h-16" />}>
          {(p) => (
            <>
              {p.access === "loopback" ? (
                <p className="text-sm">
                  Only this machine may use port 8081 (127.0.0.1 and ::1), for example the Docker health check. You use npme through the admin domain.
                </p>
              ) : (
                <div className="space-y-1.5 text-sm">
                  <p>These addresses may use port 8081 (NPME_ADMIN_ALLOW; this machine is always included):</p>
                  <ul className="flex flex-wrap gap-1.5">
                    {(p.allowlist ?? []).map((c) => (
                      <li key={c} className="rounded bg-raised px-1.5 py-0.5 font-mono text-[12px]">
                        {c}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              <p className="text-[13px] text-muted">
                If the admin domain stops working, <span className="font-mono text-[12px]">{"docker exec <container> npme reset-admin --admin-port-only"}</span>{" "}
                (container: npme with Compose, nginx-proxy-manager-extended on Unraid) opens port 8081 for the local network again.
              </p>
              {inst !== null ? (
                <p className="text-[13px] text-muted">
                  Changing it needs a login on {remote?.name ?? "that instance"} itself: npme takes this change only from a session, and limiting the port
                  needs a request through its admin domain.{" "}
                  {remote?.ui_url && (
                    <a href={remote.ui_url} target="_blank" rel="noreferrer noopener" className="font-medium underline underline-offset-2">
                      Open {remote.name}
                      <span className="sr-only"> (opens in a new tab)</span>
                    </a>
                  )}
                </p>
              ) : p.access === "loopback" ? (
                <>
                  <ProblemAlert problem={problem} />
                  <Button variant="secondary" pending={set.isPending} onClick={() => set.mutate("network")}>
                    Allow my local network again
                  </Button>
                </>
              ) : (
                <ConfirmDialog
                  trigger={<Button variant="secondary">Limit to this machine</Button>}
                  onOpenChange={(o) => !o && set.reset()}
                  title="Limit port 8081 to this machine?"
                  description="Afterwards only this machine (the Docker health check, commands inside the container) can use port 8081. You keep using npme through your admin domain. This works only on the admin domain with a valid certificate."
                  confirmLabel="Limit to this machine"
                  onConfirm={() => set.mutateAsync("loopback")}
                  pending={set.isPending}
                  problem={problem}
                />
              )}
            </>
          )}
        </QueryState>
      </CardContent>
    </Card>
  );
}
