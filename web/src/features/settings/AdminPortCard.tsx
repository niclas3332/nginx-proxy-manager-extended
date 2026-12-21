import { ConfirmDialog } from "../../components/ConfirmDialog";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Skeleton } from "../../components/ui/skeleton";
import { qk } from "../../api/keys";
import { toProblem } from "../../lib/problem";
import { useFleetAll } from "../fleet/FleetForm";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, useInstance } from "../fleet/instance";
import { useFleetInstances, useLiveFleet } from "../fleet/lists";
import type { components } from "../../api/schema";
import { useAdminPort, useSetAdminPort } from "../wizard/api";

type PortSettings = components["schemas"]["AdminPortSettingsBody"];

const pickOne = (b: unknown) => [b as PortSettings];

/**
 * Who may use the admin port 8081: the local network (NPME_ADMIN_ALLOW) or only this machine. On another instance
 * (InstanceProvider) it is read and changed through the fleet (a controller session); "this machine" is then that
 * instance's machine. Under All the same per instance (each machine's own network), one below the other.
 */
export function AdminPortCard() {
  const all = useFleetAll();
  const port = useAdminPort(!all);
  const loopback = port.data?.access === "loopback";
  return (
    <Card>
      <CardHeader
        title="Admin port 8081"
        description="Who may open npme on port 8081 (self-signed certificate). Once npme works on your admin domain, you can limit the port to this machine."
        actions={
          !all &&
          port.data && (
            <Badge tone={loopback ? "ok" : "neutral"} dot>
              {loopback ? "Only this machine" : "Local network"}
            </Badge>
          )
        }
      />
      <CardContent className="space-y-4">{all ? <EveryInstance /> : <AdminPortBody />}</CardContent>
    </Card>
  );
}

/** Under All: the port of every instance with its own action (the setting belongs to each machine). */
function EveryInstance() {
  const { query, instances } = useLiveFleet<PortSettings>("get-admin-port-settings", {}, pickOne, { key: qk.adminPort, refetchInterval: 60_000 });
  return (
    <>
      <InstanceBanners instances={instances} what="the admin port settings" />
      <QueryState query={query} loading={<Skeleton className="h-16" />} isEmpty={() => false}>
        {(rows) => (
          <ul className="divide-y divide-line">
            {rows.map((r) => (
              <li key={r._instance ?? "local"} className="space-y-2 py-4 first:pt-0 last:pb-0">
                <p className="flex flex-wrap items-center gap-2 text-sm font-medium">
                  {r._instanceName}
                  <Badge tone={r.access === "loopback" ? "ok" : "neutral"} dot>
                    {r.access === "loopback" ? "Only its own machine" : "Local network"}
                  </Badge>
                </p>
                <InstanceProvider value={r._instance}>
                  <AdminPortBody />
                </InstanceProvider>
              </li>
            ))}
          </ul>
        )}
      </QueryState>
    </>
  );
}

function AdminPortBody() {
  const inst = useInstance();
  const fleet = useFleetInstances();
  const remote = inst === null ? undefined : fleet.find(inst);
  const port = useAdminPort();
  const set = useSetAdminPort();
  const problem = set.error ? toProblem(set.error) : null;
  return (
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
          {inst !== null && <p className="text-[13px] text-muted">“This machine” is the machine {remote?.name ?? "that instance"} runs on.</p>}
          <p className="text-[13px] text-muted">
            If the admin domain stops working, <span className="font-mono text-[12px]">{"docker exec <container> npme reset-admin --admin-port-only"}</span>{" "}
            (container: npme with Compose, nginx-proxy-manager-extended on Unraid) opens port 8081 for the local network again.
          </p>
          {p.access === "loopback" ? (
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
  );
}
