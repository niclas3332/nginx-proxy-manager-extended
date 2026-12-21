import { useState } from "react";
import { Link } from "react-router";
import { qk } from "../../api/keys";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { SkeletonRows } from "../../components/ui/skeleton";
import { Switch } from "../../components/ui/switch";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { toProblem } from "../../lib/problem";
import { savedButNotLoaded } from "../../lib/useDryRunSave";
import { useCan } from "../auth/useMe";
import { InstanceProvider, instancePath, listPath } from "../fleet/instance";
import { useLiveFleet, useMergedList, type Tagged } from "../fleet/lists";
import { useReadOnlyInstances } from "../fleet/listUtil";
import { hostsQuery, type Host } from "../hosts/api";
import type { CrowdSecStatus } from "../settings/crowdsec";
import { useSetHostAppSec } from "./api";

const appSecKinds = new Set(["proxy", "site", "app"]);
const pickHosts = (b: unknown) => (b as { hosts?: Host[] | null }).hosts ?? [];
const pickCrowdSec = (b: unknown) => [b as CrowdSecStatus];

/** The AppSec switch of one host on its instance (surrounding provider for the rights). */
function AppSecSwitch({ h, disabled }: { h: Tagged<Host>; disabled: boolean }) {
  const can = useCan();
  const set = useSetHostAppSec();
  // The switch shows the wanted value while the change runs.
  const [pending, setPending] = useState<boolean | null>(null);
  const checked = pending ?? h.crowdsec_appsec ?? false;
  return (
    <Switch
      aria-label={`CrowdSec AppSec for ${h.name}`}
      checked={checked}
      disabled={disabled || set.isPending || !can("hosts:write", "host", h.id)}
      onCheckedChange={(enabled) => {
        setPending(enabled);
        set.mutate(
          { id: h.id, enabled, instance: h._instance },
          {
            onSuccess: () => toast({ title: enabled ? "AppSec on" : "AppSec off", description: h.name }),
            onError: (e) => {
              if (!savedButNotLoaded(e, "host")) toast({ title: "AppSec not changed", description: toProblem(e).detail, tone: "danger" });
            },
            onSettled: () => setPending(null),
          },
        );
      }}
    />
  );
}

/**
 * "CrowdSec AppSec": the proxy, site and app hosts of the selected instances with their AppSec switch
 * (set-host-crowdsec-appsec on the row's instance). Notes the instances where CrowdSec is off.
 */
export function AppSecHosts({ showInstance }: { showInstance: boolean }) {
  const can = useCan();
  const { query, instances } = useMergedList({ op: "list-hosts", local: hostsQuery, pick: pickHosts, enabled: can("hosts:read") });
  const readOnly = useReadOnlyInstances(instances);
  const cs = useLiveFleet<CrowdSecStatus>("get-crowdsec-status", {}, pickCrowdSec, { key: qk.crowdsecStatus, refetchInterval: 60_000 });
  const off = (cs.query.data ?? []).filter((x) => x.state === "off");
  const rows = (query.data ?? []).filter((h) => appSecKinds.has(h.kind));
  return (
    <Card>
      <CardHeader
        title="CrowdSec AppSec"
        description="nginx asks the CrowdSec AppSec component about every request of these hosts before it answers. A request AppSec refuses gets 403; when AppSec does not answer within 500 ms, the request goes through."
      />
      <CardContent className="space-y-4">
        {off.length > 0 && (
          <p role="note" className="rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-[13px]">
            CrowdSec is off{showInstance ? ` on ${off.map((x) => x._instanceName).join(", ")}` : ""}, so AppSec checks nothing there. Turn CrowdSec on in{" "}
            <Link to={listPath(off[0]._instance, "/settings#crowdsec")} className="font-medium text-accent hover:underline">
              Settings
            </Link>
            .
          </p>
        )}
        {!can("hosts:read") ? (
          <p className="text-[13px] text-muted">Listing hosts needs the hosts:read permission.</p>
        ) : query.isPending ? (
          <SkeletonRows rows={3} />
        ) : query.isError && !query.data ? (
          <ProblemAlert problem={toProblem(query.error)} />
        ) : rows.length === 0 ? (
          <p className="text-[13px] text-muted">No proxy, site or app hosts.</p>
        ) : (
          <Table>
            <THead>
              <tr>
                <TH>Host</TH>
                {showInstance && <TH>Instance</TH>}
                <TH className="w-20 text-right">AppSec</TH>
              </tr>
            </THead>
            <TBody>
              {rows.map((h) => (
                <TR key={`${h._instance ?? "local"}:${h.id}`}>
                  <TD className="max-w-72">
                    <Link to={instancePath(h._instance, `/hosts/${h.id}`)} className="block truncate text-[13px] font-medium hover:underline" title={h.name}>
                      {h.name}
                    </Link>
                  </TD>
                  {showInstance && <TD className="max-w-32 truncate text-[13px]">{h._instanceName}</TD>}
                  <TD className="text-right">
                    <InstanceProvider value={h._instance}>
                      <AppSecSwitch h={h} disabled={readOnly.has(h._instance ?? "local")} />
                    </InstanceProvider>
                  </TD>
                </TR>
              ))}
            </TBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}
