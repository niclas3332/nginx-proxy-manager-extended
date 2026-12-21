import { useMemo, useState } from "react";
import { Link } from "react-router";
import { qk } from "../../api/keys";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { DataTable, type Column, type FilterDef, type GroupDef } from "../../components/ui/data-table";
import { SkeletonRows } from "../../components/ui/skeleton";
import { Switch } from "../../components/ui/switch";
import { toast } from "../../components/ui/toast";
import { otherGroup, streamsGroup } from "../../lib/domainGroup";
import { toProblem } from "../../lib/problem";
import { savedButNotLoaded } from "../../lib/useDryRunSave";
import { useCan } from "../auth/useMe";
import { InstanceProvider, instancePath, listPath } from "../fleet/instance";
import { useLiveFleet, useMergedList, type Tagged } from "../fleet/lists";
import { useReadOnlyInstances } from "../fleet/listUtil";
import { instanceSetText } from "../fleet/notes";
import { hostsQuery, type Host } from "../hosts/api";
import { hostDomainGroup } from "../hosts/model";
import type { CrowdSecStatus } from "../settings/crowdsec";
import { useSetHostAppSec } from "./api";

const appSecKinds = new Set(["proxy", "site", "app"]);
const kindNames: Record<string, string> = { proxy: "Proxy", site: "Static site", app: "App" };
const on = (h: Host) => h.crowdsec_appsec === true;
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

function columns(showInstance: boolean, readOnly: Set<string>): Column<Tagged<Host>>[] {
  const out: Column<Tagged<Host>>[] = [
    {
      key: "host",
      header: "Host",
      sort: (h) => h.name,
      className: "max-w-72",
      cell: (h) => (
        <>
          <Link to={instancePath(h._instance, `/hosts/${h.id}`)} className="block truncate text-[13px] font-medium hover:underline" title={h.name}>
            {h.name}
          </Link>
          {(h.domains ?? []).length > 1 && (
            <span className="block truncate text-xs text-muted" title={(h.domains ?? []).join(", ")}>
              {(h.domains ?? []).join(", ")}
            </span>
          )}
        </>
      ),
    },
  ];
  if (showInstance) out.push({ key: "instance", header: "Instance", sort: (h) => h._instanceName, className: "max-w-32 truncate text-[13px]", cell: (h) => h._instanceName });
  out.push(
    { key: "kind", header: "Kind", sort: (h) => kindNames[h.kind] ?? h.kind, className: "hidden text-[13px] sm:table-cell", cell: (h) => kindNames[h.kind] ?? h.kind },
    {
      key: "state",
      header: "AppSec",
      sort: (h) => on(h),
      className: "w-24 text-right",
      cell: (h) => (
        <InstanceProvider value={h._instance}>
          <AppSecSwitch h={h} disabled={readOnly.has(h._instance ?? "local")} />
        </InstanceProvider>
      ),
    },
  );
  return out;
}

function filters(showInstance: boolean): FilterDef<Tagged<Host>>[] {
  const out: FilterDef<Tagged<Host>>[] = [
    {
      key: "state",
      label: "AppSec",
      kind: "chips",
      value: (h) => (on(h) ? "on" : "off"),
      options: [
        { value: "on", label: "On" },
        { value: "off", label: "Off" },
      ],
    },
    { key: "kind", label: "Kind", value: (h) => h.kind, labelOf: (k) => kindNames[k] ?? k },
  ];
  if (showInstance) out.push({ key: "instance", label: "Instance", value: (h) => h._instanceName });
  return out;
}

function groups(showInstance: boolean): GroupDef<Tagged<Host>>[] {
  const out: GroupDef<Tagged<Host>>[] = [
    {
      key: "state",
      label: "Group by AppSec on/off",
      value: (h) => (on(h) ? { key: "on", name: "AppSec on" } : { key: "off", name: "AppSec off" }),
      compare: (a, b) => (a.key === b.key ? 0 : a.key === "on" ? -1 : 1),
    },
    { key: "domain", label: "Group by domain", value: (h) => hostDomainGroup(h, "domain"), last: [streamsGroup, otherGroup] },
  ];
  if (showInstance) out.splice(1, 0, { key: "instance", label: "Group by instance", value: (h) => ({ key: h._instance ?? "local", name: h._instanceName }) });
  return out;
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
  const rows = useMemo(() => (query.data ?? []).filter((h) => appSecKinds.has(h.kind)), [query.data]);
  const count = rows.filter(on).length;
  return (
    <Card>
      <CardHeader
        title="CrowdSec AppSec"
        description={`nginx asks the CrowdSec AppSec component about every request of the hosts with AppSec on before it answers. A request AppSec refuses gets 403; when AppSec does not answer within 500 ms, the request goes through.${rows.length > 0 ? ` On for ${count} of ${rows.length} hosts.` : ""}`}
      />
      <CardContent className="space-y-4">
        {off.length > 0 && (
          <p role="note" className="rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-[13px]">
            CrowdSec is off{showInstance ? ` on ${instanceSetText(off.map((x) => x._instanceName), (cs.query.data ?? []).length)}` : ""}, so AppSec checks nothing there. Turn CrowdSec on in{" "}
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
          <DataTable
            rows={rows}
            rowKey={(h) => `${h._instance ?? "local"}:${h.id}`}
            columns={columns(showInstance, readOnly)}
            search={(h) => [h.name, ...(h.domains ?? []), showInstance ? h._instanceName : null]}
            filters={filters(showInstance)}
            groups={groups(showInstance)}
            initial={{ sort: { key: "host", dir: "asc" } }}
            label="Search hosts"
            placeholder="Search host or domain"
            what="hosts"
          />
        )}
      </CardContent>
    </Card>
  );
}
