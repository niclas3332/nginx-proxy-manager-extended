import { Boxes, Plus } from "lucide-react";
import { useState } from "react";
import { Link, useLocation } from "react-router";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { SkeletonRows } from "../../components/ui/skeleton";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { domainGroup, otherGroup } from "../../lib/domainGroup";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { formatDateTime, formatRelative } from "../../lib/format";
import { useCan } from "../auth/useMe";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, instancePath } from "../fleet/instance";
import { instanceFilterOf, instanceGroupOf } from "../fleet/FleetGrouping";
import { rowKey, selectionRef, useFleetInstances, useLiveFleet, useMergedList, useSelection, type Tagged } from "../fleet/lists";
import { SecurityBadge } from "../security/SecurityBadge";
import { appsQuery, appsSystemLiveKey, useAppsSystem, type App, type AppsSystem } from "./api";
import { AppsDisabled } from "./AppsDisabled";
import { badgeTone, formatBytes, runtimeLabel, stateLabel, stateTone } from "./model";
import { NewAppDialog } from "./NewAppDialog";
import { AllProtectionsTab, ProtectionsTab } from "./ProtectionsTab";
import { AllRuntimesTab, RuntimesTab } from "./RuntimesTab";

const tabs = [
  { value: "apps", label: "Apps", to: "/apps" },
  { value: "runtimes", label: "Runtimes", to: "/apps/runtimes" },
  { value: "protections", label: "Protections", to: "/apps/protections" },
];

/** State badge with the time since the app is in it. */
export function StateBadge({ app }: { app: App }) {
  return (
    <Badge tone={badgeTone(stateTone(app.state))} dot title={app.state_since ? `Since ${formatDateTime(app.state_since)}` : undefined}>
      {stateLabel(app.state)}
    </Badge>
  );
}

function Domains({ app }: { app: App }) {
  const domains = (app.hosts ?? []).flatMap((h) => h.domains ?? []);
  if (domains.length === 0) return <span className="text-xs text-muted">No host serves it</span>;
  const shown = domains.slice(0, 2);
  return (
    <span className="flex flex-wrap gap-x-2 gap-y-0.5">
      {shown.map((d) => (
        <span key={d} className="font-mono text-[12.5px] break-all">
          {d}
        </span>
      ))}
      {domains.length > shown.length && <span className="text-xs text-muted">+{domains.length - shown.length} more</span>}
    </span>
  );
}

const appDomains = (a: App) => (a.hosts ?? []).flatMap((h) => h.domains ?? []);

function AppsTable({ apps, showInstance }: { apps: Tagged<App>[]; showInstance: boolean }) {
  const table = useDataTable(apps, {
    search: (a) => [a.name, runtimeLabel(a.runtime), stateLabel(a.state), appDomains(a), a.active_version?.label, a._instanceName],
    filters: [
      { key: "state", label: "State", value: (a) => a.state, labelOf: stateLabel, kind: "chips" },
      { key: "runtime", label: "Runtime", value: (a) => runtimeLabel(a.runtime) },
      ...(showInstance ? [instanceFilterOf(apps)] : []),
    ],
    sorts: {
      name: (a) => a.name,
      instance: (a) => a._instanceName,
      state: (a) => stateLabel(a.state),
      version: { value: (a) => a.active_version?.number ?? null, desc: true },
      memory: { value: (a) => (a.resources && a.resources.processes > 0 ? a.resources.rss : null), desc: true },
    },
    groups: [
      { key: "state", label: "Group by state", value: (a) => stateLabel(a.state) },
      { key: "runtime", label: "Group by runtime", value: (a) => runtimeLabel(a.runtime) },
      { key: "domain", label: "Group by domain", value: (a) => domainGroup(appDomains(a)[0] ?? "", "domain") ?? otherGroup, last: [otherGroup] },
      ...(showInstance ? [instanceGroupOf<App>()] : []),
    ],
    initial: { sort: { key: "name", dir: "asc" } },
    url: true,
  });
  return (
    <>
    <DataTableToolbar table={table} label="Search apps" placeholder="Search name, runtime, state or domain" />
    {table.empty ? <NoMatch table={table} what="apps" /> : (
    <Table>
      <THead>
        <tr>
          <SortTH table={table} sortKey="name">Name</SortTH>
          {showInstance && <SortTH table={table} sortKey="instance">Instance</SortTH>}
          <SortTH table={table} sortKey="state">State</SortTH>
          <SortTH table={table} sortKey="version" className="hidden sm:table-cell">Live version</SortTH>
          <SortTH table={table} sortKey="memory" className="hidden lg:table-cell">Memory</SortTH>
          <TH className="hidden md:table-cell">Domains</TH>
        </tr>
      </THead>
      <TBody>
        <DataTableRows
          table={table}
          colSpan={5 + (showInstance ? 1 : 0)}
          row={(a) => {
            const v = a.active_version;
            return (
              <TR key={rowKey(a)} className="relative">
                <TD className="max-w-40 sm:max-w-56">
                  <Link to={instancePath(a._instance, `/apps/${a.id}`)} className="block truncate font-medium after:absolute after:inset-0 hover:underline">
                    {a.name}
                  </Link>
                  <span className="block text-xs text-muted">{runtimeLabel(a.runtime)}</span>
                  <InstanceProvider value={a._instance}>
                    <SecurityBadge kind="app" id={a.id} />
                  </InstanceProvider>
                </TD>
                {showInstance && (
                  <TD className="max-w-28 sm:max-w-40">
                    <span className="block truncate text-[13px]">{a._instanceName}</span>
                  </TD>
                )}
                <TD>
                  <StateBadge app={a} />
                  {a.state_since && (
                    <span className="mt-0.5 block text-xs text-muted" title={formatDateTime(a.state_since)}>
                      {formatRelative(a.state_since)}
                    </span>
                  )}
                </TD>
                <TD className="hidden max-w-48 sm:table-cell">
                  {v ? (
                    <span className="flex min-w-0 items-baseline gap-1.5">
                      <span className="font-mono text-[13px] font-medium">#{v.number}</span>
                      {v.label && <span className="min-w-0 truncate text-[13px]">{v.label}</span>}
                    </span>
                  ) : (
                    <span className="text-[13px] text-muted">Nothing live yet</span>
                  )}
                </TD>
                <TD className="hidden text-[13px] whitespace-nowrap tabular-nums lg:table-cell">
                  {a.resources && a.resources.processes > 0 ? formatBytes(a.resources.rss) : <span className="text-muted">–</span>}
                </TD>
                <TD className="hidden max-w-64 md:table-cell">
                  <Domains app={a} />
                </TD>
              </TR>
            );
          }}
        />
      </TBody>
    </Table>
    )}
    </>
  );
}

/**
 * /apps, /apps/runtimes and /apps/protections (the tab follows the URL). While apps cannot run, every tab shows the
 * reason and the steps to turn them on; stored apps stay listed below.
 */
export function AppsPage() {
  // One selected instance (A19): the system status, tabs and "New app" work on it; with All the tabs show every instance.
  const selection = useSelection();
  return (
    <InstanceProvider value={selectionRef(selection.value) ?? null}>
      <AppsPageBody />
    </InstanceProvider>
  );
}

const pollMs = 10_000;

const pickSystem = (b: unknown) => [b as AppsSystem];

function AppsPageBody() {
  const can = useCan();
  const fleet = useFleetInstances();
  const selection = useSelection();
  const { pathname, search } = useLocation();
  const showInstance = fleet.isController && selection.value === "all";
  const current = pathname.endsWith("/runtimes") ? "runtimes" : pathname.endsWith("/protections") ? "protections" : "apps";
  // A token with grants for some apps only cannot read the system status; the list still works.
  const system = useAppsSystem(!showInstance);
  // All: the system status of every instance (the Protections sections).
  const allSystem = useLiveFleet<AppsSystem>("get-apps-system", {}, pickSystem, {
    key: appsSystemLiveKey,
    refetchInterval: 60_000,
    enabled: showInstance && current === "protections",
  });
  // With All, apps can be off on one instance and on on another: the steps show for one selected instance only.
  const unavailable = !showInstance && system.data && !system.data.available ? system.data : null;
  const { query: apps, instances } = useMergedList({
    op: "list-apps",
    local: { ...appsQuery, refetchInterval: pollMs },
    pick: (b) => (b as { apps?: App[] | null }).apps ?? [],
  });
  const [creating, setCreating] = useState(false);
  const addButton = !unavailable && can("apps:write", "app") && (
    <Button onClick={() => setCreating(true)}>
      <Plus aria-hidden />
      New app
    </Button>
  );
  // Tabs and the list keep the selection and the page's instance filter (?on=) in the URL.
  const cur = new URLSearchParams(search);
  const keep = new URLSearchParams();
  for (const k of ["instance", "on"]) {
    const v = cur.get(k);
    if (v) keep.set(k, v);
  }
  const suffix = keep.size > 0 ? `?${keep.toString()}` : "";
  return (
    <>
      <PageHeader
        title="Apps"
        description="Node.js and PHP apps that npme runs in its own container, each as its own user in a sandbox. Upload a version, and a host of kind App puts the app on a domain."
        actions={current === "apps" && addButton}
      />
      {current === "apps" && <InstanceBanners instances={instances} what="apps" />}
      <Tabs value={current} className="mb-5">
        <TabsList aria-label="Apps">
          {tabs.map((t) => (
            <TabsTrigger key={t.value} value={t.value} asChild>
              <Link to={`${t.to}${suffix}`}>{t.label}</Link>
            </TabsTrigger>
          ))}
        </TabsList>
      </Tabs>
      <div className="space-y-6">
        {unavailable && <AppsDisabled system={unavailable} />}
        {current === "apps" && (
          <QueryState
            query={apps}
            empty={
              // While apps cannot run, the steps above are the whole page.
              unavailable ? (
                <></>
              ) : (
                <EmptyState
                  icon={<Boxes />}
                  title="No apps yet"
                  description="Create an app, upload its folder, and serve it with a host of kind App."
                  action={addButton}
                />
              )
            }
          >
            {(list) => <AppsTable apps={list} showInstance={showInstance} />}
          </QueryState>
        )}
        {/* list-runtimes answers 409 apps_disabled while apps cannot run: the steps above say why. */}
        {current === "runtimes" && showInstance && <AllRuntimesTab />}
        {current === "runtimes" && !showInstance && system.isPending && <SkeletonRows rows={4} />}
        {current === "runtimes" && !showInstance && (system.data?.available || system.isError) && <RuntimesTab />}
        {current === "protections" &&
          (showInstance ? (
            <AllProtectionsTab systems={allSystem.query.data} instances={allSystem.instances} pending={allSystem.query.isPending} error={allSystem.query.error} />
          ) : (
            <ProtectionsTab />
          ))}
      </div>
      <NewAppDialog open={creating} onOpenChange={setCreating} />
    </>
  );
}
