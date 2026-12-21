import { ExternalLink, Globe, MoreHorizontal, Pencil, Power, PowerOff, Server, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Badge, type BadgeTone } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable, type FilterDef, type GroupDef, type SortDef } from "../../components/ui/data-table";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "../../components/ui/dropdown-menu";
import { Switch } from "../../components/ui/switch";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { toast } from "../../components/ui/toast";
import { certState, type Certificate } from "../../lib/certs";
import { cn } from "../../lib/cn";
import { otherGroup, streamsGroup } from "../../lib/domainGroup";
import type { TableState } from "../../lib/dataTable";
import { toProblem } from "../../lib/problem";
import { appsQuery, type App } from "../apps/api";
import { useCan, useMe } from "../auth/useMe";
import { certificatesQuery } from "../certificates/api";
import { InstancesCell, PerInstanceToggle, useFleetGrouping, type FleetEntry } from "../fleet/FleetGrouping";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, instancePath, useInstancePath, useSelection, type InstanceRef } from "../fleet/instance";
import { InstanceTabs, inSelection, instancesInSelection } from "../fleet/InstanceTabs";
import { useFleetInstances, useMergedList, type Tagged } from "../fleet/lists";
import { NewOnInstanceButton } from "../fleet/RunsOn";
import { sitesQuery, type Site } from "../sites/api";
import { monitorsQuery } from "../uptime/api";
import { worstState, type Monitor, type UptimeState } from "../uptime/model";
import { StateDot, stateLabel as uptimeLabel } from "../uptime/StateBadge";
import { useHostDNSCleanup } from "./HostDNSDelete";
import { hostsQuery, useDeleteHost, useSetHostEnabled, type Host } from "./api";
import { DomainLink, MoreDomains } from "./DomainLinks";
import { hostLinkIcons, useHostLinks } from "./HostLinks";
import { hasSiteLinks } from "./links";
import { kindMeta } from "./kinds";
import { domainTabs, hostDomainGroup, hostDomainSet, isKind, sourceOf, targetOf, toForm, type Kind } from "./model";

/** A row of the list: a host with the instance it lives on. */
type Row = Tagged<Host>;
/** A line of the table: one host, or the same host on several instances (fleet grouping under All). */
type Entry = FleetEntry<Host>;

/** Key of an object of an instance in the lookup maps; two instances may hold the same ID. */
const scoped = (instance: InstanceRef, id: string) => `${instance ?? "local"}:${id}`;

/** Names by ID for each instance (key = the instance part of scoped), for the target column. */
function namesByInstance(list: Tagged<{ id: string; name: string }>[]): Map<string, Map<string, string>> {
  const out = new Map<string, Map<string, string>>();
  for (const x of list) {
    const k = x._instance ?? "local";
    const m = out.get(k) ?? new Map<string, string>();
    m.set(x.id, x.name);
    out.set(k, m);
  }
  return out;
}

function kindOf(h: Host): Kind {
  return isKind(h.kind) ? h.kind : "proxy";
}

type Https = { tone: BadgeTone; text: string; rank: number };

/** HTTPS column: from the certificate of the host and its state in the certificate list (rank: worst first). */
function httpsState(h: Row, certs: Map<string, Certificate> | null, now: number): Https | null {
  if (h.kind === "stream") return null;
  if (!h.certificate_id) return { tone: "neutral", text: "HTTP only", rank: 3 };
  const c = certs?.get(scoped(h._instance, h.certificate_id));
  if (!c) return { tone: "ok", text: "HTTPS", rank: 4 };
  switch (certState(c, now)) {
    case "valid":
      return { tone: "ok", text: "HTTPS", rank: 4 };
    case "expiring":
      return { tone: "warn", text: "Expires soon", rank: 2 };
    case "expired":
      return { tone: "danger", text: "Certificate expired", rank: 0 };
    case "pending":
      return { tone: "warn", text: "Waiting for certificate", rank: 2 };
    case "failed":
      return { tone: "danger", text: "Certificate failed", rank: 1 };
  }
}

type NameMaps = {
  sites: Map<string, Map<string, string>>;
  apps: Map<string, Map<string, string>>;
};

/** Target text of a host; site and app names come from the host's own instance. */
function targetText(h: Row, names: NameMaps): string {
  const k = h._instance ?? "local";
  return targetOf(toForm(h), names.sites.get(k), names.apps.get(k));
}

/** What makes the hosts of two instances the same host: kind, domains or port, and target. */
function sameHost(h: Row, names: NameMaps): string {
  const sources = sourceOf(toForm(h))
    .map((s) => s.toLowerCase())
    .sort()
    .join(",");
  return `${h.kind}|${sources}|${targetText(h, names)}`;
}

/** Order of the uptime states in the status column sort: down first, no check last. */
const uptimeRank: Record<UptimeState, number> = { down: 0, unknown: 1, pending: 2, up: 3, paused: 4 };

/** Toasts after enabling or disabling a host from the list; errors show the problem detail and hint. */
function toggleFeedback(name: string, enabled: boolean) {
  return {
    onSuccess: () => toast({ title: enabled ? "Host enabled" : "Host disabled", description: name }),
    onError: (e: unknown) => {
      const p = toProblem(e);
      toast({ tone: "danger", title: p.detail ?? `Could not ${enabled ? "enable" : "disable"} ${name}`, description: p.hint });
    },
  };
}

/** The pages related to the host (analytics, errors, uptime, …) as menu items, inside the row's instance provider. */
function RelatedItems({ host }: { host: Host }) {
  const navigate = useNavigate();
  const links = useHostLinks(host);
  if (links.length === 0) return null;
  return (
    <>
      <DropdownMenuSeparator />
      {links.map((l) => {
        const Icon = hostLinkIcons[l.key];
        return (
          <DropdownMenuItem key={l.key} onSelect={() => navigate(l.to)}>
            <Icon aria-hidden />
            {l.label}
          </DropdownMenuItem>
        );
      })}
    </>
  );
}

/** Disabling the admin host can cut off the admin UI the user is on, so the list asks first (onDisableAdmin). */
function RowMenu({
  host,
  readOnly,
  onDelete,
  onDisableAdmin,
}: {
  host: Host;
  /** The instance cannot be written to now (offline or another version). */
  readOnly: boolean;
  onDelete: () => void;
  onDisableAdmin: () => void;
}) {
  const navigate = useNavigate();
  const path = useInstancePath();
  // Inside the row's InstanceProvider: the rights on that instance.
  const can = useCan();
  const toggle = useSetHostEnabled();
  const write = !readOnly && can("hosts:write", "host", host.id);
  const del = !readOnly && can("hosts:delete", "host", host.id);
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon" className="relative z-10 size-8" aria-label={`Actions for ${host.name}`}>
          <MoreHorizontal aria-hidden />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuItem onSelect={() => navigate(path(`/hosts/${host.id}`))}>
          <Pencil aria-hidden />
          {write ? "Edit" : "Open"}
        </DropdownMenuItem>
        {write && (
          <DropdownMenuItem
            onSelect={() =>
              host.enabled && host.kind === "admin"
                ? onDisableAdmin()
                : toggle.mutate({ id: host.id, enabled: !host.enabled }, toggleFeedback(host.name, !host.enabled))
            }
          >
            {host.enabled ? <PowerOff aria-hidden /> : <Power aria-hidden />}
            {host.enabled ? "Disable" : "Enable"}
          </DropdownMenuItem>
        )}
        <RelatedItems host={host} />
        {del && (
          <>
            <DropdownMenuSeparator />
            <DropdownMenuItem destructive onSelect={onDelete}>
              <Trash2 aria-hidden />
              Delete
            </DropdownMenuItem>
          </>
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

/** Menu of a host that is the same on several instances: open the copy of one instance (to edit it there). */
function GroupMenu({ entry }: { entry: Entry }) {
  const navigate = useNavigate();
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon" className="relative z-10 size-8" aria-label={`Actions for ${entry.row.name}`}>
          <MoreHorizontal aria-hidden />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuLabel>Open on</DropdownMenuLabel>
        {entry.rows.map((r) => (
          <DropdownMenuItem key={scoped(r._instance, r.id)} onSelect={() => navigate(instancePath(r._instance, `/hosts/${r.id}`))}>
            <ExternalLink aria-hidden />
            {r._instanceName}
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

function EnabledSwitch({ host, readOnly, onDisableAdmin }: { host: Host; readOnly: boolean; onDisableAdmin: () => void }) {
  const can = useCan();
  const toggle = useSetHostEnabled();
  // Shows the requested state while the request runs.
  const checked = toggle.isPending ? toggle.variables.enabled : host.enabled;
  return (
    <Switch
      checked={checked}
      disabled={readOnly || !can("hosts:write", "host", host.id) || toggle.isPending}
      onCheckedChange={(enabled) =>
        !enabled && host.kind === "admin" ? onDisableAdmin() : toggle.mutate({ id: host.id, enabled }, toggleFeedback(host.name, enabled))
      }
      aria-label={`${host.name} enabled`}
      className="relative z-10"
    />
  );
}

/** Enabled cell of a host on several instances: one state for all copies, or how many are on. */
function EnabledSummary({ entry }: { entry: Entry }) {
  const on = entry.rows.filter((r) => r.enabled).length;
  if (on === entry.rows.length) return <span className="text-[13px]">On</span>;
  if (on === 0) return <span className="text-[13px] text-muted">Off</span>;
  return (
    <span className="text-[13px]">
      On on {on} of {entry.rows.length}
    </span>
  );
}

/** Status column: the worst state of the default checks of the host (all copies); nothing without a check. */
function uptimeOf(entry: Entry, monitors: Map<string, Monitor[]> | null): { state: UptimeState; lastError?: string } | null {
  if (!monitors) return null;
  const list = entry.rows.flatMap((r) => monitors.get(scoped(r._instance, r.id)) ?? []);
  const worst = worstState(list.map((m) => m.state));
  if (worst === null) return null;
  const m = list.find((x) => x.state === worst && x.last_error) ?? list.find((x) => x.state === worst);
  return { state: worst, lastError: m?.last_error };
}

/** HTTPS of an entry: the worst state of its copies. */
function httpsOf(entry: Entry, certs: Map<string, Certificate> | null, now: number): Https | null {
  let out: Https | null = null;
  for (const r of entry.rows) {
    const s = httpsState(r, certs, now);
    if (s && (out === null || s.rank < out.rank)) out = s;
  }
  return out;
}

/** /hosts?state=…&kind=…&q=…&group=…: links from other pages (dashboard) start the table with these choices. */
function initialState(params: URLSearchParams, groups: string[]): Partial<TableState> {
  const filters: Record<string, string[]> = {};
  const kind = params.get("kind");
  if (isKind(kind)) filters.kind = [kind];
  const state = params.get("state");
  if (state === "disabled") filters.state = ["disabled"];
  else if (state !== "all") filters.state = ["enabled"];
  const g = params.get("group") ?? "";
  const group = g.startsWith("instance") ? "instance" : g;
  return {
    query: params.get("q") ?? "",
    filters,
    group: groups.includes(group) ? group : null,
    sort: { key: "name", dir: "asc" },
  };
}

/**
 * /hosts: tabs per registrable domain (?domain=), on a fleet controller tabs per instance (synced with the instance
 * selector), and a table with search, filters (kind, enabled, HTTPS, uptime), sortable columns and grouping. Under All
 * a host that is the same on several instances (kind, domains or port, target) is one row with "All instances" /
 * "N of M"; "Show per instance" lists every copy.
 */
export function HostsPage() {
  const can = useCan();
  const fleet = useFleetInstances();
  const sel = useSelection();
  const [params, setParams] = useSearchParams();
  // Every instance once; the tabs filter in the browser (counts on every tab, no request on a tab change).
  const { query: hosts, instances } = useMergedList({
    op: "list-hosts",
    local: hostsQuery,
    pick: (b) => (b as { hosts?: Host[] | null }).hosts ?? [],
    selection: "all",
  });
  const { query: certs } = useMergedList({
    op: "list-certificates",
    local: certificatesQuery,
    pick: (b) => (b as { certificates?: Certificate[] | null }).certificates ?? [],
    selection: "all",
  });
  const certMap = useMemo(() => (certs.data ? new Map(certs.data.map((c) => [scoped(c._instance, c.id), c])) : null), [certs.data]);
  // list-sites answers 403 without any sites:read grant; site hosts then show "a static site".
  const grants = useMe().data?.grants;
  const { query: sites } = useMergedList({
    op: "list-sites",
    local: sitesQuery,
    pick: (b) => (b as { sites?: Site[] | null }).sites ?? [],
    enabled: grants?.some((g) => g.scope === "sites:read") ?? false,
    selection: "all",
  });
  // App hosts show "an app" without any apps:read grant.
  const { query: apps } = useMergedList({
    op: "list-apps",
    local: appsQuery,
    pick: (b) => (b as { apps?: App[] | null }).apps ?? [],
    enabled: grants?.some((g) => g.scope === "apps:read") ?? false,
    selection: "all",
  });
  const names = useMemo<NameMaps>(() => ({ sites: namesByInstance(sites.data ?? []), apps: namesByInstance(apps.data ?? []) }), [sites.data, apps.data]);
  const canUptime = can("uptime:read");
  const { query: monitors } = useMergedList({
    op: "list-uptime-monitors",
    local: monitorsQuery,
    pick: (b) => (b as { monitors?: Monitor[] | null }).monitors ?? [],
    enabled: canUptime,
    selection: "all",
  });
  // The column shows while the monitors load, so the table does not shift when the dots arrive.
  const monitorMap = useMemo(() => {
    if (!canUptime) return null;
    const m = new Map<string, Monitor[]>();
    for (const x of monitors.data ?? []) {
      if (!x.host_id || !x.managed) continue;
      const key = scoped(x._instance, x.host_id);
      m.set(key, [...(m.get(key) ?? []), x]);
    }
    return m;
  }, [canUptime, monitors.data]);
  // Instances that cannot take a change now: their rows stay readable, the actions are off.
  const readOnlyInstances = useMemo(
    () => new Set((instances ?? []).filter((i) => i.ref !== null && (i.state === "offline" || i.state === "version_mismatch")).map((i) => i.id)),
    [instances],
  );
  const showInstance = fleet.isController && sel.value === "all";
  // Time for the certificate states; fixed for the life of the page.
  const [now] = useState(() => Date.now());

  const all = hosts.data ?? [];
  const inScope = inSelection(all, sel.value);
  const tabs = domainTabs(inScope);
  const wantedDomain = params.get("domain") ?? "";
  const domain = tabs.some((t) => t.name === wantedDomain) ? wantedDomain : "";
  const inDomain = (h: Row) => domain === "" || hostDomainSet(h).includes(domain);
  const rows = inScope.filter(inDomain);
  const grouping = useFleetGrouping(rows, (h) => sameHost(h, names), instancesInSelection(instances, sel.value));

  const filters: FilterDef<Entry>[] = [
    { key: "kind", label: "Kind", value: (e) => kindOf(e.row), labelOf: (k) => (isKind(k) ? kindMeta[k].label : k) },
    {
      key: "state",
      label: "Show",
      kind: "chips",
      value: (e) => e.rows.map((r) => (r.enabled ? "enabled" : "disabled")),
      options: [
        { value: "enabled", label: "Enabled" },
        { value: "disabled", label: "Disabled" },
      ],
    },
    { key: "https", label: "HTTPS", value: (e) => httpsOf(e, certMap, now)?.text ?? "Stream (no HTTPS)" },
  ];
  if (monitorMap) {
    filters.push({ key: "uptime", label: "Uptime", value: (e) => uptimeLabel(uptimeOf(e, monitorMap)?.state ?? "none"), labelOf: (v) => (v === "none" ? "No check" : v) });
  }
  const groups: GroupDef<Entry>[] = [
    { key: "domain", label: "Group by domain", value: (e) => hostDomainGroup(e.row, "domain"), last: [streamsGroup, otherGroup] },
    { key: "parent", label: "Group by parent domain", value: (e) => hostDomainGroup(e.row, "parent"), last: [streamsGroup, otherGroup] },
    { key: "kind", label: "Group by kind", value: (e) => kindMeta[kindOf(e.row)].label },
  ];
  if (monitorMap) {
    groups.push({
      key: "uptime",
      label: "Group by uptime state",
      value: (e) => {
        const u = uptimeOf(e, monitorMap);
        return u ? { key: String(uptimeRank[u.state]), name: uptimeLabel(u.state) } : { key: "9", name: "No check" };
      },
      compare: (a, b) => a.key.localeCompare(b.key),
    });
  }
  if (showInstance) groups.push(grouping.instanceGroup);
  const sorts: Record<string, SortDef<Entry>> = {
    status: (e) => {
      const u = uptimeOf(e, monitorMap);
      return u ? uptimeRank[u.state] : null;
    },
    name: (e) => e.row.name,
    instance: (e) => (e.all ? "" : e.instances.map((i) => i.name).join(", ")),
    domains: (e) => sourceOf(toForm(e.row))[0] ?? null,
    target: (e) => targetText(e.row, names) || null,
    https: (e) => httpsOf(e, certMap, now)?.rank ?? null,
    enabled: { value: (e) => e.rows.some((r) => r.enabled), desc: true },
  };
  const [initial] = useState(() => initialState(params, groups.map((g) => g.key)));
  const table = useDataTable(grouping.entries, {
    search: (e) => [e.row.name, ...e.instances.map((i) => i.name), ...sourceOf(toForm(e.row)), targetText(e.row, names)],
    filters,
    groups,
    sorts,
    initial,
    url: true,
  });

  // The dialogs sit outside the row providers, so they get the instance of the host they act on.
  const [deleting, setDeleting] = useState<Row | null>(null);
  const del = useDeleteHost(deleting ? deleting._instance : null);
  const dnsCleanup = useHostDNSCleanup(deleting);
  const [disablingAdmin, setDisablingAdmin] = useState<Row | null>(null);
  const disable = useSetHostEnabled(disablingAdmin ? disablingAdmin._instance : null);

  const setDomain = (v: string) =>
    setParams(
      (p) => {
        if (v) p.set("domain", v);
        else p.delete("domain");
        return p;
      },
      { replace: true },
    );

  const addButton = can("hosts:write", "host", "*") && <NewOnInstanceButton to="/hosts/new" label="Add host" />;
  const columns = (monitorMap ? 7 : 6) + (showInstance ? 1 : 0);

  const row = (e: Entry) => {
    const h = e.row;
    const single = e.rows.length === 1;
    const kind = kindOf(h);
    const meta = kindMeta[kind];
    const from = sourceOf(toForm(h));
    const https = httpsOf(e, certMap, now);
    const uptime = uptimeOf(e, monitorMap);
    const readOnly = readOnlyInstances.has(h._instance ?? "local");
    const enabled = e.rows.some((r) => r.enabled);
    return (
      <TR key={e.key} className={cn("relative", !enabled && "text-muted")}>
        {monitorMap && <TD className="w-8 pr-0">{uptime && <StateDot state={uptime.state} lastError={uptime.lastError} />}</TD>}
        <TD className="max-w-28 sm:max-w-56">
          {single ? (
            // The link covers the whole row (after:inset-0), so a click anywhere opens the host.
            <Link to={instancePath(h._instance, `/hosts/${h.id}`)} className="block truncate font-medium text-ink after:absolute after:inset-0 hover:underline">
              {h.name}
            </Link>
          ) : (
            <span className="block truncate font-medium text-ink">{h.name}</span>
          )}
          <span className="mt-1 flex items-center gap-1.5 text-xs text-muted">
            <meta.icon className="size-3.5" aria-hidden />
            {meta.label}
            {!enabled && <span>· disabled</span>}
          </span>
        </TD>
        {showInstance && (
          <TD className="max-w-28 sm:max-w-40">
            <InstancesCell entry={e} total={grouping.total} />
          </TD>
        )}
        <TD className="max-w-28 min-[400px]:max-w-36 sm:max-w-64">
          {from.length === 0 ? (
            <span className="text-[12.5px]">–</span>
          ) : (
            <DomainLink domain={from[0]} https={!!h.certificate_id} linkable={hasSiteLinks(kind)} className="text-[12.5px]" />
          )}
          {from.length > 1 && (
            <div>
              <MoreDomains domains={from.slice(1)} https={!!h.certificate_id} linkable={hasSiteLinks(kind)} />
            </div>
          )}
        </TD>
        <TD className="hidden max-w-64 md:table-cell">
          <span className={cn("block truncate text-[12.5px]", kind === "proxy" || kind === "redirect" || kind === "stream" ? "font-mono" : "text-muted")}>
            {targetText(h, names) || "–"}
          </span>
          {kind === "redirect" && h.redirect && <span className="text-xs text-muted">{h.redirect.code}</span>}
        </TD>
        <TD className="hidden sm:table-cell">
          {https ? (
            <Badge tone={https.tone} dot>
              {https.text}
            </Badge>
          ) : (
            <span className="text-xs text-muted">–</span>
          )}
        </TD>
        {single ? (
          // The row actions read the rights and send their requests on the instance of the row.
          <InstanceProvider value={h._instance}>
            <TD>
              <EnabledSwitch host={h} readOnly={readOnly} onDisableAdmin={() => setDisablingAdmin(h)} />
            </TD>
            <TD className="w-10 pr-2 text-right">
              <RowMenu host={h} readOnly={readOnly} onDelete={() => setDeleting(h)} onDisableAdmin={() => setDisablingAdmin(h)} />
            </TD>
          </InstanceProvider>
        ) : (
          <>
            <TD>
              <EnabledSummary entry={e} />
            </TD>
            <TD className="w-10 pr-2 text-right">
              <GroupMenu entry={e} />
            </TD>
          </>
        )}
      </TR>
    );
  };

  return (
    <>
      <PageHeader title="Hosts" description="Each host tells nginx what to do with requests for its domains or port." actions={addButton} />
      <InstanceTabs items={all.filter(inDomain)} className="mb-3" />
      <InstanceBanners instances={instancesInSelection(instances, sel.value)} what="hosts" />
      <QueryState
        query={hosts}
        empty={
          <EmptyState
            icon={<Globe />}
            title="No hosts yet"
            description="A host connects a domain to a service: npme receives the requests and passes them on."
            action={addButton}
          />
        }
      >
        {() => (
          <div className="space-y-3">
            {tabs.length > 1 && (
              <Tabs value={domain || "all"} onValueChange={(v) => setDomain(v === "all" ? "" : v)}>
                <TabsList aria-label="Domain">
                  <TabsTrigger value="all">
                    All domains
                    <span className="text-xs text-muted tabular-nums">{inScope.length}</span>
                  </TabsTrigger>
                  {tabs.map((t) => (
                    <TabsTrigger key={t.name} value={t.name}>
                      {t.name}
                      <span className="text-xs text-muted tabular-nums">{t.count}</span>
                    </TabsTrigger>
                  ))}
                </TabsList>
              </Tabs>
            )}
            {rows.length === 0 ? (
              <EmptyState
                icon={<Server />}
                title={`No hosts on ${fleet.nameOf(sel.value === "local" ? null : sel.value)}`}
                description="This instance has no hosts yet. The All instances tab lists the hosts of every instance."
                action={addButton}
              />
            ) : (
              <>
                <DataTableToolbar table={table} label="Search hosts" placeholder="Search name, domain, target or instance">
                  {showInstance && <PerInstanceToggle grouping={grouping} />}
                </DataTableToolbar>
                {table.empty ? (
                  <NoMatch table={table} what="hosts" />
                ) : (
                  <Table>
                    <THead>
                      <tr>
                        {monitorMap && (
                          <SortTH table={table} sortKey="status" className="w-8 pr-0">
                            <span className="sr-only">Uptime</span>
                          </SortTH>
                        )}
                        <SortTH table={table} sortKey="name">
                          Name
                        </SortTH>
                        {showInstance && (
                          <SortTH table={table} sortKey="instance">
                            Instance
                          </SortTH>
                        )}
                        <SortTH table={table} sortKey="domains">
                          Domains
                        </SortTH>
                        <SortTH table={table} sortKey="target" className="hidden md:table-cell">
                          Target
                        </SortTH>
                        <SortTH table={table} sortKey="https" className="hidden sm:table-cell">
                          HTTPS
                        </SortTH>
                        <SortTH table={table} sortKey="enabled">
                          Enabled
                        </SortTH>
                        <TH>
                          <span className="sr-only">Actions</span>
                        </TH>
                      </tr>
                    </THead>
                    <TBody>
                      <DataTableRows
                        table={table}
                        colSpan={columns}
                        row={row}
                        groupExtra={(g) => {
                          const down = g.items.filter((e) => uptimeOf(e, monitorMap)?.state === "down").length;
                          return down > 0 ? <span className="text-xs font-normal text-danger">{down} down</span> : null;
                        }}
                      />
                    </TBody>
                  </Table>
                )}
              </>
            )}
          </div>
        )}
      </QueryState>
      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(o) => {
          if (!o) {
            setDeleting(null);
            del.reset();
          }
        }}
        title={`Delete host "${deleting?.name ?? ""}"?`}
        description={`${
          deleting?.kind === "stream" ? "nginx stops listening on this port." : `nginx stops serving ${(deleting?.domains ?? []).join(", ") || "its domains"}.`
        }${deleting?._instance ? ` The host lives on ${deleting._instanceName}.` : ""} This cannot be undone.`}
        confirmLabel="Delete host"
        destructive
        pending={del.isPending}
        problem={del.error ? toProblem(del.error) : null}
        onConfirm={async () => {
          if (!deleting) return;
          const r = await del.mutateAsync({ id: deleting.id, deleteDNSRecords: dnsCleanup.deleteDNS });
          toast({ title: "Host deleted", description: deleting.name });
          const n = (r.dns ?? []).length;
          if (n > 0) toast({ title: n === 1 ? "DNS record deleted" : `${n} DNS records deleted` });
          for (const w of r.warnings ?? []) toast({ title: "Check the DNS records", description: w.message, tone: "danger" });
        }}
      >
        {dnsCleanup.node}
      </ConfirmDialog>
      <ConfirmDialog
        open={disablingAdmin !== null}
        onOpenChange={(o) => {
          if (!o) {
            setDisablingAdmin(null);
            disable.reset();
          }
        }}
        title={`Disable admin host "${disablingAdmin?.name ?? ""}"?`}
        description={`You may lose access to the admin UI${disablingAdmin?._instance ? ` of ${disablingAdmin._instanceName}` : ""} through ${(disablingAdmin?.domains ?? []).join(", ") || "its domain"}. nginx stops serving it until you enable the host again.`}
        confirmLabel="Disable admin host"
        destructive
        pending={disable.isPending}
        problem={disable.error ? toProblem(disable.error) : null}
        onConfirm={async () => {
          if (!disablingAdmin) return;
          await disable.mutateAsync({ id: disablingAdmin.id, enabled: false });
          toast({ title: "Host disabled", description: disablingAdmin.name });
        }}
      />
    </>
  );
}
