import {
  Globe,
  MoreHorizontal,
  Pencil,
  Power,
  PowerOff,
  Search,
  Trash2,
} from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState } from "../../components/EmptyState";
import { FormField } from "../../components/FormField";
import { GroupRow } from "../../components/GroupRow";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Badge, type BadgeTone } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "../../components/ui/dropdown-menu";
import { Input } from "../../components/ui/input";
import { Select } from "../../components/ui/select";
import { Switch } from "../../components/ui/switch";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { toast } from "../../components/ui/toast";
import { certState, type Certificate } from "../../lib/certs";
import { cn } from "../../lib/cn";
import {
  groupOptions,
  groupItems,
  groupNested,
  isGroupBy,
  splitGroupBy,
  type GroupBy,
} from "../../lib/domainGroup";
import { toProblem } from "../../lib/problem";
import { appsQuery, type App } from "../apps/api";
import { useCan, useMe } from "../auth/useMe";
import { certificatesQuery } from "../certificates/api";
import { InstanceBanners } from "../fleet/InstanceBanners";
import {
  InstanceProvider,
  instancePath,
  useInstancePath,
  useSelection,
  type InstanceRef,
} from "../fleet/instance";
import { rowKey, useFleetInstances, useMergedList, type Tagged } from "../fleet/lists";
import { NewOnInstanceButton } from "../fleet/RunsOn";
import { sitesQuery, type Site } from "../sites/api";
import { monitorsQuery } from "../uptime/api";
import { worstState, type Monitor } from "../uptime/model";
import { StateDot } from "../uptime/StateBadge";
import {
  hostsQuery,
  useDeleteHost,
  useSetHostEnabled,
  type Host,
} from "./api";
import { kindMeta } from "./kinds";
import {
  hostDomainGroup,
  isKind,
  kinds,
  sourceOf,
  targetOf,
  toForm,
  type Kind,
} from "./model";

/** A row of the list: a host with the instance it lives on. */
type Row = Tagged<Host>;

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

type Filter = "all" | Kind;
type StateFilter = "enabled" | "all" | "disabled";
const stateFilters: { value: StateFilter; label: string }[] = [
  { value: "enabled", label: "Enabled" },
  { value: "all", label: "All" },
  { value: "disabled", label: "Disabled" },
];

function stateMatches(h: Host, state: StateFilter): boolean {
  return state === "all" || h.enabled === (state === "enabled");
}

function kindOf(h: Host): Kind {
  return isKind(h.kind) ? h.kind : "proxy";
}

/** HTTPS column: from the certificate of the host and its state in the certificate list. */
function httpsState(
  h: Row,
  certs: Map<string, Certificate> | null,
  now: number,
): { tone: BadgeTone; text: string } | null {
  if (h.kind === "stream") return null;
  if (!h.certificate_id) return { tone: "neutral", text: "HTTP only" };
  const c = certs?.get(scoped(h._instance, h.certificate_id));
  if (!c) return { tone: "ok", text: "HTTPS" };
  switch (certState(c, now)) {
    case "valid":
      return { tone: "ok", text: "HTTPS" };
    case "expiring":
      return { tone: "warn", text: "Expires soon" };
    case "expired":
      return { tone: "danger", text: "Certificate expired" };
    case "pending":
      return { tone: "warn", text: "Waiting for certificate" };
    case "failed":
      return { tone: "danger", text: "Certificate failed" };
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

function matches(h: Row, q: string, names: NameMaps): boolean {
  if (!q) return true;
  const v = toForm(h);
  return [
    h.name,
    h._instanceName,
    ...sourceOf(v),
    targetText(h, names),
  ].some((s) => s.toLowerCase().includes(q));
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
        <Button
          variant="ghost"
          size="icon"
          className="relative z-10 size-8"
          aria-label={`Actions for ${host.name}`}
        >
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
                : toggle.mutate(
                    { id: host.id, enabled: !host.enabled },
                    toggleFeedback(host.name, !host.enabled),
                  )
            }
          >
            {host.enabled ? <PowerOff aria-hidden /> : <Power aria-hidden />}
            {host.enabled ? "Disable" : "Enable"}
          </DropdownMenuItem>
        )}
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

function EnabledSwitch({
  host,
  readOnly,
  onDisableAdmin,
}: {
  host: Host;
  readOnly: boolean;
  onDisableAdmin: () => void;
}) {
  const can = useCan();
  const toggle = useSetHostEnabled();
  // Shows the requested state while the request runs.
  const checked = toggle.isPending ? toggle.variables.enabled : host.enabled;
  return (
    <Switch
      checked={checked}
      disabled={readOnly || !can("hosts:write", "host", host.id) || toggle.isPending}
      onCheckedChange={(enabled) =>
        !enabled && host.kind === "admin"
          ? onDisableAdmin()
          : toggle.mutate(
              { id: host.id, enabled },
              toggleFeedback(host.name, enabled),
            )
      }
      aria-label={`${host.name} enabled`}
      className="relative z-10"
    />
  );
}

/** Toasts after enabling or disabling a host from the list; errors show the problem detail and hint. */
function toggleFeedback(name: string, enabled: boolean) {
  return {
    onSuccess: () =>
      toast({
        title: enabled ? "Host enabled" : "Host disabled",
        description: name,
      }),
    onError: (e: unknown) => {
      const p = toProblem(e);
      toast({
        tone: "danger",
        title:
          p.detail ?? `Could not ${enabled ? "enable" : "disable"} ${name}`,
        description: p.hint,
      });
    },
  };
}

/** Status column: the worst state of the host's default checks; nothing for hosts without one. */
function UptimeDot({ monitors }: { monitors: Monitor[] | undefined }) {
  const worst = worstState((monitors ?? []).map((m) => m.state));
  if (!monitors || worst === null) return null;
  const m =
    monitors.find((x) => x.state === worst && x.last_error) ??
    monitors.find((x) => x.state === worst);
  return <StateDot state={worst} lastError={m?.last_error} />;
}

function HostsTable({
  hosts,
  group,
  showInstance,
  readOnlyInstances,
  certs,
  monitors,
  names,
}: {
  hosts: Row[];
  group: GroupBy;
  /** The Instance column (a controller with All selected). */
  showInstance: boolean;
  /** Instances that cannot be written to now (key = the instance part of scoped). */
  readOnlyInstances: Set<string>;
  certs: Map<string, Certificate> | null;
  /** Default checks by host (scoped key); null without uptime:read (no status column). */
  monitors: Map<string, Monitor[]> | null;
  /** Site and app names by instance and ID, for the target of site and app hosts. */
  names: NameMaps;
}) {
  // The dialogs sit outside the row providers, so they get the instance of the host they act on.
  const [deleting, setDeleting] = useState<Row | null>(null);
  const del = useDeleteHost(deleting ? deleting._instance : null);
  const [disablingAdmin, setDisablingAdmin] = useState<Row | null>(null);
  const disable = useSetHostEnabled(disablingAdmin ? disablingAdmin._instance : null);
  // Time for the certificate states; fixed for the life of the table.
  const [now] = useState(() => Date.now());
  // Folded groups by key (unique per instance).
  const [folded, setFolded] = useState<Set<string>>(() => new Set());
  const toggleGroup = (key: string) =>
    setFolded((f) => {
      const next = new Set(f);
      if (!next.delete(key)) next.add(key);
      return next;
    });
  const columns = (monitors ? 7 : 6) + (showInstance ? 1 : 0);
  const parts = splitGroupBy(group);
  const row = (h: Row) => {
    const kind = kindOf(h);
    const meta = kindMeta[kind];
    const v = toForm(h);
    const from = sourceOf(v);
    const https = httpsState(h, certs, now);
    const readOnly = readOnlyInstances.has(h._instance ?? "local");
    return (
      <TR key={rowKey(h)} className={cn("relative", !h.enabled && "text-muted")}>
        {monitors && (
          <TD className="w-8 pr-0">
            <UptimeDot monitors={monitors.get(scoped(h._instance, h.id))} />
          </TD>
        )}
        <TD className="max-w-28 sm:max-w-56">
          {/* The link covers the whole row (after:inset-0), so a click anywhere opens the host. */}
          <Link
            to={instancePath(h._instance, `/hosts/${h.id}`)}
            className="block truncate font-medium text-ink after:absolute after:inset-0 hover:underline"
          >
            {h.name}
          </Link>
          <span className="mt-1 flex items-center gap-1.5 text-xs text-muted">
            <meta.icon className="size-3.5" aria-hidden />
            {meta.label}
            {!h.enabled && <span>· disabled</span>}
          </span>
        </TD>
        {showInstance && (
          <TD className="max-w-28 sm:max-w-40">
            <span className="block truncate text-[13px]">{h._instanceName}</span>
          </TD>
        )}
        <TD className="max-w-28 min-[400px]:max-w-36 sm:max-w-64">
          <span className="block truncate font-mono text-[12.5px]">
            {from[0] ?? "–"}
          </span>
          {from.length > 1 && (
            <span className="text-xs text-muted">
              +{from.length - 1} more
            </span>
          )}
        </TD>
        <TD className="hidden max-w-64 md:table-cell">
          <span
            className={cn(
              "block truncate text-[12.5px]",
              kind === "proxy" ||
                kind === "redirect" ||
                kind === "stream"
                ? "font-mono"
                : "text-muted",
            )}
          >
            {targetText(h, names) || "–"}
          </span>
          {kind === "redirect" && h.redirect && (
            <span className="text-xs text-muted">
              {h.redirect.code}
            </span>
          )}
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
        {/* The row actions read the rights and send their requests on the instance of the row. */}
        <InstanceProvider value={h._instance}>
          <TD>
            <EnabledSwitch
              host={h}
              readOnly={readOnly}
              onDisableAdmin={() => setDisablingAdmin(h)}
            />
          </TD>
          <TD className="w-10 pr-2 text-right">
            <RowMenu
              host={h}
              readOnly={readOnly}
              onDelete={() => setDeleting(h)}
              onDisableAdmin={() => setDisablingAdmin(h)}
            />
          </TD>
        </InstanceProvider>
      </TR>
    );
  };
  const domainOf = parts.domain
    ? (h: Row) => hostDomainGroup(h, parts.domain!)
    : undefined;
  const body = () => {
    if (!parts.instance && !domainOf) return hosts.map(row);
    if (!parts.instance && domainOf) {
      return groupItems(hosts, domainOf).flatMap((g) => [
        <GroupRow
          key={`group:${g.name}`}
          name={g.name}
          count={g.items.length}
          colSpan={columns}
          open={!folded.has(g.name)}
          onToggle={() => toggleGroup(g.name)}
        />,
        ...(folded.has(g.name) ? [] : g.items.map(row)),
      ]);
    }
    return groupNested(
      hosts,
      (h) => ({ key: h._instance ?? "local", name: h._instanceName }),
      domainOf,
    ).flatMap((g) => [
      <GroupRow
        key={`group:${g.key}`}
        name={g.name}
        count={g.items.length}
        colSpan={columns}
        open={!folded.has(g.key)}
        onToggle={() => toggleGroup(g.key)}
      />,
      ...(folded.has(g.key)
        ? []
        : domainOf
          ? g.groups.flatMap((sub) => [
              <GroupRow
                key={`group:${sub.key}`}
                name={sub.name}
                count={sub.items.length}
                colSpan={columns}
                depth={1}
                open={!folded.has(sub.key)}
                onToggle={() => toggleGroup(sub.key)}
              />,
              ...(folded.has(sub.key) ? [] : sub.items.map(row)),
            ])
          : g.items.map(row)),
    ]);
  };
  return (
    <>
      <Table>
        <THead>
          <tr>
            {monitors && (
              <TH className="w-8 pr-0">
                <span className="sr-only">Uptime</span>
              </TH>
            )}
            <TH>Name</TH>
            {showInstance && <TH>Instance</TH>}
            <TH>Domains</TH>
            <TH className="hidden md:table-cell">Target</TH>
            <TH className="hidden sm:table-cell">HTTPS</TH>
            <TH>Enabled</TH>
            <TH>
              <span className="sr-only">Actions</span>
            </TH>
          </tr>
        </THead>
        <TBody>{body()}</TBody>
      </Table>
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
          deleting?.kind === "stream"
            ? "nginx stops listening on this port."
            : `nginx stops serving ${(deleting?.domains ?? []).join(", ") || "its domains"}.`
        }${deleting?._instance ? ` The host lives on ${deleting._instanceName}.` : ""} This cannot be undone.`}
        confirmLabel="Delete host"
        destructive
        pending={del.isPending}
        problem={del.error ? toProblem(del.error) : null}
        onConfirm={async () => {
          if (!deleting) return;
          await del.mutateAsync(deleting.id);
          toast({ title: "Host deleted", description: deleting.name });
        }}
      />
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

export function HostsPage() {
  const can = useCan();
  const fleet = useFleetInstances();
  const selection = useSelection();
  const isController = fleet.isController;
  const { query: hosts, instances } = useMergedList({
    op: "list-hosts",
    local: hostsQuery,
    pick: (b) => (b as { hosts?: Host[] | null }).hosts ?? [],
  });
  const { query: certs } = useMergedList({
    op: "list-certificates",
    local: certificatesQuery,
    pick: (b) => (b as { certificates?: Certificate[] | null }).certificates ?? [],
  });
  const [params, setParams] = useSearchParams();
  const q = params.get("q") ?? "";
  const k = params.get("kind");
  const filter: Filter = isKind(k) ? k : "all";
  const st = params.get("state");
  const state: StateFilter = st === "all" || st === "disabled" ? st : "enabled";
  const g = params.get("group");
  // Instance groupings exist only on a controller; without one they fall back to their domain part.
  const wanted: GroupBy = isGroupBy(g) ? g : "none";
  const group: GroupBy = isController
    ? wanted
    : (splitGroupBy(wanted).domain ?? "none");
  const certMap = useMemo(
    () =>
      certs.data
        ? new Map(certs.data.map((c) => [scoped(c._instance, c.id), c]))
        : null,
    [certs.data],
  );
  // list-sites answers 403 without any sites:read grant; site hosts then show "a static site".
  const grants = useMe().data?.grants;
  const readSites = grants?.some((g) => g.scope === "sites:read") ?? false;
  const { query: sites } = useMergedList({
    op: "list-sites",
    local: sitesQuery,
    pick: (b) => (b as { sites?: Site[] | null }).sites ?? [],
    enabled: readSites,
  });
  // App hosts show "an app" without any apps:read grant.
  const readApps = grants?.some((g) => g.scope === "apps:read") ?? false;
  const { query: apps } = useMergedList({
    op: "list-apps",
    local: appsQuery,
    pick: (b) => (b as { apps?: App[] | null }).apps ?? [],
    enabled: readApps,
  });
  const names = useMemo<NameMaps>(
    () => ({
      sites: namesByInstance(sites.data ?? []),
      apps: namesByInstance(apps.data ?? []),
    }),
    [sites.data, apps.data],
  );
  const canUptime = can("uptime:read");
  const { query: monitors } = useMergedList({
    op: "list-uptime-monitors",
    local: monitorsQuery,
    pick: (b) => (b as { monitors?: Monitor[] | null }).monitors ?? [],
    enabled: canUptime,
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
    () =>
      new Set(
        (instances ?? [])
          .filter((i) => i.ref !== null && (i.state === "offline" || i.state === "version_mismatch"))
          .map((i) => i.id),
      ),
    [instances],
  );
  const showInstance = isController && selection.value === "all";

  const setParam = (key: string, value: string) =>
    setParams(
      (p) => {
        if (value) p.set(key, value);
        else p.delete(key);
        return p;
      },
      { replace: true },
    );

  const addButton = can("hosts:write", "host", "*") && (
    <NewOnInstanceButton to="/hosts/new" label="Add host" />
  );

  return (
    <>
      <PageHeader
        title="Hosts"
        description="Each host tells nginx what to do with requests for its domains or port."
        actions={addButton}
      />
      <InstanceBanners instances={instances} what="hosts" />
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
        {(list) => {
          // Kind counts follow the state filter, state counts the kind filter.
          const inState = list.filter((h) => stateMatches(h, state));
          const counts = new Map<Filter, number>([["all", inState.length]]);
          for (const h of inState)
            counts.set(kindOf(h), (counts.get(kindOf(h)) ?? 0) + 1);
          const ofKind = list.filter(
            (h) => filter === "all" || kindOf(h) === filter,
          );
          const stateCounts: Record<StateFilter, number> = {
            enabled: ofKind.filter((h) => h.enabled).length,
            all: ofKind.length,
            disabled: ofKind.filter((h) => !h.enabled).length,
          };
          const needle = q.trim().toLowerCase();
          const shown = ofKind
            .filter((h) => stateMatches(h, state) && matches(h, needle, names))
            .sort(
              (a, b) =>
                a.name.localeCompare(b.name) ||
                a._instanceName.localeCompare(b._instanceName),
            );
          return (
            <div className="space-y-4">
              <Tabs
                value={filter}
                onValueChange={(v) => setParam("kind", v === "all" ? "" : v)}
              >
                <TabsList aria-label="Filter by kind">
                  {(["all", ...kinds] as Filter[]).map((f) => (
                    <TabsTrigger key={f} value={f}>
                      {f === "all"
                        ? "All"
                        : f === "admin"
                          ? "Admin"
                          : f === "status"
                            ? "Status"
                            : f === "site"
                              ? "Site"
                              : kindMeta[f].label}
                      <span className="text-xs text-muted tabular-nums">
                        {counts.get(f) ?? 0}
                      </span>
                    </TabsTrigger>
                  ))}
                </TabsList>
              </Tabs>
              <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
                <Tabs
                  value={state}
                  onValueChange={(v) =>
                    setParam("state", v === "enabled" ? "" : v)
                  }
                >
                  <TabsList aria-label="Filter by state">
                    {stateFilters.map((f) => (
                      <TabsTrigger key={f.value} value={f.value}>
                        {f.label}
                        <span className="text-xs text-muted tabular-nums">
                          {stateCounts[f.value]}
                        </span>
                      </TabsTrigger>
                    ))}
                  </TabsList>
                </Tabs>
                <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
                  <FormField
                    label={<span className="sr-only">Grouping</span>}
                    className="sm:w-52"
                  >
                    <Select
                      value={group}
                      onValueChange={(v) =>
                        setParam("group", v === "none" ? "" : v)
                      }
                      options={groupOptions({ domain: true, instance: isController })}
                    />
                  </FormField>
                  <div className="relative sm:w-64">
                    <Search
                      className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted"
                      aria-hidden
                    />
                    <Input
                      type="search"
                      value={q}
                      onChange={(e) => setParam("q", e.target.value)}
                      placeholder="Search name, domain or target"
                      aria-label="Search hosts"
                      className="pl-8"
                    />
                  </div>
                </div>
              </div>
              {shown.length > 0 ? (
                <HostsTable
                  hosts={shown}
                  group={group}
                  showInstance={showInstance}
                  readOnlyInstances={readOnlyInstances}
                  certs={certMap}
                  monitors={monitorMap}
                  names={names}
                />
              ) : (
                <EmptyState
                  icon={<Search />}
                  title="No matching hosts"
                  description="No host matches the search and filter."
                  action={
                    <Button
                      variant="secondary"
                      onClick={() =>
                        // Keeps the instance selection; only the filters are reset.
                        setParams(
                          {
                            state: "all",
                            ...(group !== "none" && { group }),
                            ...(params.get("instance") && { instance: params.get("instance")! }),
                          },
                          { replace: true },
                        )
                      }
                    >
                      Show all hosts
                    </Button>
                  }
                />
              )}
            </div>
          );
        }}
      </QueryState>
    </>
  );
}
