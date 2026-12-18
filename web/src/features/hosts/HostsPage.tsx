import {
  Globe,
  MoreHorizontal,
  Pencil,
  Plus,
  Power,
  PowerOff,
  Search,
  Trash2,
} from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState } from "../../components/EmptyState";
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
import { Switch } from "../../components/ui/switch";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { toast } from "../../components/ui/toast";
import { certState, type Certificate } from "../../lib/certs";
import { cn } from "../../lib/cn";
import { toProblem } from "../../lib/problem";
import { useApps } from "../apps/api";
import { useCan, useMe } from "../auth/useMe";
import { useSites } from "../sites/api";
import { useMonitors } from "../uptime/api";
import { worstState, type Monitor } from "../uptime/model";
import { StateDot } from "../uptime/StateBadge";
import {
  useCertificates,
  useDeleteHost,
  useHosts,
  useSetHostEnabled,
  type Host,
} from "./api";
import { kindMeta } from "./kinds";
import { isKind, kinds, sourceOf, targetOf, toForm, type Kind } from "./model";

type Filter = "all" | Kind;

function kindOf(h: Host): Kind {
  return isKind(h.kind) ? h.kind : "proxy";
}

/** HTTPS column: from the certificate of the host and its state in the certificate list. */
function httpsState(
  h: Host,
  certs: Map<string, Certificate> | null,
  now: number,
): { tone: BadgeTone; text: string } | null {
  if (h.kind === "stream") return null;
  if (!h.certificate_id) return { tone: "neutral", text: "HTTP only" };
  const c = certs?.get(h.certificate_id);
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

function matches(
  h: Host,
  q: string,
  siteNames: Map<string, string>,
  appNames: Map<string, string>,
): boolean {
  if (!q) return true;
  const v = toForm(h);
  return [h.name, ...sourceOf(v), targetOf(v, siteNames, appNames)].some((s) =>
    s.toLowerCase().includes(q),
  );
}

/** Disabling the admin host can cut off the admin UI the user is on, so the list asks first (onDisableAdmin). */
function RowMenu({
  host,
  onDelete,
  onDisableAdmin,
}: {
  host: Host;
  onDelete: () => void;
  onDisableAdmin: () => void;
}) {
  const navigate = useNavigate();
  const can = useCan();
  const toggle = useSetHostEnabled();
  const write = can("hosts:write", "host", host.id);
  const del = can("hosts:delete", "host", host.id);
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
        <DropdownMenuItem onSelect={() => navigate(`/hosts/${host.id}`)}>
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
  onDisableAdmin,
}: {
  host: Host;
  onDisableAdmin: () => void;
}) {
  const can = useCan();
  const toggle = useSetHostEnabled();
  // Shows the requested state while the request runs.
  const checked = toggle.isPending ? toggle.variables.enabled : host.enabled;
  return (
    <Switch
      checked={checked}
      disabled={!can("hosts:write", "host", host.id) || toggle.isPending}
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
  certs,
  monitors,
  siteNames,
  appNames,
}: {
  hosts: Host[];
  certs: Map<string, Certificate> | null;
  /** Default checks by host ID; null without uptime:read (no status column). */
  monitors: Map<string, Monitor[]> | null;
  /** Site names by ID, for the target of site hosts. */
  siteNames: Map<string, string>;
  /** App names by ID, for the target of app hosts. */
  appNames: Map<string, string>;
}) {
  const del = useDeleteHost();
  const [deleting, setDeleting] = useState<Host | null>(null);
  const disable = useSetHostEnabled();
  const [disablingAdmin, setDisablingAdmin] = useState<Host | null>(null);
  // Time for the certificate states; fixed for the life of the table.
  const [now] = useState(() => Date.now());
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
            <TH>Domains</TH>
            <TH className="hidden md:table-cell">Target</TH>
            <TH className="hidden sm:table-cell">HTTPS</TH>
            <TH>Enabled</TH>
            <TH>
              <span className="sr-only">Actions</span>
            </TH>
          </tr>
        </THead>
        <TBody>
          {hosts.map((h) => {
            const kind = kindOf(h);
            const meta = kindMeta[kind];
            const v = toForm(h);
            const from = sourceOf(v);
            const https = httpsState(h, certs, now);
            return (
              <TR
                key={h.id}
                className={cn("relative", !h.enabled && "text-muted")}
              >
                {monitors && (
                  <TD className="w-8 pr-0">
                    <UptimeDot monitors={monitors.get(h.id)} />
                  </TD>
                )}
                <TD className="max-w-28 sm:max-w-56">
                  {/* The link covers the whole row (after:inset-0), so a click anywhere opens the host. */}
                  <Link
                    to={`/hosts/${h.id}`}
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
                    {targetOf(v, siteNames, appNames) || "–"}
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
                <TD>
                  <EnabledSwitch
                    host={h}
                    onDisableAdmin={() => setDisablingAdmin(h)}
                  />
                </TD>
                <TD className="w-10 pr-2 text-right">
                  <RowMenu
                    host={h}
                    onDelete={() => setDeleting(h)}
                    onDisableAdmin={() => setDisablingAdmin(h)}
                  />
                </TD>
              </TR>
            );
          })}
        </TBody>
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
        description={
          deleting?.kind === "stream"
            ? "nginx stops listening on this port. This cannot be undone."
            : `nginx stops serving ${(deleting?.domains ?? []).join(", ") || "its domains"}. This cannot be undone.`
        }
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
        description={`You may lose access to this admin UI through ${(disablingAdmin?.domains ?? []).join(", ") || "its domain"}. nginx stops serving it until you enable the host again.`}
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
  const hosts = useHosts();
  const certs = useCertificates();
  const [params, setParams] = useSearchParams();
  const q = params.get("q") ?? "";
  const k = params.get("kind");
  const filter: Filter = isKind(k) ? k : "all";
  const certMap = useMemo(
    () => (certs.data ? new Map(certs.data.map((c) => [c.id, c])) : null),
    [certs.data],
  );
  // list-sites answers 403 without any sites:read grant; site hosts then show "a static site".
  const readSites =
    useMe().data?.grants?.some((g) => g.scope === "sites:read") ?? false;
  const sites = useSites(readSites);
  const siteNames = useMemo(
    () => new Map((sites.data ?? []).map((s) => [s.id, s.name])),
    [sites.data],
  );
  // App hosts show "an app" without any apps:read grant.
  const readApps =
    useMe().data?.grants?.some((g) => g.scope === "apps:read") ?? false;
  const apps = useApps(readApps);
  const appNames = useMemo(
    () => new Map((apps.data ?? []).map((a) => [a.id, a.name])),
    [apps.data],
  );
  const canUptime = can("uptime:read");
  const monitors = useMonitors(canUptime);
  // The column shows while the monitors load, so the table does not shift when the dots arrive.
  const monitorMap = useMemo(() => {
    if (!canUptime) return null;
    const m = new Map<string, Monitor[]>();
    for (const x of monitors.data ?? []) {
      if (!x.host_id || !x.managed) continue;
      m.set(x.host_id, [...(m.get(x.host_id) ?? []), x]);
    }
    return m;
  }, [canUptime, monitors.data]);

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
    <Button asChild>
      <Link to="/hosts/new">
        <Plus aria-hidden />
        Add host
      </Link>
    </Button>
  );

  return (
    <>
      <PageHeader
        title="Hosts"
        description="Each host tells nginx what to do with requests for its domains or port."
        actions={addButton}
      />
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
          const counts = new Map<Filter, number>([["all", list.length]]);
          for (const h of list)
            counts.set(kindOf(h), (counts.get(kindOf(h)) ?? 0) + 1);
          const needle = q.trim().toLowerCase();
          const shown = list
            .filter(
              (h) =>
                (filter === "all" || kindOf(h) === filter) &&
                matches(h, needle, siteNames, appNames),
            )
            .sort((a, b) => a.name.localeCompare(b.name));
          return (
            <div className="space-y-4">
              <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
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
                <div className="relative md:w-72">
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
              {shown.length > 0 ? (
                <HostsTable
                  hosts={shown}
                  certs={certMap}
                  monitors={monitorMap}
                  siteNames={siteNames}
                  appNames={appNames}
                />
              ) : (
                <EmptyState
                  icon={<Search />}
                  title="No matching hosts"
                  description="No host matches the search and filter."
                  action={
                    <Button
                      variant="secondary"
                      onClick={() => setParams({}, { replace: true })}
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
