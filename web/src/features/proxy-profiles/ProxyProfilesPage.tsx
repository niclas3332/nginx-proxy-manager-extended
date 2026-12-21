import { MoreHorizontal, Pencil, Plus, RefreshCw, ShieldCheck, Trash2 } from "lucide-react";
import { useState } from "react";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "../../components/ui/dropdown-menu";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { cn } from "../../lib/cn";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider } from "../fleet/instance";
import { useReadOnlyInstances } from "../fleet/listUtil";
import { instanceNames, instancesLabel } from "../fleet/fleetGroup";
import { InstancesCell, useFleetGrouping } from "../fleet/FleetGrouping";
import { copiesOf, CopiesMenu, CopiesProvider, editTargets, type Copy } from "../fleet/copies";
import { rowKey, useFleetInstances, useMergedList, useSelection, type Tagged } from "../fleet/lists";
import { hostsQuery, type Host } from "../hosts/api";
import { proxyProfilesQuery, useDeleteProxyProfile, type ProxyProfile } from "./api";
import { kindLabel, ProxyProfileDialog } from "./ProxyProfileDialog";
import { ProxySuggestions } from "./ProxySuggestions";

/**
 * HTTP hosts (every kind but stream) the profile applies to: hosts that picked it, and (while enabled) hosts on
 * "All enabled profiles" (proxy_profile_ids null).
 */
function appliesTo(p: Tagged<ProxyProfile>, hosts: Tagged<Host>[]): Host[] {
  return hosts.filter((h) => h._instance === p._instance && h.kind !== "stream" && (h.proxy_profile_ids ? h.proxy_profile_ids.includes(p.id) : p.enabled === true));
}

type Row = Tagged<ProxyProfile>;

/** Name button and menu of a row; they read the rights of the row's instance (inside its InstanceProvider). */
function RowControls({
  profile,
  readOnly,
  part,
  onEdit,
  onDelete,
}: {
  profile: ProxyProfile;
  readOnly: boolean;
  part: "name" | "menu";
  onEdit: () => void;
  onDelete: () => void;
}) {
  const can = useCan();
  // Profiles decide which client addresses nginx trusts: only administrators change them.
  const write = !readOnly && can("settings:write", "*");
  if (part === "name") {
    return write ? (
      <button type="button" onClick={onEdit} className="block max-w-full truncate text-left font-medium after:absolute after:inset-0 hover:underline">
        {profile.name}
      </button>
    ) : (
      <span className="block truncate font-medium">{profile.name}</span>
    );
  }
  if (!write) return null;
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon" className="relative z-10 size-8" aria-label={`Actions for ${profile.name}`}>
          <MoreHorizontal aria-hidden />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuItem onSelect={onEdit}>
          <Pencil aria-hidden />
          Edit
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuItem destructive onSelect={onDelete}>
          <Trash2 aria-hidden />
          Delete
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

export function ProxyProfilesPage() {
  const can = useCan();
  const fleet = useFleetInstances();
  const selection = useSelection();
  const { query: profiles, instances } = useMergedList({
    op: "list-proxy-profiles",
    local: proxyProfilesQuery,
    pick: (b) => (b as { proxy_profiles?: ProxyProfile[] | null }).proxy_profiles ?? [],
  });
  const { query: hosts } = useMergedList({
    op: "list-hosts",
    local: hostsQuery,
    pick: (b) => (b as { hosts?: Host[] | null }).hosts ?? [],
  });
  const readOnlyInstances = useReadOnlyInstances(instances);
  const showInstance = fleet.isController && selection.value === "all";
  // Key of the opened profile ("new" = create); the dialog gets the latest copy from the list. The dialogs sit outside the row providers.
  const [editing, setEditing] = useState<Row | "new" | null>(null);
  // The other identical copies an edit also saves (one "Edit" of a grouped row).
  const [copies, setCopies] = useState<Copy[]>([]);
  const edit = (rows: Row[]) => {
    setEditing(rows[0]);
    setCopies(copiesOf(rows.slice(1)));
  };
  const [deleting, setDeleting] = useState<Row | null>(null);
  const del = useDeleteProxyProfile(deleting ? deleting._instance : null);
  const write = can("settings:write", "*");

  const addButton = write && (
    <Button
      onClick={() => {
        setCopies([]);
        setEditing("new");
      }}
    >
      <Plus aria-hidden />
      Add profile
    </Button>
  );
  // Latest copy of the opened profile; undefined once it is deleted elsewhere (the dialog closes).
  const opened = editing && editing !== "new" ? profiles.data?.find((p) => rowKey(p) === rowKey(editing)) : undefined;
  const picked = deleting ? (hosts.data ?? []).filter((h) => h._instance === deleting._instance && h.proxy_profile_ids?.includes(deleting.id)) : [];
  const columns = 4 + (showInstance ? 1 : 0) + 1;
  const g = useFleetGrouping(profiles.data, (p) => `${p.name}|${p.kind}|${p.header}|${p.enabled}|${[...(p.cidrs ?? [])].sort().join(",")}`, instances);
  const usedOf = (p: Row) => (hosts.data ? appliesTo(p, hosts.data).length : null);
  const table = useDataTable(g.entries, {
    search: (e) => [e.row.name, kindLabel(e.row.kind), e.row.header, e.row.cidrs ?? [], instanceNames(e)],
    filters: [
      { key: "kind", label: "Kind", value: (e) => e.row.kind, labelOf: kindLabel },
      { key: "state", label: "State", value: (e) => (e.row.enabled ? "on" : "off"), options: [{ value: "on", label: "On" }, { value: "off", label: "Off" }], kind: "chips" },
      ...(showInstance ? [g.instanceFilter] : []),
    ],
    sorts: {
      name: (e) => e.row.name,
      instance: (e) => (e.all ? "" : instancesLabel(e, g.total)),
      header: (e) => e.row.header,
      ranges: { value: (e) => e.row.cidrs?.length ?? 0, desc: true },
      used: { value: (e) => usedOf(e.row), desc: true },
    },
    groups: [{ key: "kind", label: "Group by kind", value: (e) => kindLabel(e.row.kind) }, { key: "state", label: "Group by state", value: (e) => (e.row.enabled ? "On" : "Off") }, ...(showInstance ? [g.instanceGroup] : [])],
    initial: { sort: { key: "name", dir: "asc" } },
    url: true,
  });

  return (
    <>
      <PageHeader
        title="Proxy profiles"
        description="When Cloudflare or another proxy sits in front of npme, every request seems to come from that proxy. A profile tells npme which proxies to trust, so IP rules, networks and analytics see each visitor's real address."
        actions={addButton}
      />
      <ProxySuggestions />
      <InstanceBanners instances={instances} what="proxy profiles" />
      <QueryState
        query={profiles}
        empty={
          <EmptyState
            icon={<ShieldCheck />}
            title="No proxy profiles"
            description="Without a profile npme sees the address that connects to it. Add one if Cloudflare or another proxy forwards your visitors."
            action={addButton}
          />
        }
      >
        {() => (
          <>
          <DataTableToolbar table={table} label="Search proxy profiles" placeholder="Search name, header or address range" />
          {table.empty ? <NoMatch table={table} what="proxy profiles" /> : (
          <Table>
            <THead>
              <tr>
                <SortTH table={table} sortKey="name">Name</SortTH>
                {showInstance && <SortTH table={table} sortKey="instance">Instance</SortTH>}
                <SortTH table={table} sortKey="header" className="hidden md:table-cell">Header</SortTH>
                <SortTH table={table} sortKey="ranges">Trusted addresses</SortTH>
                <SortTH table={table} sortKey="used" className="hidden sm:table-cell">Applies to</SortTH>
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              </tr>
            </THead>
            <TBody>
              <DataTableRows
                table={table}
                colSpan={columns}
                row={(e) => {
                  const p = e.row;
                  const multi = e.rows.length > 1;
                  const n = p.cidrs?.length ?? 0;
                  const used = hosts.data ? e.rows.flatMap((r) => appliesTo(r, hosts.data)) : undefined;
                  // A grouped row: one Edit changes every identical copy.
                  const targets = multi && write ? editTargets(e.rows, readOnlyInstances) : [];
                  const readOnly = (multi && targets.length === 0) || readOnlyInstances.has(p._instance ?? "local");
                  return (
                    <TR key={multi ? `group:${e.key}` : rowKey(p)} className={cn("relative", !p.enabled && "text-muted")}>
                      <TD className="max-w-40 sm:max-w-64">
                        <InstanceProvider value={p._instance}>
                          <RowControls profile={p} readOnly={readOnly} part="name" onEdit={() => edit(targets.length > 0 ? targets : [p])} onDelete={() => setDeleting(p)} />
                        </InstanceProvider>
                        <span className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted">
                          {kindLabel(p.kind)}
                          {!p.enabled && (
                            <Badge tone="neutral" dot>
                              Off
                            </Badge>
                          )}
                        </span>
                      </TD>
                      {showInstance && (
                        <TD className="max-w-28 sm:max-w-40">
                          <InstancesCell entry={e} total={g.total} />
                        </TD>
                      )}
                      <TD className="hidden font-mono text-[12.5px] md:table-cell">{p.header}</TD>
                      <TD>
                        <span className="block text-[13px] tabular-nums">
                          {n} {n === 1 ? "range" : "ranges"}
                        </span>
                        {p.kind === "cloudflare" &&
                          (p.auto_update ? (
                            <span className="mt-1 inline-flex items-center gap-1 text-xs text-accent">
                              <RefreshCw className="size-3" aria-hidden />
                              Updated daily from Cloudflare
                            </span>
                          ) : (
                            <span className="mt-1 block text-xs text-muted">Not updated automatically</span>
                          ))}
                      </TD>
                      <TD className="hidden text-[13px] sm:table-cell">
                        {used === undefined ? (
                          <span className="text-xs text-muted">–</span>
                        ) : used.length === 0 ? (
                          <span className="text-xs text-muted">No host</span>
                        ) : (
                          `${used.length} ${used.length === 1 ? "host" : "hosts"}`
                        )}
                      </TD>
                      <TD className="w-10 pr-2 text-right">
                        {multi ? (
                          <CopiesMenu
                            label={p.name}
                            rows={write ? editTargets(e.rows, readOnlyInstances) : []}
                            onEdit={targets.length > 0 ? () => edit(targets) : undefined}
                            onEditOne={(r) => edit([r])}
                            perCopy={(r) => (
                              <DropdownMenuItem destructive onSelect={() => setDeleting(r)}>
                                <Trash2 aria-hidden />
                                Delete on {r._instanceName}…
                              </DropdownMenuItem>
                            )}
                          />
                        ) : (
                          <InstanceProvider value={p._instance}>
                            <RowControls profile={p} readOnly={readOnly} part="menu" onEdit={() => edit([p])} onDelete={() => setDeleting(p)} />
                          </InstanceProvider>
                        )}
                      </TD>
                    </TR>
                  );
                }}
              />
            </TBody>
          </Table>
          )}
          </>
        )}
      </QueryState>
      {!write && profiles.isSuccess && profiles.data.length > 0 && (
        <p className="mt-3 text-[13px] text-muted">Only administrators (settings:write) can add or change proxy profiles.</p>
      )}

      <InstanceProvider value={editing === null || editing === "new" ? null : editing._instance}>
        <CopiesProvider value={editing === "new" ? [] : copies}>
          <ProxyProfileDialog open={editing === "new" || opened !== undefined} onOpenChange={(o) => !o && setEditing(null)} profile={opened} />
        </CopiesProvider>
      </InstanceProvider>
      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(o) => {
          if (!o) {
            setDeleting(null);
            del.reset();
          }
        }}
        title={`Delete proxy profile "${deleting?.name ?? ""}"${showInstance && deleting ? ` on ${deleting._instanceName}` : ""}?`}
        description={
          picked.length > 0
            ? `${picked.map((h) => h.name).join(", ")} chose this profile. Remove it from these hosts first.`
            : "Hosts that relied on it see the proxy's address instead of the visitor's. This cannot be undone."
        }
        confirmLabel="Delete profile"
        destructive
        pending={del.isPending}
        problem={del.error ? toProblem(del.error) : null}
        onConfirm={async () => {
          if (!deleting) return;
          await del.mutateAsync(deleting.id);
          toast({ title: "Proxy profile deleted", description: deleting.name });
        }}
      />
    </>
  );
}
