import { MoreHorizontal, Network as NetworkIcon, Pencil, Plus, Trash2 } from "lucide-react";
import { UsedByHosts } from "../hosts/HostDialog";
import { useState, type ReactNode } from "react";
import { Link } from "react-router";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "../../components/ui/dropdown-menu";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, instancePath } from "../fleet/instance";
import { useReadOnlyInstances } from "../fleet/listUtil";
import { instanceNames, instancesLabel } from "../fleet/fleetGroup";
import { InstancesCell, useFleetGrouping } from "../fleet/FleetGrouping";
import { copiesOf, CopiesMenu, CopiesProvider, editTargets, type Copy } from "../fleet/copies";
import { rowKey, useFleetInstances, useMergedList, useSelection, type Tagged } from "../fleet/lists";
import { hostsQuery, type Host } from "../hosts/api";
import { networksQuery, useDeleteNetwork, type Network } from "./api";
import { NetworkDialog } from "./NetworkDialog";

/** How the pieces fit together, for people who never wrote a CIDR. */
function HowItWorks() {
  return (
    <dl className="mb-6 grid gap-x-6 gap-y-3 rounded-xl border border-line bg-surface px-5 py-4 text-[13px] sm:grid-cols-3">
      <div>
        <dt className="font-medium text-ink">Named network</dt>
        <dd className="mt-0.5 text-muted">A saved list of addresses with a name, like “Office”. Change it here once and every host that uses it follows.</dd>
      </div>
      <div>
        <dt className="font-medium text-ink">Address range (CIDR)</dt>
        <dd className="mt-0.5 text-muted">
          An address with a size: <span className="font-mono">192.0.2.0/24</span> is the 256 addresses 192.0.2.0 to 192.0.2.255,{" "}
          <span className="font-mono">/32</span> is one address.
        </dd>
      </div>
      <div>
        <dt className="font-medium text-ink">Everyone else</dt>
        <dd className="mt-0.5 text-muted">
          A host set to “Custom” in <span className="font-medium text-ink">Who may reach this host?</span> lets in only the networks you tick. Others get the
          host’s answer: 403, 404 or a closed connection.
        </dd>
      </div>
    </dl>
  );
}

/** Links to the hosts that use an object; "Not used" when none. */
function UsedBy({ hosts }: { hosts: Tagged<Host>[] | undefined }) {
  if (!hosts) return <span className="text-xs text-muted">–</span>;
  if (hosts.length === 0) return <span className="text-xs text-muted">Not used</span>;
  return (
    <span className="flex flex-wrap gap-x-2 gap-y-0.5">
      {hosts.map((h) => (
        <Link key={rowKey(h)} to={instancePath(h._instance, `/hosts/${h.id}`)} className="relative z-10 text-[13px] text-accent underline-offset-2 hover:underline">
          {h.name}
        </Link>
      ))}
    </span>
  );
}

function CIDRList({ cidrs }: { cidrs: string[] }) {
  const shown = cidrs.slice(0, 3);
  return (
    <span className="flex flex-wrap gap-1">
      {shown.map((c) => (
        <span key={c} className="rounded bg-raised px-1.5 py-0.5 font-mono text-[12px]">
          {c}
        </span>
      ))}
      {cidrs.length > shown.length && <span className="self-center text-xs text-muted">+{cidrs.length - shown.length} more</span>}
      {cidrs.length === 0 && <span className="text-xs text-muted">No addresses</span>}
    </span>
  );
}

type Row = Tagged<Network>;

/** Name button and menu of a row; they read the rights of the row's instance (inside its InstanceProvider). */
function RowControls({
  network,
  readOnly,
  part,
  onEdit,
  onDelete,
}: {
  network: Network;
  readOnly: boolean;
  part: "name" | "menu";
  onEdit: () => void;
  onDelete: () => void;
}) {
  const can = useCan();
  const write = !readOnly && can("hosts:write");
  const remove = !readOnly && can("hosts:delete");
  if (part === "name") {
    // Opens the dialog; read-only without hosts:write, so every address range stays visible.
    return (
      <button type="button" onClick={onEdit} className="block max-w-full truncate text-left font-medium after:absolute after:inset-0 hover:underline">
        {network.name}
      </button>
    );
  }
  if (!write && !remove) return null;
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon" className="relative z-10 size-8" aria-label={`Actions for ${network.name}`}>
          <MoreHorizontal aria-hidden />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        {write && (
          <DropdownMenuItem onSelect={onEdit}>
            <Pencil aria-hidden />
            Edit
          </DropdownMenuItem>
        )}
        {remove && (
          <>
            {write && <DropdownMenuSeparator />}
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

/** Whether the dialog of an opened network is read-only (no hosts:write on its instance, or the instance is read-only). */
function DialogGate({ readOnlyInstance, children }: { readOnlyInstance: boolean; children: (readOnly: boolean) => ReactNode }) {
  const can = useCan();
  return <>{children(readOnlyInstance || !can("hosts:write"))}</>;
}

export function NetworksPage() {
  const can = useCan();
  const fleet = useFleetInstances();
  const selection = useSelection();
  const { query: networks, instances } = useMergedList({
    op: "list-networks",
    local: networksQuery,
    pick: (b) => (b as { networks?: Network[] | null }).networks ?? [],
  });
  const { query: hosts } = useMergedList({
    op: "list-hosts",
    local: hostsQuery,
    pick: (b) => (b as { hosts?: Host[] | null }).hosts ?? [],
  });
  const readOnlyInstances = useReadOnlyInstances(instances);
  const showInstance = fleet.isController && selection.value === "all";
  // Key of the opened network ("new" = create); the dialog gets the latest copy from the list. The dialogs sit outside the row providers.
  const [editing, setEditing] = useState<Row | "new" | null>(null);
  // The other identical copies an edit also saves (one "Edit" of a grouped row).
  const [copies, setCopies] = useState<Copy[]>([]);
  const edit = (rows: Row[]) => {
    setEditing(rows[0]);
    setCopies(copiesOf(rows.slice(1)));
  };
  const [deleting, setDeleting] = useState<Row | null>(null);
  const del = useDeleteNetwork(deleting ? deleting._instance : null);
  const write = can("hosts:write");
  const usersOf = (n: Row) => hosts.data?.filter((h) => h._instance === n._instance && h.network.network_ids?.includes(n.id));

  const addButton = write && (
    <Button
      onClick={() => {
        setCopies([]);
        setEditing("new");
      }}
    >
      <Plus aria-hidden />
      Add network
    </Button>
  );
  const deletingUsers = deleting ? usersOf(deleting) : undefined;
  // Latest copy of the opened network; undefined once it is deleted elsewhere (the dialog closes).
  const opened = editing && editing !== "new" ? networks.data?.find((n) => rowKey(n) === rowKey(editing)) : undefined;
  const columns = 3 + (showInstance ? 1 : 0) + 1;
  const g = useFleetGrouping(networks.data, (n) => `${n.name}|${[...(n.cidrs ?? [])].sort().join(",")}`, instances);
  const table = useDataTable(g.entries, {
    search: (e) => [e.row.name, e.row.cidrs ?? [], (usersOf(e.row) ?? []).map((h) => h.name), instanceNames(e)],
    filters: [
      { key: "use", label: "Use", value: (e) => (hosts.data ? ((usersOf(e.row)?.length ?? 0) > 0 ? "used" : "unused") : null), options: [{ value: "used", label: "Used by a host" }, { value: "unused", label: "Not used" }] },
      { key: "family", label: "Addresses", value: (e) => [...new Set((e.row.cidrs ?? []).map((x) => (x.includes(":") ? "ipv6" : "ipv4")))], options: [{ value: "ipv4", label: "IPv4" }, { value: "ipv6", label: "IPv6" }], kind: "chips" },
      ...(showInstance ? [g.instanceFilter] : []),
    ],
    sorts: {
      name: (e) => e.row.name,
      instance: (e) => (e.all ? "" : instancesLabel(e, g.total)),
      ranges: { value: (e) => e.row.cidrs?.length ?? 0, desc: true },
      used: { value: (e) => usersOf(e.row)?.length ?? null, desc: true },
    },
    groups: showInstance ? [g.instanceGroup] : [],
    initial: { sort: { key: "name", dir: "asc" } },
    url: true,
  });

  return (
    <>
      <PageHeader
        title="Networks"
        description="Saved address ranges you can allow on hosts, so only devices from these places reach them."
        actions={addButton}
      />
      <HowItWorks />
      <InstanceBanners instances={instances} what="networks" />
      <QueryState
        query={networks}
        empty={
          <EmptyState
            icon={<NetworkIcon />}
            title="No networks yet"
            description="Add your office or home network once, then allow it on any host with one tick."
            action={addButton}
          />
        }
      >
        {() => (
          <>
          <DataTableToolbar table={table} label="Search networks" placeholder="Search name, address range or host" />
          {table.empty ? <NoMatch table={table} what="networks" /> : (
          <Table>
            <THead>
              <tr>
                <SortTH table={table} sortKey="name">Name</SortTH>
                {showInstance && <SortTH table={table} sortKey="instance">Instance</SortTH>}
                <SortTH table={table} sortKey="ranges">Address ranges</SortTH>
                <SortTH table={table} sortKey="used" className="hidden sm:table-cell">Used by</SortTH>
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
                  const n = e.row;
                  const multi = e.rows.length > 1;
                  const readOnly = multi || readOnlyInstances.has(n._instance ?? "local");
                  const users = multi ? e.rows.flatMap((r) => usersOf(r) ?? []) : usersOf(n);
                  // A grouped row: one Edit changes every identical copy.
                  const targets = multi && write ? editTargets(e.rows, readOnlyInstances) : [];
                  return (
                    <TR key={multi ? `group:${e.key}` : rowKey(n)} className="relative">
                      <TD className="max-w-40 sm:max-w-56">
                        <InstanceProvider value={n._instance}>
                          <RowControls network={n} readOnly={readOnly} part="name" onEdit={() => edit(targets.length > 0 ? targets : [n])} onDelete={() => setDeleting(n)} />
                        </InstanceProvider>
                        <span className="mt-1 block text-xs text-muted sm:hidden">
                          {users ? (users.length === 0 ? "Not used" : `Used by ${users.length} ${users.length === 1 ? "host" : "hosts"}`) : null}
                        </span>
                      </TD>
                      {showInstance && (
                        <TD className="max-w-28 sm:max-w-40">
                          <InstancesCell entry={e} total={g.total} />
                        </TD>
                      )}
                      <TD>
                        <CIDRList cidrs={n.cidrs ?? []} />
                      </TD>
                      <TD className="hidden sm:table-cell">
                        <UsedBy hosts={users} />
                      </TD>
                      <TD className="w-10 pr-2 text-right">
                        {multi ? (
                          <CopiesMenu
                            label={n.name}
                            rows={editTargets(e.rows, readOnlyInstances)}
                            onEdit={targets.length > 0 ? () => edit(targets) : undefined}
                            onEditOne={write ? (r) => edit([r]) : undefined}
                            perCopy={(r) =>
                              can("hosts:delete") && (
                                <DropdownMenuItem destructive onSelect={() => setDeleting(r)}>
                                  <Trash2 aria-hidden />
                                  Delete on {r._instanceName}…
                                </DropdownMenuItem>
                              )
                            }
                          />
                        ) : (
                          <InstanceProvider value={n._instance}>
                            <RowControls network={n} readOnly={readOnly} part="menu" onEdit={() => edit([n])} onDelete={() => setDeleting(n)} />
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

      <InstanceProvider value={editing === null || editing === "new" ? null : editing._instance}>
        <DialogGate readOnlyInstance={opened ? readOnlyInstances.has(opened._instance ?? "local") : false}>
          {(readOnly) => (
            <CopiesProvider value={editing === "new" ? [] : copies}>
            <NetworkDialog
              open={editing === "new" || opened !== undefined}
              onOpenChange={(o) => !o && setEditing(null)}
              network={opened}
              readOnly={editing === "new" ? false : readOnly}
            />
            </CopiesProvider>
          )}
        </DialogGate>
      </InstanceProvider>
      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(o) => {
          if (!o) {
            setDeleting(null);
            del.reset();
          }
        }}
        title={`Delete network "${deleting?.name ?? ""}"${showInstance && deleting ? ` on ${deleting._instanceName}` : ""}?`}
        description={
          deletingUsers && deletingUsers.length > 0
            ? "Hosts still use this network. This cannot be undone."
            : "No host uses this network. This cannot be undone."
        }
        confirmLabel="Delete network"
        destructive
        pending={del.isPending}
        problem={del.error ? toProblem(del.error) : null}
        onConfirm={async () => {
          if (!deleting) return;
          await del.mutateAsync(deleting.id);
          toast({ title: "Network deleted", description: deleting.name });
        }}
      >
        {deleting && deletingUsers && <UsedByHosts instance={deleting._instance} hosts={deletingUsers} text="Remove it from these hosts first:" />}
      </ConfirmDialog>
    </>
  );
}
