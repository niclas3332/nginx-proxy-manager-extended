import { KeyRound, MoreHorizontal, Pencil, Trash2 } from "lucide-react";
import { UsedByHosts } from "../hosts/HostDialog";
import { useState } from "react";
import { Link, useNavigate } from "react-router";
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
import { InstanceProvider, instancePath, useInstancePath } from "../fleet/instance";
import { useReadOnlyInstances } from "../fleet/listUtil";
import { instanceNames, instancesLabel } from "../fleet/fleetGroup";
import { InstancesCell, useFleetGrouping } from "../fleet/FleetGrouping";
import { CopiesMenu, editTargets } from "../fleet/copies";
import { rowKey, useFleetInstances, useMergedList, useSelection, type Tagged } from "../fleet/lists";
import { NewOnInstanceButton } from "../fleet/RunsOn";
import { SharedBadge } from "../fleet/ShareCard";
import { hostsQuery, type Host } from "../hosts/api";
import { accessListsQuery, useDeleteAccessList, type AccessList } from "./api";

type Row = Tagged<AccessList>;

const count = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** What the list asks of a visitor, in one line. */
function summary(a: AccessList): string {
  const users = a.users?.length ?? 0;
  const rules = a.rules?.length ?? 0;
  if (users > 0 && rules > 0) return a.satisfy === "any" ? "Login or allowed address" : "Login and allowed address";
  if (users > 0) return "Login required";
  if (rules > 0) return "IP rules only";
  return "Empty: lets everyone in";
}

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

/** Open / delete menu of a row; reads the rights of the row's instance (it sits inside its InstanceProvider). */
function RowMenu({ list, readOnly, onDelete }: { list: AccessList; readOnly: boolean; onDelete: () => void }) {
  const can = useCan();
  const navigate = useNavigate();
  const path = useInstancePath();
  const write = !readOnly && !list.fleet_managed && can("hosts:write");
  const remove = !readOnly && !list.fleet_managed && can("hosts:delete");
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon" className="relative z-10 size-8" aria-label={`Actions for ${list.name}`}>
          <MoreHorizontal aria-hidden />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuItem onSelect={() => navigate(path(`/access-lists/${list.id}`))}>
          <Pencil aria-hidden />
          {write ? "Edit" : "Open"}
        </DropdownMenuItem>
        {remove && (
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

/** Same list on several instances (shared by the fleet): same name, logins and rules. */
const listKey = (a: AccessList) =>
  `${a.name}|${a.satisfy}|${a.pass_auth}|${(a.users ?? []).map((u) => u.username).sort().join(",")}|${(a.rules ?? []).map((r) => `${r.action}:${r.cidr}`).join(",")}`;

export function AccessListsPage() {
  const can = useCan();
  const navigate = useNavigate();
  const fleet = useFleetInstances();
  const selection = useSelection();
  const { query: lists, instances } = useMergedList({
    op: "list-access-lists",
    local: accessListsQuery,
    pick: (b) => (b as { access_lists?: AccessList[] | null }).access_lists ?? [],
  });
  const { query: hosts } = useMergedList({
    op: "list-hosts",
    local: hostsQuery,
    pick: (b) => (b as { hosts?: Host[] | null }).hosts ?? [],
  });
  const readOnlyInstances = useReadOnlyInstances(instances);
  const showInstance = fleet.isController && selection.value === "all";
  // The dialog sits outside the row providers, so it gets the instance of the list it deletes.
  const [deleting, setDeleting] = useState<Row | null>(null);
  const del = useDeleteAccessList(deleting ? deleting._instance : null);
  const usersOf = (a: Row) => hosts.data?.filter((h) => h._instance === a._instance && h.access_list_id === a.id);
  const deletingUsers = deleting ? usersOf(deleting) : undefined;
  const columns = 4 + (showInstance ? 1 : 0) + 1;
  const g = useFleetGrouping(lists.data, listKey, instances);
  const table = useDataTable(g.entries, {
    search: (e) => [e.row.name, (e.row.users ?? []).map((u) => u.username), (e.row.rules ?? []).map((r) => r.cidr), (usersOf(e.row) ?? []).map((h) => h.name), instanceNames(e)],
    filters: [
      { key: "kind", label: "Checks", value: (e) => [...((e.row.users?.length ?? 0) > 0 ? ["logins"] : []), ...((e.row.rules?.length ?? 0) > 0 ? ["rules"] : [])], options: [{ value: "logins", label: "Logins" }, { value: "rules", label: "IP rules" }], kind: "chips" },
      { key: "use", label: "Use", value: (e) => (hosts.data ? ((usersOf(e.row)?.length ?? 0) > 0 ? "used" : "unused") : null), options: [{ value: "used", label: "Used by a host" }, { value: "unused", label: "Not used" }] },
      ...(showInstance ? [g.instanceFilter] : []),
    ],
    sorts: {
      name: (e) => e.row.name,
      instance: (e) => (e.all ? "" : instancesLabel(e, g.total)),
      logins: { value: (e) => e.row.users?.length ?? 0, desc: true },
      rules: { value: (e) => e.row.rules?.length ?? 0, desc: true },
      used: { value: (e) => usersOf(e.row)?.length ?? null, desc: true },
    },
    groups: showInstance ? [g.instanceGroup] : [],
    initial: { sort: { key: "name", dir: "asc" } },
    url: true,
  });

  const addButton = can("hosts:write") && <NewOnInstanceButton to="/access-lists/new" label="Add access list" />;

  return (
    <>
      <PageHeader
        title="Access lists"
        description="Protect hosts with a username and password, or let in only certain IP addresses. Pick a list on any host."
        actions={addButton}
      />
      <InstanceBanners instances={instances} what="access lists" />
      <QueryState
        query={lists}
        empty={
          <EmptyState
            icon={<KeyRound />}
            title="No access lists yet"
            description="An access list asks visitors to log in or checks their address before nginx lets them through."
            action={addButton}
          />
        }
      >
        {() => (
          <>
          <DataTableToolbar table={table} label="Search access lists" placeholder="Search name, login, rule or host" />
          {table.empty ? <NoMatch table={table} what="access lists" /> : (
          <Table>
            <THead>
              <tr>
                <SortTH table={table} sortKey="name">Name</SortTH>
                {showInstance && <SortTH table={table} sortKey="instance">Instance</SortTH>}
                <SortTH table={table} sortKey="logins" className="hidden sm:table-cell">Logins</SortTH>
                <SortTH table={table} sortKey="rules" className="hidden sm:table-cell">IP rules</SortTH>
                <SortTH table={table} sortKey="used">Used by</SortTH>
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
                  const a = e.row;
                  const multi = e.rows.length > 1;
                  const users = a.users?.length ?? 0;
                  const rules = a.rules?.length ?? 0;
                  // A grouped row: one Edit opens the original (shared copies follow) or the first copy, and a save
                  // changes every identical copy.
                  const targets = multi && can("hosts:write") ? editTargets(e.rows, readOnlyInstances) : [];
                  const open = targets[0] ?? a;
                  const state = targets.length > 1 ? { copies: targets.slice(1).map((r) => ({ ref: r._instance, id: r.id, name: r._instanceName })) } : undefined;
                  return (
                    <TR key={multi ? `group:${e.key}` : rowKey(a)} className="relative">
                      <TD className="max-w-40 sm:max-w-64">
                        <Link
                          to={instancePath(open._instance, `/access-lists/${open.id}`)}
                          state={state}
                          className="block truncate font-medium text-ink after:absolute after:inset-0 hover:underline"
                        >
                          {a.name}
                        </Link>
                        {a.fleet_managed && (
                          <InstanceProvider value={a._instance}>
                            <SharedBadge className="mt-1" />
                          </InstanceProvider>
                        )}
                        <span className="mt-1 block text-xs text-muted">
                          {summary(a)}
                          <span className="sm:hidden">
                            {" "}
                            ({count(users, "login", "logins")}, {count(rules, "rule", "rules")})
                          </span>
                        </span>
                      </TD>
                      {showInstance && (
                        <TD className="max-w-28 sm:max-w-40">
                          <InstancesCell entry={e} total={g.total} href={(ref) => instancePath(ref, `/access-lists/${e.rows.find((r) => r._instance === ref)?.id ?? a.id}`)} />
                        </TD>
                      )}
                      <TD className="hidden text-[13px] tabular-nums sm:table-cell">{users || <span className="text-muted">–</span>}</TD>
                      <TD className="hidden text-[13px] tabular-nums sm:table-cell">{rules || <span className="text-muted">–</span>}</TD>
                      <TD className="max-w-40 sm:max-w-72">
                        <UsedBy hosts={multi ? e.rows.flatMap((r) => usersOf(r) ?? []) : usersOf(a)} />
                      </TD>
                      <TD className="w-10 pr-2 text-right">
                        {multi ? (
                          <CopiesMenu
                            label={a.name}
                            rows={can("hosts:write") ? editTargets(e.rows, readOnlyInstances) : []}
                            onEdit={targets.length > 0 ? () => navigate(instancePath(open._instance, `/access-lists/${open.id}`), { state }) : undefined}
                            onEditOne={(r) => navigate(instancePath(r._instance, `/access-lists/${r.id}`))}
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
                          <InstanceProvider value={a._instance}>
                            <RowMenu list={a} readOnly={readOnlyInstances.has(a._instance ?? "local")} onDelete={() => setDeleting(a)} />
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
      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(o) => {
          if (!o) {
            setDeleting(null);
            del.reset();
          }
        }}
        title={`Delete access list "${deleting?.name ?? ""}"${showInstance && deleting ? ` on ${deleting._instanceName}` : ""}?`}
        description={
          deletingUsers && deletingUsers.length > 0
            ? "Hosts still use this list. Its logins are deleted too. This cannot be undone."
            : "No host uses this list. Its logins are deleted too. This cannot be undone."
        }
        confirmLabel="Delete access list"
        destructive
        pending={del.isPending}
        problem={del.error ? toProblem(del.error) : null}
        onConfirm={async () => {
          if (!deleting) return;
          await del.mutateAsync(deleting.id);
          toast({ title: "Access list deleted", description: deleting.name });
        }}
      >
        {deleting && deletingUsers && (
          <UsedByHosts instance={deleting._instance} hosts={deletingUsers} text="Pick another list (or none) on these hosts first:" />
        )}
      </ConfirmDialog>
    </>
  );
}
