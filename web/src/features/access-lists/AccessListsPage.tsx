import { KeyRound, MoreHorizontal, Pencil, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate } from "react-router";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "../../components/ui/dropdown-menu";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { useHosts, type Host } from "../hosts/api";
import { useAccessLists, useDeleteAccessList, type AccessList } from "./api";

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

function UsedBy({ hosts }: { hosts: Host[] | undefined }) {
  if (!hosts) return <span className="text-xs text-muted">–</span>;
  if (hosts.length === 0) return <span className="text-xs text-muted">Not used</span>;
  return (
    <span className="flex flex-wrap gap-x-2 gap-y-0.5">
      {hosts.map((h) => (
        <Link key={h.id} to={`/hosts/${h.id}`} className="relative z-10 text-[13px] text-accent underline-offset-2 hover:underline">
          {h.name}
        </Link>
      ))}
    </span>
  );
}

export function AccessListsPage() {
  const can = useCan();
  const navigate = useNavigate();
  const lists = useAccessLists();
  const hosts = useHosts();
  const del = useDeleteAccessList();
  const [deleting, setDeleting] = useState<AccessList | null>(null);
  const write = can("hosts:write");
  const remove = can("hosts:delete");
  const usersOf = (id: string) => hosts.data?.filter((h) => h.access_list_id === id);
  const deletingUsers = deleting ? usersOf(deleting.id) : undefined;

  const addButton = write && (
    <Button asChild>
      <Link to="/access-lists/new">
        <Plus aria-hidden />
        Add access list
      </Link>
    </Button>
  );

  return (
    <>
      <PageHeader
        title="Access lists"
        description="Protect hosts with a username and password, or let in only certain IP addresses. Pick a list on any host."
        actions={addButton}
      />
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
        {(list) => (
          <Table>
            <THead>
              <tr>
                <TH>Name</TH>
                <TH className="hidden sm:table-cell">Logins</TH>
                <TH className="hidden sm:table-cell">IP rules</TH>
                <TH>Used by</TH>
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              </tr>
            </THead>
            <TBody>
              {[...list]
                .sort((a, b) => a.name.localeCompare(b.name))
                .map((a) => {
                  const users = a.users?.length ?? 0;
                  const rules = a.rules?.length ?? 0;
                  return (
                    <TR key={a.id} className="relative">
                      <TD className="max-w-40 sm:max-w-64">
                        <Link to={`/access-lists/${a.id}`} className="block truncate font-medium text-ink after:absolute after:inset-0 hover:underline">
                          {a.name}
                        </Link>
                        <span className="mt-1 block text-xs text-muted">
                          {summary(a)}
                          <span className="sm:hidden">
                            {" "}
                            ({count(users, "login", "logins")}, {count(rules, "rule", "rules")})
                          </span>
                        </span>
                      </TD>
                      <TD className="hidden text-[13px] tabular-nums sm:table-cell">{users || <span className="text-muted">–</span>}</TD>
                      <TD className="hidden text-[13px] tabular-nums sm:table-cell">{rules || <span className="text-muted">–</span>}</TD>
                      <TD className="max-w-40 sm:max-w-72">
                        <UsedBy hosts={usersOf(a.id)} />
                      </TD>
                      <TD className="w-10 pr-2 text-right">
                        <DropdownMenu>
                          <DropdownMenuTrigger asChild>
                            <Button variant="ghost" size="icon" className="relative z-10 size-8" aria-label={`Actions for ${a.name}`}>
                              <MoreHorizontal aria-hidden />
                            </Button>
                          </DropdownMenuTrigger>
                          <DropdownMenuContent align="end">
                            <DropdownMenuItem onSelect={() => navigate(`/access-lists/${a.id}`)}>
                              <Pencil aria-hidden />
                              {write ? "Edit" : "Open"}
                            </DropdownMenuItem>
                            {remove && (
                              <>
                                <DropdownMenuSeparator />
                                <DropdownMenuItem destructive onSelect={() => setDeleting(a)}>
                                  <Trash2 aria-hidden />
                                  Delete
                                </DropdownMenuItem>
                              </>
                            )}
                          </DropdownMenuContent>
                        </DropdownMenu>
                      </TD>
                    </TR>
                  );
                })}
            </TBody>
          </Table>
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
        title={`Delete access list "${deleting?.name ?? ""}"?`}
        description={
          deletingUsers && deletingUsers.length > 0
            ? `Used by ${deletingUsers.map((h) => h.name).join(", ")}. Pick another list (or none) on these hosts first.`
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
      />
    </>
  );
}
