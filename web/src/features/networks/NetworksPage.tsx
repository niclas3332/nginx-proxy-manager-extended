import { MoreHorizontal, Network as NetworkIcon, Pencil, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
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
import { useDeleteNetwork, useNetworks, type Network } from "./api";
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

export function NetworksPage() {
  const can = useCan();
  const networks = useNetworks();
  const hosts = useHosts();
  const del = useDeleteNetwork();
  // id of the opened network ("new" = create); the dialog gets the latest copy from the list.
  const [editing, setEditing] = useState<string | null>(null);
  const [deleting, setDeleting] = useState<Network | null>(null);
  const write = can("hosts:write");
  const remove = can("hosts:delete");
  const usersOf = (id: string) => hosts.data?.filter((h) => h.network.network_ids?.includes(id));

  const addButton = write && (
    <Button onClick={() => setEditing("new")}>
      <Plus aria-hidden />
      Add network
    </Button>
  );
  const deletingUsers = deleting ? usersOf(deleting.id) : undefined;
  // Latest copy of the opened network; undefined once it is deleted elsewhere (the dialog closes).
  const opened = editing && editing !== "new" ? networks.data?.find((n) => n.id === editing) : undefined;

  return (
    <>
      <PageHeader
        title="Networks"
        description="Saved address ranges you can allow on hosts, so only devices from these places reach them."
        actions={addButton}
      />
      <HowItWorks />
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
        {(list) => (
          <Table>
            <THead>
              <tr>
                <TH>Name</TH>
                <TH>Address ranges</TH>
                <TH className="hidden sm:table-cell">Used by</TH>
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              </tr>
            </THead>
            <TBody>
              {[...list]
                .sort((a, b) => a.name.localeCompare(b.name))
                .map((n) => (
                  <TR key={n.id} className="relative">
                    <TD className="max-w-40 sm:max-w-56">
                      {/* Opens the dialog; read-only without hosts:write, so every address range stays visible. */}
                      <button
                        type="button"
                        onClick={() => setEditing(n.id)}
                        className="block max-w-full truncate text-left font-medium after:absolute after:inset-0 hover:underline"
                      >
                        {n.name}
                      </button>
                      <span className="mt-1 block text-xs text-muted sm:hidden">
                        {(() => {
                          const u = usersOf(n.id);
                          return u ? (u.length === 0 ? "Not used" : `Used by ${u.length} ${u.length === 1 ? "host" : "hosts"}`) : null;
                        })()}
                      </span>
                    </TD>
                    <TD>
                      <CIDRList cidrs={n.cidrs ?? []} />
                    </TD>
                    <TD className="hidden sm:table-cell">
                      <UsedBy hosts={usersOf(n.id)} />
                    </TD>
                    <TD className="w-10 pr-2 text-right">
                      {(write || remove) && (
                        <DropdownMenu>
                          <DropdownMenuTrigger asChild>
                            <Button variant="ghost" size="icon" className="relative z-10 size-8" aria-label={`Actions for ${n.name}`}>
                              <MoreHorizontal aria-hidden />
                            </Button>
                          </DropdownMenuTrigger>
                          <DropdownMenuContent align="end">
                            {write && (
                              <DropdownMenuItem onSelect={() => setEditing(n.id)}>
                                <Pencil aria-hidden />
                                Edit
                              </DropdownMenuItem>
                            )}
                            {remove && (
                              <>
                                {write && <DropdownMenuSeparator />}
                                <DropdownMenuItem destructive onSelect={() => setDeleting(n)}>
                                  <Trash2 aria-hidden />
                                  Delete
                                </DropdownMenuItem>
                              </>
                            )}
                          </DropdownMenuContent>
                        </DropdownMenu>
                      )}
                    </TD>
                  </TR>
                ))}
            </TBody>
          </Table>
        )}
      </QueryState>

      <NetworkDialog
        open={editing === "new" || opened !== undefined}
        onOpenChange={(o) => !o && setEditing(null)}
        network={opened}
        readOnly={!write}
      />
      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(o) => {
          if (!o) {
            setDeleting(null);
            del.reset();
          }
        }}
        title={`Delete network "${deleting?.name ?? ""}"?`}
        description={
          deletingUsers && deletingUsers.length > 0
            ? `Used by ${deletingUsers.map((h) => h.name).join(", ")}. Remove it from these hosts first.`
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
      />
    </>
  );
}
