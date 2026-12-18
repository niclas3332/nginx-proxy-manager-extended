import { MoreHorizontal, Pencil, Plus, RefreshCw, ShieldCheck, Trash2 } from "lucide-react";
import { useState } from "react";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "../../components/ui/dropdown-menu";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { cn } from "../../lib/cn";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { useHosts, type Host } from "../hosts/api";
import { useDeleteProxyProfile, useProxyProfiles, type ProxyProfile } from "./api";
import { kindLabel, ProxyProfileDialog } from "./ProxyProfileDialog";
import { ProxySuggestions } from "./ProxySuggestions";

/**
 * HTTP hosts (every kind but stream) the profile applies to: hosts that picked it, and (while enabled) hosts on
 * "All enabled profiles" (proxy_profile_ids null).
 */
function appliesTo(p: ProxyProfile, hosts: Host[]): Host[] {
  return hosts.filter((h) => h.kind !== "stream" && (h.proxy_profile_ids ? h.proxy_profile_ids.includes(p.id) : p.enabled === true));
}

export function ProxyProfilesPage() {
  const can = useCan();
  const profiles = useProxyProfiles();
  const hosts = useHosts();
  const del = useDeleteProxyProfile();
  // id of the opened profile ("new" = create); the dialog gets the latest copy from the list.
  const [editing, setEditing] = useState<string | null>(null);
  const [deleting, setDeleting] = useState<ProxyProfile | null>(null);
  // Profiles decide which client addresses nginx trusts: only administrators change them.
  const write = can("settings:write", "*");

  const addButton = write && (
    <Button onClick={() => setEditing("new")}>
      <Plus aria-hidden />
      Add profile
    </Button>
  );
  // Latest copy of the opened profile; undefined once it is deleted elsewhere (the dialog closes).
  const opened = editing && editing !== "new" ? profiles.data?.find((p) => p.id === editing) : undefined;
  const picked = deleting ? (hosts.data ?? []).filter((h) => h.proxy_profile_ids?.includes(deleting.id)) : [];

  return (
    <>
      <PageHeader
        title="Proxy profiles"
        description="When Cloudflare or another proxy sits in front of npme, every request seems to come from that proxy. A profile tells npme which proxies to trust, so IP rules, networks and analytics see each visitor's real address."
        actions={addButton}
      />
      <ProxySuggestions />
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
        {(list) => (
          <Table>
            <THead>
              <tr>
                <TH>Name</TH>
                <TH className="hidden md:table-cell">Header</TH>
                <TH>Trusted addresses</TH>
                <TH className="hidden sm:table-cell">Applies to</TH>
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              </tr>
            </THead>
            <TBody>
              {[...list]
                .sort((a, b) => a.name.localeCompare(b.name))
                .map((p) => {
                  const n = p.cidrs?.length ?? 0;
                  const used = hosts.data ? appliesTo(p, hosts.data) : undefined;
                  return (
                    <TR key={p.id} className={cn("relative", !p.enabled && "text-muted")}>
                      <TD className="max-w-40 sm:max-w-64">
                        {write ? (
                          <button
                            type="button"
                            onClick={() => setEditing(p.id)}
                            className="block max-w-full truncate text-left font-medium after:absolute after:inset-0 hover:underline"
                          >
                            {p.name}
                          </button>
                        ) : (
                          <span className="block truncate font-medium">{p.name}</span>
                        )}
                        <span className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted">
                          {kindLabel(p.kind)}
                          {!p.enabled && (
                            <Badge tone="neutral" dot>
                              Off
                            </Badge>
                          )}
                        </span>
                      </TD>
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
                        {write && (
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button variant="ghost" size="icon" className="relative z-10 size-8" aria-label={`Actions for ${p.name}`}>
                                <MoreHorizontal aria-hidden />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end">
                              <DropdownMenuItem onSelect={() => setEditing(p.id)}>
                                <Pencil aria-hidden />
                                Edit
                              </DropdownMenuItem>
                              <DropdownMenuSeparator />
                              <DropdownMenuItem destructive onSelect={() => setDeleting(p)}>
                                <Trash2 aria-hidden />
                                Delete
                              </DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
                        )}
                      </TD>
                    </TR>
                  );
                })}
            </TBody>
          </Table>
        )}
      </QueryState>
      {!write && profiles.isSuccess && profiles.data.length > 0 && (
        <p className="mt-3 text-[13px] text-muted">Only administrators (settings:write) can add or change proxy profiles.</p>
      )}

      <ProxyProfileDialog
        open={editing === "new" || opened !== undefined}
        onOpenChange={(o) => !o && setEditing(null)}
        profile={opened}
      />
      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(o) => {
          if (!o) {
            setDeleting(null);
            del.reset();
          }
        }}
        title={`Delete proxy profile "${deleting?.name ?? ""}"?`}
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
