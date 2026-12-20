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
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider } from "../fleet/instance";
import { InstanceGroupSelect, InstanceRows, useGroupedByInstance, useReadOnlyInstances } from "../fleet/listUtil";
import { rowKey, selectionRef, useFleetInstances, useMergedList, useSelection, type Tagged } from "../fleet/lists";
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
  const grouped = useGroupedByInstance();
  const showInstance = fleet.isController && selection.value === "all";
  // Suggestions are about this instance's own traffic: hidden while another instance is selected.
  const showSuggestions = selectionRef(selection.value) !== undefined ? selectionRef(selection.value) === null : true;
  // Key of the opened profile ("new" = create); the dialog gets the latest copy from the list. The dialogs sit outside the row providers.
  const [editing, setEditing] = useState<Row | "new" | null>(null);
  const [deleting, setDeleting] = useState<Row | null>(null);
  const del = useDeleteProxyProfile(deleting ? deleting._instance : null);
  const write = can("settings:write", "*");

  const addButton = write && (
    <Button onClick={() => setEditing("new")}>
      <Plus aria-hidden />
      Add profile
    </Button>
  );
  // Latest copy of the opened profile; undefined once it is deleted elsewhere (the dialog closes).
  const opened = editing && editing !== "new" ? profiles.data?.find((p) => rowKey(p) === rowKey(editing)) : undefined;
  const picked = deleting ? (hosts.data ?? []).filter((h) => h._instance === deleting._instance && h.proxy_profile_ids?.includes(deleting.id)) : [];
  const columns = 4 + (showInstance ? 1 : 0) + 1;

  return (
    <>
      <PageHeader
        title="Proxy profiles"
        description="When Cloudflare or another proxy sits in front of npme, every request seems to come from that proxy. A profile tells npme which proxies to trust, so IP rules, networks and analytics see each visitor's real address."
        actions={addButton}
      />
      {showSuggestions && <ProxySuggestions />}
      <InstanceBanners instances={instances} what="proxy profiles" />
      {fleet.isController && (
        <div className="mb-4 flex justify-end">
          <InstanceGroupSelect />
        </div>
      )}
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
                {showInstance && <TH>Instance</TH>}
                <TH className="hidden md:table-cell">Header</TH>
                <TH>Trusted addresses</TH>
                <TH className="hidden sm:table-cell">Applies to</TH>
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              </tr>
            </THead>
            <TBody>
              <InstanceRows
                items={[...list].sort((a, b) => a.name.localeCompare(b.name) || a._instanceName.localeCompare(b._instanceName))}
                grouped={grouped}
                colSpan={columns}
                row={(p) => {
                  const n = p.cidrs?.length ?? 0;
                  const used = hosts.data ? appliesTo(p, hosts.data) : undefined;
                  const readOnly = readOnlyInstances.has(p._instance ?? "local");
                  return (
                    <TR key={rowKey(p)} className={cn("relative", !p.enabled && "text-muted")}>
                      <TD className="max-w-40 sm:max-w-64">
                        <InstanceProvider value={p._instance}>
                          <RowControls profile={p} readOnly={readOnly} part="name" onEdit={() => setEditing(p)} onDelete={() => setDeleting(p)} />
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
                          <span className="block truncate text-[13px]">{p._instanceName}</span>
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
                        <InstanceProvider value={p._instance}>
                          <RowControls profile={p} readOnly={readOnly} part="menu" onEdit={() => setEditing(p)} onDelete={() => setDeleting(p)} />
                        </InstanceProvider>
                      </TD>
                    </TR>
                  );
                }}
              />
            </TBody>
          </Table>
        )}
      </QueryState>
      {!write && profiles.isSuccess && profiles.data.length > 0 && (
        <p className="mt-3 text-[13px] text-muted">Only administrators (settings:write) can add or change proxy profiles.</p>
      )}

      <InstanceProvider value={editing === null || editing === "new" ? null : editing._instance}>
        <ProxyProfileDialog open={editing === "new" || opened !== undefined} onOpenChange={(o) => !o && setEditing(null)} profile={opened} />
      </InstanceProvider>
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
