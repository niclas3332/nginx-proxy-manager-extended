import { ChevronRight, KeyRound, Plus, ShieldAlert } from "lucide-react";
import { Fragment, useCallback, useMemo, useState } from "react";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { Skeleton } from "../../components/ui/skeleton";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { cn } from "../../lib/cn";
import { formatDateTime, formatRelative } from "../../lib/format";
import type { Grant } from "../../lib/grants";
import { toProblem } from "../../lib/problem";
import { useCan, useMe } from "../auth/useMe";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, useInstance, type InstanceRef } from "../fleet/instance";
import { useReadOnlyInstances } from "../fleet/listUtil";
import { InstancesCell, PerInstanceToggle, useFleetGrouping, type FleetEntry } from "../fleet/FleetGrouping";
import { instanceNames } from "../fleet/fleetGroup";
import { InstanceChooserButton, useInstanceSkip } from "../fleet/InstanceChooser";
import { selectionRef, useFleetInstances, useLiveFleet, useMergedList, useSelection, withData, type Tagged } from "../fleet/lists";
import { appsQuery, type App } from "../apps/api";
import { hostsQuery, type Host } from "../hosts/api";
import { sitesQuery, type Site } from "../sites/api";
import { hostScopes, invalidateTokens, tokensLiveKey, useRevokeToken, useTokens, useTokenScopes, type CreatedToken, type ScopeInfo, type Token } from "./api";
import { CreateTokenDialog } from "./CreateTokenDialog";
import { TokenCreatedDialog } from "./TokenCreatedDialog";

const week = 7 * 24 * 3600 * 1000;

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** "Full admin", "3 scopes on all hosts", "2 scopes on 1 host" — what a token may do, in one line. */
function grantSummary(grants: Grant[], allScopes: ScopeInfo[] | undefined): string {
  const scopes = new Set(grants.map((g) => g.scope));
  const everywhere = grants.every((g) => g.kind === "*");
  if (everywhere && allScopes && allScopes.every((s) => scopes.has(s.scope))) return "Full admin";
  const n = plural(scopes.size, "scope");
  if (everywhere) return `${n} on all ${[...scopes].every((s) => hostScopes.has(s)) ? "hosts" : "resources"}`;
  const limited = grants.filter((g) => g.kind !== "*");
  const kinds = new Set(limited.map((g) => g.kind));
  const ids = new Set(limited.map((g) => `${g.kind}/${g.id}`));
  const where = kinds.size === 1 ? plural(ids.size, [...kinds][0]) : plural(ids.size, "resource");
  return grants.some((g) => g.kind === "*") ? `${n}, some only on ${where}` : `${n} on ${where}`;
}

function Expiry({ token, now }: { token: Token; now: number }) {
  if (!token.expires_at) return <span className="text-[13px] text-muted">Never</span>;
  const t = new Date(token.expires_at).getTime();
  return (
    <span className="block">
      <span className="flex flex-wrap items-center gap-1.5 text-[13px]">
        {formatRelative(t, now)}
        {t <= now ? (
          <Badge tone="danger" dot>
            Expired
          </Badge>
        ) : (
          t - now < week && (
            <Badge tone="warn" dot>
              Expires soon
            </Badge>
          )
        )}
      </span>
      <span className="block text-xs text-muted">{formatDateTime(t)}</span>
    </span>
  );
}

function LastUsed({ token, now }: { token: Token; now: number }) {
  if (!token.last_used_at) return <span className="text-[13px] text-muted">Never used</span>;
  return (
    <span className="block">
      <span className="block text-[13px]" title={formatDateTime(token.last_used_at)}>
        {formatRelative(token.last_used_at, now)}
      </span>
      {token.last_used_ip && <span className="block font-mono text-xs text-muted">{token.last_used_ip}</span>}
    </span>
  );
}

/** Display name of a host, site or app of one instance; undefined when unknown (or the list is not readable). */
type NameOf = (kind: string, id: string) => string | undefined;

/** Every grant of a token, grouped by where it applies (host names instead of IDs); sensitive scopes marked. */
function GrantList({ grants, scopes, nameOf }: { grants: Grant[]; scopes: ScopeInfo[] | undefined; nameOf: NameOf }) {
  const sensitive = new Set(scopes?.filter((s) => s.sensitive).map((s) => s.scope));
  const where = (g: Grant) => {
    if (g.kind === "*") return "All resources";
    if (g.kind === "host") {
      if (g.id === "*") return "All hosts";
      return `Host ${nameOf("host", g.id) ?? g.id}`;
    }
    if (g.id === "*") return `All ${g.kind}s`;
    return `${g.kind[0].toUpperCase()}${g.kind.slice(1)} ${nameOf(g.kind, g.id) ?? g.id.slice(0, 8)}`;
  };
  const groups = new Map<string, string[]>();
  for (const g of grants) groups.set(where(g), [...(groups.get(where(g)) ?? []), g.scope]);
  return (
    <dl className="space-y-2 text-[13px]">
      {[...groups].map(([label, list]) => (
        <div key={label} className="grid gap-1 sm:grid-cols-[10rem_1fr] sm:gap-3">
          <dt className="text-muted">{label}</dt>
          <dd className="flex flex-wrap gap-1.5">
            {list
              .sort((a, b) => Number(sensitive.has(a)) - Number(sensitive.has(b)) || a.localeCompare(b))
              .map((s) => (
                <Badge key={s} tone={sensitive.has(s) ? "warn" : "neutral"} className="font-mono">
                  {sensitive.has(s) && <ShieldAlert className="size-3" aria-hidden />}
                  {s}
                  {sensitive.has(s) && <span className="sr-only"> (sensitive)</span>}
                </Badge>
              ))}
          </dd>
        </div>
      ))}
    </dl>
  );
}

type Row = Tagged<Token>;

const scoped = (instance: InstanceRef, id: string) => `${instance ?? "local"}:${id}`;
const pickTokens = (b: unknown) => (b as { tokens?: Token[] | null }).tokens ?? [];

/** Names of the hosts, sites and apps of every listed instance, keyed by instance and ID. */
function useResourceNames(): (instance: InstanceRef) => NameOf {
  // The lists answer 403 without any read grant on them; the grant list then shows IDs.
  const grants = useMe().data?.grants;
  const has = (scope: string) => grants?.some((g) => g.scope === scope) ?? false;
  const { query: hosts } = useMergedList({ op: "list-hosts", local: hostsQuery, pick: (b) => (b as { hosts?: Host[] | null }).hosts ?? [], enabled: has("hosts:read") });
  const { query: sites } = useMergedList({ op: "list-sites", local: sitesQuery, pick: (b) => (b as { sites?: Site[] | null }).sites ?? [], enabled: has("sites:read") });
  const { query: apps } = useMergedList({ op: "list-apps", local: appsQuery, pick: (b) => (b as { apps?: App[] | null }).apps ?? [], enabled: has("apps:read") });
  const names = useMemo(() => {
    const m = new Map<string, string>();
    const add = (kind: string, list: Tagged<{ id: string; name: string }>[] | undefined) => {
      for (const x of list ?? []) m.set(`${kind}/${scoped(x._instance, x.id)}`, x.name);
    };
    add("host", hosts.data);
    add("site", sites.data);
    add("app", apps.data);
    return m;
  }, [hosts.data, sites.data, apps.data]);
  return useCallback((instance: InstanceRef) => (kind: string, id: string) => names.get(`${kind}/${scoped(instance, id)}`), [names]);
}

/**
 * What a grouped entry shows: the soonest expiry and the latest use over its tokens (the first token for the rest).
 * One token: itself.
 */
function summaryOf(e: FleetEntry<Token>): Row {
  if (e.rows.length === 1) return e.row;
  const exp = e.rows.filter((r) => r.expires_at).sort((a, b) => (a.expires_at ?? "").localeCompare(b.expires_at ?? ""))[0];
  const used = e.rows.filter((r) => r.last_used_at).sort((a, b) => (b.last_used_at ?? "").localeCompare(a.last_used_at ?? ""))[0];
  return {
    ...e.row,
    expires_at: exp?.expires_at ?? e.row.expires_at,
    last_used_at: used?.last_used_at ?? e.row.last_used_at,
    last_used_ip: used?.last_used_ip ?? e.row.last_used_ip,
  };
}

/** Revoke button of a row; it reads the rights of the row's instance (inside its InstanceProvider). */
function RevokeButton({ token, readOnly, onRevoke }: { token: Token; readOnly: boolean; onRevoke: () => void }) {
  const can = useCan();
  if (readOnly || !can("tokens:write")) return null;
  return (
    <Button variant="ghost" size="sm" onClick={onRevoke} aria-label={`Revoke ${token.name}`}>
      Revoke
    </Button>
  );
}

function TokensView() {
  const can = useCan();
  const fleet = useFleetInstances();
  const sel = useSelection();
  const ctx = useInstance();
  // All on a controller: the tokens of every instance in one list (live); else the tokens of the page's instance.
  const merged = fleet.isController && sel.value === "all";
  const one = useTokens(!merged);
  const all = useLiveFleet<Token>("list-tokens", {}, pickTokens, { key: tokensLiveKey, enabled: merged });
  const oneRows = useMemo(() => one.data?.map((t) => ({ ...t, _instance: ctx, _instanceName: "" })), [one.data, ctx]);
  const tokens = merged ? all.query : withData(one, oneRows);
  const readOnlyInstances = useReadOnlyInstances(merged ? all.instances : null);
  const scopes = useTokenScopes();
  const namesOf = useResourceNames();
  const revokeSkip = useInstanceSkip("tokens:write", readOnlyInstances);
  // Tokens are separate secrets; the same name, kind and rights on several instances (resource names, not IDs) are one row.
  const sameToken = (t: Row) => {
    const nameOf = namesOf(t._instance);
    const grants = (t.grants ?? []).map((g) => `${g.scope}@${g.kind}/${g.id === "*" ? "*" : (nameOf(g.kind, g.id) ?? g.id)}`).sort();
    return JSON.stringify([t.name, t.kind, t.oauth_client?.name ?? "", grants]);
  };
  const grouping = useFleetGrouping(tokens.data, sameToken, merged ? all.instances : null);
  const [creating, setCreating] = useState(false);
  // The new token with its plaintext; only while the "created" dialog is open.
  const [created, setCreated] = useState<CreatedToken | null>(null);
  // The token stays set after closing, so the dialog keeps its name during the close animation.
  const [revoking, setRevoking] = useState<Row | null>(null);
  const [revokeOpen, setRevokeOpen] = useState(false);
  const revoke = useRevokeToken(revoking ? revoking._instance : ctx);
  const [open, setOpen] = useState<string | null>(null);
  const write = can("tokens:write");
  const now = tokens.dataUpdatedAt;
  const columns = 5 + (merged ? 1 : 0);
  const table = useDataTable(grouping.entries, {
    search: (e) => [e.row.name, e.row.oauth_client?.name, ...(e.row.grants ?? []).map((g) => g.scope), ...instanceNames(e)],
    filters: [
      { key: "kind", label: "Kind", value: (e) => (e.row.kind === "oauth" ? "oauth" : "api"), labelOf: (v) => (v === "oauth" ? "OAuth grant" : "API token") },
      {
        key: "expiry",
        label: "Expiry",
        value: (e) => {
          const x = summaryOf(e).expires_at;
          if (!x) return "never";
          const t = new Date(x).getTime();
          return t <= now ? "expired" : t - now < week ? "soon" : "later";
        },
        options: [
          { value: "expired", label: "Expired" },
          { value: "soon", label: "Expires within a week" },
          { value: "later", label: "Expires later" },
          { value: "never", label: "Never expires" },
        ],
      },
      ...(merged ? [grouping.instanceFilter] : []),
    ],
    sorts: {
      name: (e) => e.row.name,
      created: { value: (e) => e.row.created_at, desc: true },
      expires: (e) => summaryOf(e).expires_at ?? "",
      used: { value: (e) => summaryOf(e).last_used_at ?? "", desc: true },
      ...(merged ? { instance: (e: FleetEntry<Token>) => (e.all ? "" : e.instances.map((i) => i.name).join(", ")) } : {}),
    },
    groups: merged ? [grouping.instanceGroup] : [],
    initial: { sort: { key: "created", dir: "desc" } },
  });

  const addButton = write && (
    <Button onClick={() => setCreating(true)}>
      <Plus aria-hidden />
      Create token
    </Button>
  );

  return (
    <>
      <PageHeader
        title="API tokens"
        description="Tokens let scripts, CI jobs and other programs use the npme API. Each token has only the scopes you give it, and you can revoke it at any time."
        actions={addButton}
      />
      {merged && <InstanceBanners instances={all.instances} what="tokens" />}
      <QueryState
        query={tokens}
        empty={
          <EmptyState
            icon={<KeyRound />}
            title="No API tokens yet"
            description="Create a token for each program that talks to npme, so you can see what it uses and revoke it on its own."
            action={addButton}
          />
        }
      >
        {() => (
          <>
          <DataTableToolbar table={table} label="Search tokens">
            {merged && <PerInstanceToggle grouping={grouping} />}
          </DataTableToolbar>
          {table.empty ? (
            <NoMatch table={table} what="tokens" />
          ) : (
          <Table>
            <THead>
              <tr>
                <SortTH table={table} sortKey="name">Name</SortTH>
                {merged && <SortTH table={table} sortKey="instance">Instance</SortTH>}
                <SortTH table={table} sortKey="created" className="hidden md:table-cell">Created</SortTH>
                <SortTH table={table} sortKey="expires" className="hidden sm:table-cell">Expires</SortTH>
                <SortTH table={table} sortKey="used" className="hidden lg:table-cell">Last used</SortTH>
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
                  const t = summaryOf(e);
                  const multi = e.rows.length > 1;
                  const grants = t.grants ?? [];
                  const key = e.key;
                  const expanded = open === key;
                  const sensitive = grants.some((g) => scopes.data?.some((s) => s.scope === g.scope && s.sensitive));
                  const domId = `grants-${key.replace(/[^a-zA-Z0-9_-]/g, "-")}`;
                  return (
                    <Fragment key={key}>
                      <TR className={cn(expanded && "bg-raised/40")}>
                        <TD className="max-w-56 sm:max-w-80">
                          <button
                            type="button"
                            onClick={() => setOpen(expanded ? null : key)}
                            aria-expanded={expanded}
                            aria-controls={domId}
                            className="flex max-w-full items-start gap-1.5 rounded text-left"
                          >
                            <ChevronRight className={cn("mt-0.5 size-4 shrink-0 text-muted transition-transform", expanded && "rotate-90")} aria-hidden />
                            <span className="min-w-0">
                              <span className="block truncate font-medium hover:underline">{t.name}</span>
                              {t.kind === "oauth" && (
                                <span className="flex flex-wrap items-center gap-1.5 text-xs text-muted">
                                  <Badge tone="accent" className="px-1.5 py-0">
                                    OAuth
                                  </Badge>
                                  {t.oauth_client?.name || "(no name)"}
                                  {t.oauth_redirect_uri ? (
                                    <span title="The redirect address approved for this grant">
                                      redirect <span className="font-mono break-all">{t.oauth_redirect_uri}</span>
                                    </span>
                                  ) : (
                                    t.oauth_client?.redirect_host && (
                                      <span title="First redirect address of the client; not necessarily the one this grant was approved for">
                                        client <span className="font-mono">{t.oauth_client.redirect_host}</span>
                                      </span>
                                    )
                                  )}
                                </span>
                              )}
                              <span className="flex flex-wrap items-center gap-1.5 text-xs text-muted">
                                {grantSummary(grants, scopes.data)}
                                {sensitive && (
                                  <Badge tone="warn" className="px-1.5 py-0">
                                    Sensitive
                                  </Badge>
                                )}
                              </span>
                            </span>
                          </button>
                          <span className="mt-1 ml-5.5 block text-xs text-muted sm:hidden">
                            {t.expires_at ? `Expires ${formatRelative(t.expires_at, now)}` : "Never expires"}
                          </span>
                        </TD>
                        {merged && (
                          <TD className="max-w-28 sm:max-w-44">
                            <InstancesCell entry={e} total={grouping.total} />
                          </TD>
                        )}
                        <TD className="hidden md:table-cell">
                          <span className="text-[13px]" title={formatDateTime(t.created_at)}>
                            {formatRelative(t.created_at, now)}
                          </span>
                        </TD>
                        <TD className="hidden sm:table-cell">
                          <Expiry token={t} now={now} />
                        </TD>
                        <TD className="hidden lg:table-cell">
                          <LastUsed token={t} now={now} />
                        </TD>
                        <TD className="w-10 pr-2 text-right">
                          {multi ? (
                            <InstanceChooserButton
                              label="Revoke"
                              ariaLabel={`Revoke ${t.name}`}
                              title={`Revoke token "${t.name}"`}
                              description='Programs using it on the picked instances get "unauthorized" from now on. This cannot be undone.'
                              actionLabel="Revoke"
                              destructive
                              targets={e.rows.map((r) => ({ ref: r._instance, name: r._instanceName, row: r, skip: revokeSkip(r._instance) }))}
                              run={async (r, client) => {
                                const res = await client.DELETE("/api/v1/tokens/{id}", { params: { path: { id: r.id } } });
                                if (res.error) throw res.error;
                              }}
                              onFinished={() => e.rows.forEach((r) => void invalidateTokens(r._instance))}
                            />
                          ) : (
                          <InstanceProvider value={t._instance}>
                            <RevokeButton
                              token={t}
                              readOnly={readOnlyInstances.has(t._instance ?? "local")}
                              onRevoke={() => {
                                setRevoking(t);
                                setRevokeOpen(true);
                              }}
                            />
                          </InstanceProvider>
                          )}
                        </TD>
                      </TR>
                      {expanded && (
                        <tr id={domId} className="bg-raised/40">
                          <td colSpan={columns} className="px-3 pt-1 pb-3 pl-9">
                            <dl className="mb-3 flex flex-wrap gap-x-6 gap-y-1 text-[13px] lg:hidden">
                              <div className="md:hidden">
                                <dt className="inline text-muted">Created </dt>
                                <dd className="inline">{formatDateTime(t.created_at)}</dd>
                              </div>
                              <div>
                                <dt className="inline text-muted">Last used </dt>
                                <dd className="inline">
                                  {t.last_used_at ? `${formatDateTime(t.last_used_at)}${t.last_used_ip ? ` from ${t.last_used_ip}` : ""}` : "never"}
                                </dd>
                              </div>
                            </dl>
                            <GrantList grants={grants} scopes={scopes.data} nameOf={namesOf(t._instance)} />
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                }}
              />
            </TBody>
          </Table>
          )}
          </>
        )}
      </QueryState>

      <CreateTokenDialog
        open={creating}
        onOpenChange={setCreating}
        onCreated={(t) => {
          setCreating(false);
          setCreated(t);
        }}
      />
      <TokenCreatedDialog
        token={created}
        onClose={() => {
          setCreated(null);
          toast({ title: "Token created", description: "It is in the list now. The token itself is not shown again." });
        }}
      />
      <ConfirmDialog
        open={revokeOpen}
        onOpenChange={(o) => {
          if (!o) {
            setRevokeOpen(false);
            revoke.reset();
          }
        }}
        title={`Revoke token "${revoking?.name ?? ""}"${merged && revoking ? ` on ${revoking._instanceName}` : ""}?`}
        description={
          revoking?.last_used_at
            ? `It was last used ${formatRelative(revoking.last_used_at, now)}. Programs using it get "unauthorized" from now on. This cannot be undone.`
            : 'Programs using it get "unauthorized" from now on. This cannot be undone.'
        }
        confirmLabel="Revoke token"
        destructive
        pending={revoke.isPending}
        problem={revoke.error ? toProblem(revoke.error) : null}
        onConfirm={async () => {
          if (!revoking) return;
          await revoke.mutateAsync(revoking.id);
          toast({ title: "Token revoked", description: revoking.name });
        }}
      />
    </>
  );
}

/** Tokens of the selected instance; with All on a controller the tokens of every instance (through the fleet proxy for another one). */
export function TokensPage() {
  const sel = useSelection();
  // A picked instance is not validated until the instance list is loaded: show no actions before that.
  if (sel.pending && sel.value !== "all") {
    return (
      <>
        <PageHeader title="API tokens" />
        <Skeleton className="h-40 w-full" />
      </>
    );
  }
  const ref = selectionRef(sel.value) ?? null;
  return (
    <InstanceProvider value={ref}>
      <TokensView key={ref ?? "local"} />
    </InstanceProvider>
  );
}
