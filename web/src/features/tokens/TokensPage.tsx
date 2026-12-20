import { ChevronRight, KeyRound, Plus, ShieldAlert } from "lucide-react";
import { Fragment, useState } from "react";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { Skeleton } from "../../components/ui/skeleton";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { cn } from "../../lib/cn";
import { formatDateTime, formatRelative } from "../../lib/format";
import type { Grant } from "../../lib/grants";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { InstanceProvider } from "../fleet/instance";
import { selectionRef, useFleetInstances, useSelection } from "../fleet/lists";
import { useApps, type App } from "../apps/api";
import { useHosts, type Host } from "../hosts/api";
import { useSites, type Site } from "../sites/api";
import { hostScopes, useRevokeToken, useTokens, useTokenScopes, type CreatedToken, type ScopeInfo, type Token } from "./api";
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

/** Every grant of a token, grouped by where it applies (host names instead of IDs); sensitive scopes marked. */
function GrantList({
  grants,
  scopes,
  hosts,
  sites,
  apps,
}: {
  grants: Grant[];
  scopes: ScopeInfo[] | undefined;
  hosts: Host[] | undefined;
  sites: Site[] | undefined;
  apps: App[] | undefined;
}) {
  const sensitive = new Set(scopes?.filter((s) => s.sensitive).map((s) => s.scope));
  const where = (g: Grant) => {
    if (g.kind === "*") return "All resources";
    if (g.kind === "host") {
      if (g.id === "*") return "All hosts";
      return `Host ${hosts?.find((h) => h.id === g.id)?.name ?? g.id}`;
    }
    if (g.id === "*") return `All ${g.kind}s`;
    const list: { id: string; name: string }[] | undefined = g.kind === "site" ? sites : g.kind === "app" ? apps : undefined;
    return `${g.kind[0].toUpperCase()}${g.kind.slice(1)} ${list?.find((r) => r.id === g.id)?.name ?? g.id.slice(0, 8)}`;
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

function TokensView() {
  const can = useCan();
  const fleet = useFleetInstances();
  const sel = useSelection();
  const tokens = useTokens();
  const scopes = useTokenScopes();
  const hosts = useHosts();
  const sites = useSites(can("sites:read", "any"));
  const apps = useApps(can("apps:read", "any"));
  const revoke = useRevokeToken();
  const [creating, setCreating] = useState(false);
  // The new token with its plaintext; only while the "created" dialog is open.
  const [created, setCreated] = useState<CreatedToken | null>(null);
  // The token stays set after closing, so the dialog keeps its name during the close animation.
  const [revoking, setRevoking] = useState<Token | null>(null);
  const [revokeOpen, setRevokeOpen] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const write = can("tokens:write");
  const now = tokens.dataUpdatedAt;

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
      {fleet.isController && sel.value === "all" && (
        <p role="status" className="mb-4 rounded-lg border border-line bg-raised px-3.5 py-2.5 text-[13px]">
          These are the tokens of {fleet.localName}. Pick another instance in the selector to see its tokens.
        </p>
      )}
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
        {(list) => (
          <Table>
            <THead>
              <tr>
                <TH>Name</TH>
                <TH className="hidden md:table-cell">Created</TH>
                <TH className="hidden sm:table-cell">Expires</TH>
                <TH className="hidden lg:table-cell">Last used</TH>
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              </tr>
            </THead>
            <TBody>
              {[...list]
                .sort((a, b) => b.created_at.localeCompare(a.created_at))
                .map((t) => {
                  const grants = t.grants ?? [];
                  const expanded = open === t.id;
                  const sensitive = grants.some((g) => scopes.data?.some((s) => s.scope === g.scope && s.sensitive));
                  return (
                    <Fragment key={t.id}>
                      <TR className={cn(expanded && "bg-raised/40")}>
                        <TD className="max-w-56 sm:max-w-80">
                          <button
                            type="button"
                            onClick={() => setOpen(expanded ? null : t.id)}
                            aria-expanded={expanded}
                            aria-controls={`grants-${t.id}`}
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
                          {write && (
                            <Button variant="ghost" size="sm" onClick={() => {
                                setRevoking(t);
                                setRevokeOpen(true);
                              }} aria-label={`Revoke ${t.name}`}>
                              Revoke
                            </Button>
                          )}
                        </TD>
                      </TR>
                      {expanded && (
                        <tr id={`grants-${t.id}`} className="bg-raised/40">
                          <td colSpan={5} className="px-3 pt-1 pb-3 pl-9">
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
                            <GrantList grants={grants} scopes={scopes.data} hosts={hosts.data} sites={sites.data} apps={apps.data} />
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
            </TBody>
          </Table>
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
        title={`Revoke token "${revoking?.name ?? ""}"?`}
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

/** Tokens of one instance: the selected one, with All this instance (through the fleet proxy for another one). */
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
