import { ChevronRight, History, RotateCw, ScrollText, X } from "lucide-react";
import { Fragment, useState, type KeyboardEvent } from "react";
import { useSearchParams } from "react-router";
import { EmptyState } from "../../components/EmptyState";
import { FormField } from "../../components/FormField";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Select } from "../../components/ui/select";
import { SkeletonRows } from "../../components/ui/skeleton";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { cn } from "../../lib/cn";
import { formatDateTime, formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { rowKey, useFleetInstances, useSelection, type Tagged } from "../fleet/lists";
import { useAudit, type AuditEntry, type AuditFilters } from "./api";
import { actorKind, AuditDetails } from "./AuditDetails";

const actionGroups: { value: string; label: string }[] = [
  { value: "auth.", label: "Logins and account" },
  { value: "setup.", label: "Setup" },
  { value: "host.", label: "Hosts" },
  { value: "access_list.", label: "Access lists" },
  { value: "network.", label: "Networks" },
  { value: "proxy_profile.", label: "Proxy profiles" },
  { value: "certificate.", label: "Certificates" },
  { value: "dns_credential.", label: "DNS credentials" },
  { value: "token.", label: "API tokens" },
  { value: "analytics_settings.", label: "Analytics settings" },
  { value: "npm_import.", label: "NPM import" },
];

const targetKinds: { value: string; label: string }[] = [
  { value: "host", label: "Host" },
  { value: "access_list", label: "Access list" },
  { value: "network", label: "Network" },
  { value: "proxy_profile", label: "Proxy profile" },
  { value: "certificate", label: "Certificate" },
  { value: "dns_credential", label: "DNS credential" },
  { value: "token", label: "API token" },
  { value: "user", label: "User" },
  { value: "analytics_settings", label: "Analytics settings" },
  { value: "npm_import", label: "NPM import" },
];

// Radix Select does not allow "" as a value.
const anyValue = "any";
const otherValue = "other";

const kindLabel = (k: string) => targetKinds.find((t) => t.value === k)?.label ?? k;

/** Name of the changed object as the details store it (after, before, or top level), if any. */
function targetName(e: AuditEntry): string | undefined {
  const d = e.details ?? {};
  for (const v of [d.after, d.before, d]) {
    // Hosts and other proxy objects are stored with Go field names ("Name"), certificates and tokens with "name".
    const o = typeof v === "object" && v !== null ? (v as { name?: unknown; Name?: unknown }) : undefined;
    const name = o?.name ?? o?.Name;
    if (typeof name === "string" && name) return name;
  }
  // Logins and account changes: the user acted on itself, and its label is the username.
  return e.target_id && e.target_id === e.actor_id && e.actor_label ? e.actor_label : undefined;
}

function actionTone(action: string) {
  return /fail/.test(action) ? "danger" : /deleted|revoked|disabled/.test(action) ? "warn" : "neutral";
}

/** Text filter that applies on Enter or when the field loses focus; remounted (key) when the URL changes. */
function CommitInput({ value, onCommit, ...props }: { value: string; onCommit: (v: string) => void; placeholder?: string; id?: string; autoFocus?: boolean }) {
  const commit = (v: string) => v.trim() !== value && onCommit(v.trim());
  return (
    <Input
      key={value}
      mono
      defaultValue={value}
      onBlur={(e) => commit(e.target.value)}
      onKeyDown={(e: KeyboardEvent<HTMLInputElement>) => e.key === "Enter" && commit(e.currentTarget.value)}
      {...props}
    />
  );
}

function useFilters(): [AuditFilters, (patch: Partial<AuditFilters>, instance?: string) => void] {
  const [params, setParams] = useSearchParams();
  const f: AuditFilters = {
    action: params.get("action") ?? "",
    targetKind: params.get("target_kind") ?? "",
    targetID: params.get("target_id") ?? "",
  };
  const set = (patch: Partial<AuditFilters>, onInstance?: string) => {
    const n = { ...f, ...patch };
    // The instance selector stays.
    const next = new URLSearchParams();
    const instance = onInstance ?? params.get("instance");
    if (instance) next.set("instance", instance);
    if (n.action) next.set("action", n.action);
    if (n.targetKind) next.set("target_kind", n.targetKind);
    if (n.targetID) next.set("target_id", n.targetID);
    setParams(next);
  };
  return [f, set];
}

export function AuditPage() {
  const [f, setFilters] = useFilters();
  const result = useAudit(f);
  const audit = result.query;
  const fleet = useFleetInstances();
  const sel = useSelection();
  const showInstance = fleet.isController && sel.value === "all";
  const [open, setOpen] = useState<string | null>(null);
  // "Other action…" picked: the free text field shows, also while the URL still holds a group or nothing.
  const [otherPicked, setOtherPicked] = useState(false);
  const isGroup = actionGroups.some((g) => g.value === f.action);
  const actionSelect = otherPicked || (f.action !== "" && !isGroup) ? otherValue : f.action || anyValue;
  const filtered = f.action !== "" || f.targetKind !== "" || f.targetID !== "";
  const entries = result.items;
  const now = audit.dataUpdatedAt;
  type Entry = Tagged<AuditEntry>;
  const instanceName = new Map(entries.map((e) => [e._instance ?? "local", e._instanceName]));
  // Search, filters and sorting work on the loaded entries; the action and object filters above ask the server.
  const table = useDataTable(entries, {
    search: (e) => [e.action, e.actor_label, targetName(e), e.target_id, kindLabel(e.target_kind), e.ip, e._instanceName],
    filters: [
      { key: "actor", label: "By", value: (e) => actorKind(e) },
      { key: "kind", label: "Object", value: (e) => e.target_kind || null, labelOf: kindLabel },
      ...(showInstance ? [{ key: "instance", label: "Instance", value: (e: Entry) => e._instance ?? "local", labelOf: (k: string) => instanceName.get(k) ?? k }] : []),
    ],
    sorts: {
      time: { value: (e) => e.time, desc: true },
      action: (e) => e.action,
      by: (e) => e.actor_label,
      object: (e) => targetName(e) ?? e.target_id,
      ...(showInstance ? { instance: (e: Entry) => e._instanceName } : {}),
    },
    groups: [
      ...(showInstance ? [{ key: "instance", label: "Group by instance", value: (e: Entry) => ({ key: e._instance ?? "local", name: e._instanceName }) }] : []),
      { key: "action", label: "Group by action", value: (e) => e.action },
      { key: "by", label: "Group by user", value: (e) => e.actor_label || "–" },
    ],
    initial: { sort: { key: "time", dir: "desc" } },
  });
  const clear = () => {
    setOtherPicked(false);
    setFilters({ action: "", targetKind: "", targetID: "" });
  };
  const showObject = (e: Tagged<AuditEntry>) => {
    setOtherPicked(false);
    // Object IDs belong to one instance, so the list follows the entry's instance.
    setFilters({ action: "", targetKind: e.target_kind, targetID: e.target_id }, fleet.isController ? (e._instance ?? "local") : undefined);
  };

  return (
    <>
      <PageHeader title="Audit log" description="Who changed what and when: logins, hosts, certificates, tokens and settings. Newest first." />

      <div className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-[1fr_1fr_1.3fr_auto] lg:items-start">
        <div className="space-y-2">
          <FormField label="Action">
            <Select
              value={actionSelect}
              onValueChange={(v) => {
                setOtherPicked(v === otherValue);
                if (v === anyValue) setFilters({ action: "" });
                else if (v !== otherValue) setFilters({ action: v });
              }}
              options={[
                { value: anyValue, label: "All actions" },
                ...actionGroups.map((g) => ({ ...g, description: g.value })),
                { value: otherValue, label: "Other action…", description: "Type the start of an action" },
              ]}
            />
          </FormField>
          {actionSelect === otherValue && (
            <CommitInput
              value={f.action}
              autoFocus={otherPicked}
              onCommit={(v) => setFilters({ action: v })}
              placeholder="host.updated"
            />
          )}
        </div>
        <FormField label="Object type">
          <Select
            value={f.targetKind || anyValue}
            onValueChange={(v) => setFilters({ targetKind: v === anyValue ? "" : v })}
            options={[{ value: anyValue, label: "All types" }, ...targetKinds]}
          />
        </FormField>
        <FormField label="Object ID" help="Use “Show all changes” on a row to fill this in.">
          <CommitInput value={f.targetID} onCommit={(v) => setFilters({ targetID: v })} placeholder="ID of a host, token, …" />
        </FormField>
        {filtered && (
          <Button variant="ghost" onClick={clear} className="lg:mt-6.5">
            <X aria-hidden />
            Clear filters
          </Button>
        )}
      </div>

      <InstanceBanners instances={result.instances} what="audit entries" />
      {audit.isPending ? (
        <SkeletonRows rows={8} />
      ) : audit.isError && !audit.data ? (
        <div className="space-y-3">
          <ProblemAlert problem={toProblem(audit.error)} />
          <Button variant="secondary" size="sm" onClick={() => audit.refetch()} pending={audit.isFetching}>
            <RotateCw aria-hidden />
            Try again
          </Button>
        </div>
      ) : entries.length === 0 ? (
        filtered ? (
          <EmptyState
            icon={<ScrollText />}
            title="No entries match these filters"
            description="Try another action or object type, or clear the filters to see the whole log."
            action={
              <Button variant="secondary" onClick={clear}>
                Clear filters
              </Button>
            }
          />
        ) : (
          <EmptyState icon={<ScrollText />} title="No audit entries yet" description="npme writes an entry here for every login and every change." />
        )
      ) : (
        <>
          <DataTableToolbar table={table} label="Search loaded entries" placeholder="Search loaded entries" />
          {table.empty ? (
            <NoMatch table={table} what="loaded entries" />
          ) : (
          <Table>
            <THead>
              <tr>
                <SortTH table={table} sortKey="time">Time</SortTH>
                <SortTH table={table} sortKey="action">Action</SortTH>
                {showInstance && <SortTH table={table} sortKey="instance" className="hidden sm:table-cell">Instance</SortTH>}
                <SortTH table={table} sortKey="by" className="hidden sm:table-cell">By</SortTH>
                <SortTH table={table} sortKey="object" className="hidden md:table-cell">Object</SortTH>
                <TH className="hidden lg:table-cell">IP address</TH>
              </tr>
            </THead>
            <TBody>
              <DataTableRows table={table} colSpan={showInstance ? 6 : 5} row={(e) => {
                const id = rowKey(e);
                const expanded = open === id;
                const name = targetName(e);
                return (
                  <Fragment key={id}>
                    <TR className={cn(expanded && "bg-raised/40")}>
                      <TD className="whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => setOpen(expanded ? null : id)}
                          aria-expanded={expanded}
                          aria-controls={`audit-${id}`}
                          className="flex items-start gap-1.5 rounded text-left"
                          title={formatDateTime(e.time)}
                        >
                          <ChevronRight className={cn("mt-0.5 size-4 shrink-0 text-muted transition-transform", expanded && "rotate-90")} aria-hidden />
                          <span>
                            <span className="block text-[13px]">{formatRelative(e.time, now)}</span>
                            <span className="block text-xs text-muted">{formatDateTime(e.time)}</span>
                          </span>
                        </button>
                      </TD>
                      <TD className="max-w-48 sm:max-w-none">
                        <Badge tone={actionTone(e.action)} className="font-mono">
                          {e.action}
                        </Badge>
                        <span className="mt-1 block truncate text-xs text-muted sm:hidden">
                          {name ?? kindLabel(e.target_kind)}{e.actor_label && ` by ${e.actor_label}`}
                        </span>
                      </TD>
                      {showInstance && <TD className="hidden max-w-40 truncate text-[13px] sm:table-cell">{e._instanceName}</TD>}
                      <TD className="hidden max-w-48 sm:table-cell">
                        <span className="block truncate text-[13px]">{e.actor_label || "–"}</span>
                        <span className="block text-xs text-muted">{actorKind(e)}</span>
                      </TD>
                      <TD className="hidden max-w-64 md:table-cell">
                        {e.target_kind ? (
                          <span className="flex min-w-0 items-center gap-1">
                            <span className="min-w-0">
                              <span className="block truncate text-[13px]">{name ?? (e.target_id || "–")}</span>
                              <span className="block text-xs text-muted">{kindLabel(e.target_kind)}</span>
                            </span>
                            {e.target_id && !(f.targetID === e.target_id && f.targetKind === e.target_kind) && (
                              <Button
                                variant="ghost"
                                size="sm"
                                className="ml-auto size-8 justify-center px-0"
                                title="Show all changes of this object"
                                aria-label={`Show all changes of ${kindLabel(e.target_kind).toLowerCase()} ${name ?? e.target_id}`}
                                onClick={() => showObject(e)}
                              >
                                <History aria-hidden />
                              </Button>
                            )}
                          </span>
                        ) : (
                          <span className="text-xs text-muted">–</span>
                        )}
                      </TD>
                      <TD className="hidden font-mono text-xs lg:table-cell">{e.ip || "–"}</TD>
                    </TR>
                    {expanded && (
                      <tr id={`audit-${id}`} className="bg-raised/40">
                        <td colSpan={showInstance ? 6 : 5} className="max-w-0 px-3 pt-1 pb-4 sm:pl-9">
                          <AuditDetails entry={e} />
                          {e.target_id && !(f.targetID === e.target_id && f.targetKind === e.target_kind) && (
                            <Button
                              variant="secondary"
                              size="sm"
                              className="mt-3"
                              onClick={() => showObject(e)}
                            >
                              <History aria-hidden />
                              Show all changes of this object
                            </Button>
                          )}
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              }} />
            </TBody>
          </Table>
          )}
          <div className="mt-4 flex flex-wrap items-center gap-3 text-[13px] text-muted">
            <span>
              {entries.length} {entries.length === 1 ? "entry" : "entries"}
            </span>
            {result.hasMore ? (
              <Button variant="secondary" size="sm" onClick={result.loadMore} pending={result.loadingMore}>
                Load more
              </Button>
            ) : (
              <span>No older entries.</span>
            )}
          </div>
          {audit.isFetchNextPageError && <ProblemAlert className="mt-3" problem={toProblem(audit.error)} />}
        </>
      )}
    </>
  );
}
