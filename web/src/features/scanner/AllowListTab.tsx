import { useQueryClient } from "@tanstack/react-query";
import { Plus, RotateCw } from "lucide-react";
import { useState } from "react";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { SkeletonRows } from "../../components/ui/skeleton";
import { unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { formatDateTime, formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, invalidateFor } from "../fleet/instance";
import { useFleetInstances, useLiveFleet, useSelection, type ListInstance, type Tagged } from "../fleet/lists";
import { instanceNames, instancesLabel } from "../fleet/fleetGroup";
import { InstancesCell, PerInstanceToggle, useFleetGrouping, type FleetEntry } from "../fleet/FleetGrouping";
import { InstanceChooserButton, useInstanceSkip } from "../fleet/InstanceChooser";
import { useReadOnlyInstances } from "../fleet/listUtil";
import { ShareCard } from "../fleet/ShareCard";
import { allowListKey, useRemoveAllowEntry, type AllowEntry } from "./api";
import { AllowDialog } from "./AllowDialog";

type Row = Tagged<AllowEntry>;

const pickEntries = (b: unknown) => (b as { entries?: AllowEntry[] | null }).entries ?? [];

function SourceBadge({ e }: { e: AllowEntry }) {
  if (e.source === "fleet") {
    return (
      <Badge tone="accent" title="The fleet allow list of this controller: it applies here and on the instances it is shared with.">
        Fleet list
      </Badge>
    );
  }
  if (e.source === "shared") {
    return (
      <Badge tone="accent" title="Shared by the fleet controller. Change it there.">
        Shared by {e.shared_by || "controller"}
      </Badge>
    );
  }
  if (e.source === "auto") {
    return (
      <Badge tone="neutral" title="An address of a fleet instance or of the controller. npme adds and removes these by itself.">
        Fleet (automatic)
      </Badge>
    );
  }
  return <Badge>Local</Badge>;
}

/** The entry: an address or range, or a host name with its resolved addresses, their time and the last lookup error. */
function EntryCell({ e }: { e: AllowEntry }) {
  if (!e.hostname) {
    return (
      <span className="block truncate font-mono text-[13px]" title={e.cidr}>
        {e.cidr}
      </span>
    );
  }
  const addrs = e.resolved ?? [];
  return (
    <div className="min-w-0">
      <span className="block truncate font-mono text-[13px]" title={e.hostname}>
        {e.hostname}
      </span>
      <span className="block truncate font-mono text-xs text-muted" title={addrs.join("\n")}>
        {addrs.length > 0 ? addrs.join(", ") : "not resolved yet"}
      </span>
      {e.resolved_at && (
        <span className="block text-xs text-muted" title={formatDateTime(e.resolved_at)}>
          resolved {formatRelative(e.resolved_at)}
        </span>
      )}
      {e.resolve_error && <span className="block text-xs text-warn">Last lookup failed: {e.resolve_error}</span>}
    </div>
  );
}

/** Remove of one entry on the row's instance (surrounding provider); shared entries are read-only. */
function RemoveEntry({ e }: { e: AllowEntry }) {
  const remove = useRemoveAllowEntry();
  if (e.source === "shared") return <span className="text-[13px] text-muted">Change it on {e.shared_by || "the controller"}</span>;
  if (e.source === "auto") return <span className="text-[13px] text-muted">Read only</span>;
  const fleet = e.source === "fleet";
  const name = e.hostname || e.cidr;
  return (
    <ConfirmDialog
      trigger={
        <Button variant="secondary" size="sm" aria-label={`Remove ${name} from the allow list`}>
          Remove
        </Button>
      }
      title={`Remove ${name} from the ${fleet ? "fleet " : ""}allow list?`}
      description={
        fleet
          ? "This controller and every instance the fleet list is shared with can block the address again from its next scored request (the instances at their next sync). Released blocks are not restored."
          : "The address can be blocked again from its next scored request. Released blocks are not restored."
      }
      confirmLabel="Remove"
      destructive
      onConfirm={() =>
        remove
          .mutateAsync({ target: e.hostname ? { hostname: e.hostname } : { cidr: e.cidr }, fleet })
          .then(() => toast({ title: "Removed from the allow list", description: name }))
      }
      pending={remove.isPending}
      problem={remove.error ? toProblem(remove.error) : null}
    />
  );
}

const sourceLabels: Record<string, string> = { local: "Local", fleet: "Fleet list", shared: "Shared by the controller", auto: "Fleet (automatic)" };

/** Kind of an entry for the filter: a host name, a range or one address. */
const entryKind = (e: AllowEntry) => (e.hostname ? "hostname" : e.cidr.includes("/") ? "range" : "address");

/** Same entry on several instances: the same address, range or host name in the same kind of list. */
const allowKey = (e: AllowEntry) => `${e.source}|${e.hostname || e.cidr}`;

/** Remove of a local entry held by several instances: the user picks the instances. */
function MultiRemove({ e, readOnly }: { e: FleetEntry<AllowEntry>; readOnly: Set<string> }) {
  const skip = useInstanceSkip("settings:write", readOnly);
  const qc = useQueryClient();
  const name = e.row.hostname || e.row.cidr;
  return (
    <InstanceChooserButton
      label="Remove"
      ariaLabel={`Remove ${name} from the allow list`}
      title={`Remove ${name} from the allow list`}
      description="The chosen instances can block the address again from its next scored request. Released blocks are not restored."
      actionLabel="Remove"
      destructive
      targets={e.rows.map((r) => ({ ref: r._instance, name: r._instanceName, row: r, skip: skip(r._instance) }))}
      run={async (row, client) => {
        unwrap(await client.DELETE("/api/v1/scanner/allow-list", { params: { query: row.hostname ? { hostname: row.hostname } : { cidr: row.cidr } } }));
      }}
      onFinished={() => {
        for (const r of e.rows) {
          void invalidateFor(r._instance, qk.scanner);
          void invalidateFor(r._instance, qk.scannerSettings);
        }
        void qc.invalidateQueries({ queryKey: allowListKey });
      }}
    />
  );
}

function AllowTable({ rows, instances, showInstance, canWrite, readOnly }: { rows: Row[]; instances: ListInstance[] | null; showInstance: boolean; canWrite: boolean; readOnly: Set<string> }) {
  const g = useFleetGrouping(rows, allowKey, instances);
  const table = useDataTable(g.entries, {
    search: (e) => [e.row.cidr, e.row.hostname, e.row.resolved ?? [], e.row.shared_by, sourceLabels[e.row.source], instanceNames(e)],
    filters: [
      { key: "source", label: "List", value: (e) => e.row.source, labelOf: (v) => sourceLabels[v] ?? v, kind: "chips" },
      { key: "kind", label: "Kind", value: (e) => entryKind(e.row), options: [{ value: "address", label: "Addresses" }, { value: "range", label: "Ranges" }, { value: "hostname", label: "Host names" }] },
      ...(showInstance ? [g.instanceFilter] : []),
    ],
    sorts: {
      entry: (e) => e.row.hostname || e.row.cidr,
      instance: (e) => (e.all ? "" : instancesLabel(e, g.total)),
      list: (e) => sourceLabels[e.row.source] ?? e.row.source,
    },
    groups: [{ key: "list", label: "Group by list", value: (e) => sourceLabels[e.row.source] ?? e.row.source }, ...(showInstance ? [g.instanceGroup] : [])],
  });
  return (
    <div>
      <DataTableToolbar table={table} label="Search the allow list" placeholder="Search address, range or host name">
        {showInstance && <PerInstanceToggle grouping={g} />}
      </DataTableToolbar>
      {table.empty ? (
        <NoMatch table={table} what="entries" />
      ) : (
        <Table>
          <THead>
            <tr>
              <SortTH table={table} sortKey="entry">
                Address, range or host name
              </SortTH>
              {showInstance && (
                <SortTH table={table} sortKey="instance">
                  Instance
                </SortTH>
              )}
              <SortTH table={table} sortKey="list">
                List
              </SortTH>
              {canWrite && (
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              )}
            </tr>
          </THead>
          <TBody>
            <DataTableRows
              table={table}
              colSpan={2 + (showInstance ? 1 : 0) + (canWrite ? 1 : 0)}
              row={(en) => {
                const e = en.row;
                return (
                  <TR key={en.rows.length === 1 ? `${e._instance ?? "local"}:${e.source}:${e.hostname || e.cidr}` : `group:${en.key}`}>
                    <TD className="max-w-72">
                      <EntryCell e={e} />
                    </TD>
                    {showInstance && (
                      <TD className="max-w-40">
                        <InstancesCell entry={en} total={g.total} />
                      </TD>
                    )}
                    <TD>
                      <SourceBadge e={e} />
                    </TD>
                    {canWrite && (
                      <TD className="text-right">
                        {en.rows.length > 1 && e.source === "local" ? (
                          <MultiRemove e={en} readOnly={readOnly} />
                        ) : (
                          !readOnly.has(e._instance ?? "local") && (
                            <InstanceProvider value={e._instance}>
                              <RemoveEntry e={e} />
                            </InstanceProvider>
                          )
                        )}
                      </TD>
                    )}
                  </TR>
                );
              }}
            />
          </TBody>
        </Table>
      )}
    </div>
  );
}

/**
 * Tab "Allow list" of Blocked IPs: the entries every selected instance never blocks (local list, the fleet list of a
 * controller, entries shared by the controller), Add (Runs on under All, the fleet list on a controller) and Remove on
 * the row's instance.
 */
export function AllowListTab() {
  const fleet = useFleetInstances();
  const sel = useSelection();
  const showInstance = fleet.isController && sel.value === "all";
  const canWrite = useCan()("settings:write", "*");
  const { query, instances } = useLiveFleet<AllowEntry>("list-scanner-allow-list", {}, pickEntries, { key: allowListKey, refetchInterval: 30_000 });
  const readOnly = useReadOnlyInstances(instances);
  const [adding, setAdding] = useState(false);
  const rows: Row[] = query.data ?? [];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start gap-3">
        <p className="max-w-prose flex-1 text-sm text-muted">
          Addresses, ranges and host names that are never blocked or limited, neither by the blocking rules nor by CrowdSec. In a fleet, the addresses
          of every instance and of the controller are added by themselves (Fleet (automatic)). Loopback, trusted proxies and (while “Never block
          private addresses” is on) private addresses are never blocked anyway and are not listed.
        </p>
        {canWrite && (
          <Button variant="secondary" onClick={() => setAdding(true)}>
            <Plus aria-hidden />
            Add
          </Button>
        )}
      </div>
      <InstanceBanners instances={instances} what="the allow list" />
      {query.isPending ? (
        <SkeletonRows rows={3} />
      ) : query.isError && !query.data ? (
        <div className="space-y-3">
          <ProblemAlert problem={toProblem(query.error)} />
          <Button variant="secondary" size="sm" onClick={() => query.refetch()} pending={query.isFetching}>
            <RotateCw aria-hidden />
            Try again
          </Button>
        </div>
      ) : rows.length === 0 ? (
        <p className="rounded-xl border border-dashed border-line px-4 py-6 text-center text-sm text-muted">The allow list is empty.</p>
      ) : (
        <AllowTable rows={rows} instances={instances} showInstance={showInstance} canWrite={canWrite} readOnly={readOnly} />
      )}
      <p className="text-[13px] text-muted">Each list holds up to 100 entries, 20 hostnames.</p>
      <ShareCard kind="allow_list" id="allow_list" />
      <AllowDialog open={adding} onOpenChange={setAdding} />
    </div>
  );
}
