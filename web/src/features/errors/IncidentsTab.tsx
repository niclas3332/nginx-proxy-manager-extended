import { RotateCw, ShieldCheck } from "lucide-react";
import { EditHostButton } from "../hosts/HostDialog";
import { useId, useMemo, type ReactNode } from "react";
import { EmptyState } from "../../components/EmptyState";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { SkeletonRows } from "../../components/ui/skeleton";
import { Switch } from "../../components/ui/switch";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { formatDateTime, formatNumber } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { formatDuration } from "../uptime/model";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, useInstance, type InstanceRef } from "../fleet/instance";
import { qk } from "../../api/keys";
import { rowKey, selectionRef, useFleetInstances, useLoadMore, useMergedList, useSelection, type ListInstance, type Tagged } from "../fleet/lists";
import { errorIncidentsQuery, incidentsPageSize, pickIncidentsPage, useErrorIncidents } from "./api";
import { formatRate, hostKey, parseHostFilter, type ErrorIncident } from "./model";

type Row = ErrorIncident & { _instance?: InstanceRef; _instanceName?: string };

function IncidentTable({
  list,
  open,
  hostNames,
  showInstance,
  footer,
}: {
  list: Row[];
  open: boolean;
  hostNames: Map<string, string> | null;
  showInstance: boolean;
  footer: ReactNode;
}) {
  const hostOf = (i: Row) => i.host_name || hostNames?.get(hostKey(i._instance ?? null, i.host_id)) || "Deleted host";
  const table = useDataTable(list, {
    search: (i) => [hostOf(i), i.top_cause_name, i.top_cause, showInstance ? i._instanceName : null],
    filters: [
      { key: "state", label: "State", value: (i) => (i.ended_at ? "ended" : "ongoing"), options: [{ value: "ongoing", label: "Ongoing" }, { value: "ended", label: "Ended" }], kind: "chips" },
      { key: "host", label: "Host", value: hostOf },
      { key: "cause", label: "Top cause", value: (i) => i.top_cause_name || i.top_cause || null },
      ...(showInstance ? [{ key: "instance", label: "Instance", value: (i: Row) => i._instanceName ?? null }] : []),
    ],
    sorts: {
      host: hostOf,
      instance: (i) => i._instanceName ?? "",
      started: { value: (i) => Date.parse(i.started_at), desc: true },
      ended: { value: (i) => (i.ended_at ? Date.parse(i.ended_at) : Number.MAX_SAFE_INTEGER), desc: true },
      duration: { value: (i) => i.duration_seconds, desc: true },
      peak: { value: (i) => i.peak_rate_percent, desc: true },
      errors: { value: (i) => i.errors, desc: true },
    },
    groups: [
      { key: "host", label: "Group by host", value: hostOf },
      { key: "cause", label: "Group by top cause", value: (i) => i.top_cause_name || i.top_cause || "No cause" },
      ...(showInstance ? [{ key: "instance", label: "Group by instance", value: (i: Row) => i._instanceName ?? "" }] : []),
    ],
    url: "i.",
  });
  if (list.length === 0) {
    return (
      <EmptyState
        icon={<ShieldCheck />}
        title={open ? "No open error spikes" : "No error spikes"}
        description="An incident opens when the error rate of a host jumps well above its usual rate, and closes after 10 minutes without a spike."
      />
    );
  }
  return (
    <>
      <DataTableToolbar table={table} label="Search error spikes" placeholder="Search host or cause" />
      {table.empty ? <NoMatch table={table} what="error spikes" /> : (
      <Table>
        <THead>
          <tr>
            <SortTH table={table} sortKey="host">Host</SortTH>
            {showInstance && <SortTH table={table} sortKey="instance">Instance</SortTH>}
            <SortTH table={table} sortKey="started">Started</SortTH>
            <SortTH table={table} sortKey="ended">Ended</SortTH>
            <SortTH table={table} sortKey="duration" className="hidden sm:table-cell">Duration</SortTH>
            <SortTH table={table} sortKey="peak">Peak rate</SortTH>
            <SortTH table={table} sortKey="errors" className="hidden md:table-cell">Errors</SortTH>
            <TH className="hidden md:table-cell">Top cause</TH>
          </tr>
        </THead>
        <TBody>
          <DataTableRows
            table={table}
            colSpan={7 + (showInstance ? 1 : 0)}
            row={(i) => (
            <TR key={`${i._instance ?? "local"}:${i.id}`}>
              <TD className="max-w-44 sm:max-w-60">
                <span className="flex items-center gap-1">
                  <span className="min-w-0 truncate font-medium">
                    {i.host_name || hostNames?.get(hostKey(i._instance ?? null, i.host_id)) || <span className="text-muted italic">Deleted host</span>}
                  </span>
                  {(i.host_name || hostNames?.has(hostKey(i._instance ?? null, i.host_id))) && (
                    <EditHostButton compact instance={i._instance ?? null} hostId={i.host_id} name={hostOf(i)} label="Fix host" />
                  )}
                </span>
              </TD>
              {showInstance && (
                <TD className="max-w-32">
                  <span className="block truncate text-[13px]">{i._instanceName}</span>
                </TD>
              )}
              <TD className="text-[13px] whitespace-nowrap">{formatDateTime(i.started_at)}</TD>
              <TD className="text-[13px] whitespace-nowrap">
                {i.ended_at ? (
                  formatDateTime(i.ended_at)
                ) : (
                  <Badge tone="danger" dot>
                    ongoing
                  </Badge>
                )}
              </TD>
              <TD className="hidden text-[13px] whitespace-nowrap tabular-nums sm:table-cell">{formatDuration(i.duration_seconds)}</TD>
              <TD className="text-[13px] whitespace-nowrap tabular-nums">
                <span className="font-medium" title={i.peak_at ? `Peak at ${formatDateTime(i.peak_at)}` : undefined}>
                  {formatRate(i.peak_rate_percent)}
                </span>
                <span className="text-muted"> / usually {formatRate(i.baseline_rate_percent)}</span>
              </TD>
              <TD className="hidden text-[13px] whitespace-nowrap tabular-nums md:table-cell">
                {formatNumber(i.errors)} of {formatNumber(i.requests)} requests
              </TD>
              <TD className="hidden max-w-48 text-[13px] md:table-cell">
                <span className="block truncate" title={i.top_cause}>
                  {i.top_cause_name || i.top_cause || "–"}
                </span>
              </TD>
            </TR>
            )}
          />
        </TBody>
      </Table>
      )}
      {footer}
    </>
  );
}

/** Incidents of one instance, newest first with "Load more" (the server filters by host). */
function OneInstanceIncidents({ open, host, hostNames }: { open: boolean; host: string; hostNames: Map<string, string> | null }) {
  const inst = useInstance();
  const incidents = useErrorIncidents({ open, host });
  const list = incidents.data?.pages.flatMap((p) => p.incidents) ?? [];
  if (incidents.isPending) return <SkeletonRows rows={4} />;
  if (incidents.isError && !incidents.data) {
    return (
      <div className="space-y-3">
        <ProblemAlert problem={toProblem(incidents.error)} />
        <Button variant="secondary" size="sm" onClick={() => incidents.refetch()} pending={incidents.isFetching}>
          <RotateCw aria-hidden />
          Try again
        </Button>
      </div>
    );
  }
  return (
    <IncidentTable
      list={list.map((i) => ({ ...i, _instance: inst }))}
      open={open}
      hostNames={hostNames}
      showInstance={false}
      footer={
        <>
          <div className="mt-4 flex flex-wrap items-center gap-3 text-[13px] text-muted">
            <span>
              {list.length} {list.length === 1 ? "incident" : "incidents"}
            </span>
            {incidents.hasNextPage ? (
              <Button variant="secondary" size="sm" onClick={() => incidents.fetchNextPage()} pending={incidents.isFetchingNextPage}>
                Load more
              </Button>
            ) : (
              <span>No older incidents.</span>
            )}
          </div>
          {incidents.isFetchNextPageError && <ProblemAlert className="mt-3" problem={toProblem(incidents.error)} />}
        </>
      }
    />
  );
}

const incidentTime = (i: ErrorIncident) => Date.parse(i.started_at) || 0;
const pickIncidents = (b: unknown) => ((b as { incidents?: ErrorIncident[] | null }).incidents ?? []) as ErrorIncident[];

/** Instances of loaded pages that failed (the banner of the first page names offline ones already). */
const failed = (instances: ListInstance[] | null) => (instances ? instances.filter((i) => i.error) : null);

/**
 * Incidents of every instance: the newest 200 of each from the fleet cache, filtered here, then "Load more" asks the
 * instances that have more (live, from each one's next_cursor of the cached page). Rows are newest first over all instances.
 */
function AllInstancesIncidents({ open, hostNames }: { open: boolean; hostNames: Map<string, string> | null }) {
  const { query, instances } = useMergedList({ op: "list-error-incidents", local: errorIncidentsQuery, pick: pickIncidentsPage });
  const pages = query.data;
  const first = useMemo(
    () => (pages ?? []).flatMap((p) => p.incidents.map((i) => ({ ...i, _instance: p._instance, _instanceName: p._instanceName }))),
    [pages],
  );
  const start = useMemo(() => Object.fromEntries((pages ?? []).filter((p) => p.next_cursor).map((p) => [p._instance ?? "local", p.next_cursor])), [pages]);
  const moreQuery = useMemo(() => ({ limit: String(incidentsPageSize), ...(open ? { open: "true" } : {}) }), [open]);
  const more = useLoadMore<ErrorIncident>("list-error-incidents", start, moreQuery, pickIncidents, incidentTime, {
    key: qk.errorIncidents({ open: String(open), more: "1" }),
  });
  const list: Tagged<ErrorIncident>[] = useMemo(() => {
    // An incident can be in both while the cached page moves (a new incident pushes its last row into the next page).
    const seen = new Set<string>();
    return [...first, ...more.items]
      .filter((i) => {
        const k = rowKey(i);
        if (seen.has(k)) return false;
        seen.add(k);
        return !open || !i.ended_at;
      })
      .sort((a, b) => incidentTime(b) - incidentTime(a));
  }, [first, more.items, open]);
  if (query.isPending) return <SkeletonRows rows={4} />;
  if (query.isError && !query.data) {
    return (
      <div className="space-y-3">
        <ProblemAlert problem={toProblem(query.error)} />
        <Button variant="secondary" size="sm" onClick={() => query.refetch()} pending={query.isFetching}>
          <RotateCw aria-hidden />
          Try again
        </Button>
      </div>
    );
  }
  return (
    <>
      <InstanceBanners instances={instances} what="error incidents" />
      <InstanceBanners instances={failed(more.instances)} what="older incidents" />
      <IncidentTable
        list={list}
        open={open}
        hostNames={hostNames}
        showInstance
        footer={
          <>
            <div className="mt-4 flex flex-wrap items-center gap-3 text-[13px] text-muted">
              <span>
                {formatNumber(list.length)} {list.length === 1 ? "incident" : "incidents"}
              </span>
              {more.hasMore ? (
                <Button variant="secondary" size="sm" onClick={more.loadMore} pending={more.pending}>
                  Load more
                </Button>
              ) : (
                <span>No older incidents.</span>
              )}
            </div>
            {more.error && <ProblemAlert className="mt-3" problem={toProblem(more.error)} />}
          </>
        }
      />
    </>
  );
}

function IncidentList({ open, host, hostNames }: { open: boolean; host: string; hostNames: Map<string, string> | null }) {
  const fleet = useFleetInstances();
  const selection = useSelection();
  // A host filter names its instance; else one selected instance pages through the proxy; All reads the cache.
  const parsed = parseHostFilter(host || undefined);
  const ref = parsed.instance !== undefined ? parsed.instance : selectionRef(selection.value);
  if (fleet.isController && ref === undefined) return <AllInstancesIncidents open={open} hostNames={hostNames} />;
  return (
    <InstanceProvider value={ref ?? null}>
      <OneInstanceIncidents open={open} host={parsed.id ?? ""} hostNames={hostNames} />
    </InstanceProvider>
  );
}

/** /errors/incidents: error spikes of all hosts or one host, optionally only the open ones. */
export function IncidentsTab({
  host,
  openOnly,
  onOpenOnlyChange,
  hostNames,
}: {
  host: string;
  openOnly: boolean;
  onOpenOnlyChange: (v: boolean) => void;
  hostNames: Map<string, string> | null;
}) {
  const id = useId();
  return (
    <div className="space-y-4">
      <div className="flex items-center gap-2.5">
        <Switch id={id} checked={openOnly} onCheckedChange={onOpenOnlyChange} />
        <label htmlFor={id} className="text-sm">
          Open only
        </label>
      </div>
      <IncidentList open={openOnly} host={host} hostNames={hostNames} />
    </div>
  );
}
