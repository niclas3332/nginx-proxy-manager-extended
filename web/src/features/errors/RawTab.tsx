import { RotateCw } from "lucide-react";
import { EditHostButton } from "../hosts/HostDialog";
import { useEffect } from "react";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { SkeletonRows } from "../../components/ui/skeleton";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { cn } from "../../lib/cn";
import { formatNumber } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { fineMs } from "../analytics/labels";
import { requestTime, requestTimeFull, statusTone } from "../analytics/RequestDetail";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { instanceGroupOf } from "../fleet/FleetGrouping";
import type { Selection, Tagged } from "../fleet/lists";
import { useErrorRows } from "./api";
import { NoErrors } from "./GroupsTab";
import { hostKey, hostLabel, type ErrorFilters, type ErrorRow } from "./model";

const sourceNames: Record<string, string> = { stream: "stream", system: "system" };

/** The loaded errors: the filters above ask the server; search, sort and grouping work on the loaded rows. */
function Rows({ rows, hostNames, now, showInstance }: { rows: Tagged<ErrorRow>[]; hostNames: Map<string, string> | null; now: number; showInstance: boolean }) {
  const hostOf = (r: Tagged<ErrorRow>) => hostLabel(r.host_id === "_" ? "_" : hostKey(r._instance, r.host_id), hostNames);
  const table = useDataTable(rows, {
    search: (r) => [hostOf(r), r.domain, r.method, r.path, r.status ? String(r.status) : null, r.cause_name, r.cause, r.upstream_addr, r.message, r.request_id, showInstance ? r._instanceName : null],
    sorts: {
      time: { value: (r) => Date.parse(r.time), desc: true },
      host: hostOf,
      instance: (r) => r._instanceName,
      request: (r) => r.path,
      status: (r) => r.status || null,
      cause: (r) => r.cause_name || r.cause,
      duration: { value: (r) => (r.source === "request" ? r.request_ms : null), desc: true },
    },
    groups: [
      { key: "cause", label: "Group by cause", value: (r) => r.cause_name || r.cause },
      { key: "host", label: "Group by host", value: hostOf },
      ...(showInstance ? [instanceGroupOf<ErrorRow>()] : []),
    ],
    initial: { sort: { key: "time", dir: "desc" } },
    url: "r.",
  });
  return (
    <>
    <DataTableToolbar table={table} label="Search the loaded errors" placeholder="Search path, cause, upstream, message or request ID" />
    {table.empty ? <NoMatch table={table} what="errors" /> : (
    <Table>
      <THead>
        <tr>
          <SortTH table={table} sortKey="time">Time</SortTH>
          <SortTH table={table} sortKey="host">Host</SortTH>
          {showInstance && <SortTH table={table} sortKey="instance">Instance</SortTH>}
          <SortTH table={table} sortKey="request">Request</SortTH>
          <SortTH table={table} sortKey="status">Status</SortTH>
          <TH className="hidden sm:table-cell">Upstream status</TH>
          <SortTH table={table} sortKey="cause">Cause</SortTH>
          <TH className="hidden md:table-cell">Upstream address</TH>
          <TH className="hidden lg:table-cell">Message</TH>
          <TH className="hidden xl:table-cell">Request ID</TH>
          <SortTH table={table} sortKey="duration" className="text-right">Duration</SortTH>
        </tr>
      </THead>
      <TBody>
        <DataTableRows
          table={table}
          colSpan={10 + (showInstance ? 1 : 0)}
          row={(r) => {
          const ts = Date.parse(r.time);
          return (
            <TR key={`${r._instance ?? "local"}:${r.id}`}>
              <TD className="text-[13px] whitespace-nowrap tabular-nums" title={requestTimeFull(ts)}>
                {requestTime(ts, now)}
              </TD>
              <TD className="max-w-44 text-[13px]">
                <span className="flex items-center gap-1">
                  <span className={cn("min-w-0 truncate", r.host_id === "_" && "text-muted italic")} title={r.domain || undefined}>
                    {hostOf(r)}
                  </span>
                  <EditHostButton compact instance={r._instance} hostId={r.host_id} name={hostOf(r)} label="Fix host" />
                </span>
              </TD>
              {showInstance && (
                <TD className="max-w-32">
                  <span className="block truncate text-[13px]">{r._instanceName}</span>
                </TD>
              )}
              <TD className="max-w-64 font-mono text-[13px] sm:max-w-80">
                {r.path || r.method ? (
                  <span className="flex min-w-0 items-baseline gap-2">
                    <span className="shrink-0 text-xs text-muted">{r.method}</span>
                    <span className="min-w-0 truncate" title={r.path}>
                      {r.path}
                    </span>
                  </span>
                ) : (
                  <span className="font-sans text-muted">{sourceNames[r.source] ?? r.source}</span>
                )}
              </TD>
              <TD>
                {r.status ? (
                  <Badge tone={statusTone(r.status)} className="font-mono">
                    {r.status}
                  </Badge>
                ) : (
                  <span className="text-muted">–</span>
                )}
              </TD>
              <TD className="hidden font-mono text-[13px] tabular-nums sm:table-cell">{r.upstream_status || <span className="font-sans text-muted">–</span>}</TD>
              <TD className="max-w-48">
                <Badge tone="danger" className="max-w-full" title={r.cause}>
                  <span className="truncate">{r.cause_name || r.cause}</span>
                </Badge>
              </TD>
              <TD className="hidden max-w-48 font-mono text-[13px] md:table-cell">
                <span className="block truncate" title={r.upstream_addr}>
                  {r.upstream_addr || <span className="font-sans text-muted">–</span>}
                </span>
              </TD>
              <TD className="hidden max-w-sm min-w-60 text-[13px] text-muted lg:table-cell">
                <span className="line-clamp-2 [overflow-wrap:anywhere]" title={r.message}>
                  {r.message || "–"}
                </span>
              </TD>
              <TD className="hidden max-w-40 font-mono text-xs text-muted xl:table-cell">
                <span className="block truncate" title={r.request_id}>
                  {r.request_id || "–"}
                </span>
              </TD>
              <TD className="text-right text-[13px] whitespace-nowrap tabular-nums">{r.source === "request" ? fineMs(r.request_ms) : <span className="text-muted">–</span>}</TD>
            </TR>
          );
          }}
        />
      </TBody>
    </Table>
    )}
    </>
  );
}

/** /errors/raw: single errors of the range and filters, newest first, with "Load more". */
export function RawTab({
  params,
  filters,
  hostNames,
  selection,
  showInstance,
  onClear,
  onPages,
}: {
  params: Record<string, string>;
  filters: ErrorFilters;
  /** Host names by hostKey. */
  hostNames: Map<string, string> | null;
  /** A host filter narrows the page's selection to the host's instance. */
  selection: Selection | undefined;
  /** The Instance column (a controller with All selected). */
  showInstance: boolean;
  onClear: () => void;
  /** Number of loaded pages, so the page keeps the range while more than one is shown. */
  onPages: (n: number) => void;
}) {
  const result = useErrorRows(params, selection);
  const query = result.query;
  const pages = query.data?.pages.length ?? 0;
  useEffect(() => onPages(pages), [pages, onPages]);
  const rows = result.items;
  if (query.isPending) return <SkeletonRows rows={8} />;
  if (query.isError && rows.length === 0) {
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
  if (rows.length === 0)
    return (
      <>
        <InstanceBanners instances={result.instances} what="errors" />
        <NoErrors filters={filters} onClear={onClear} />
      </>
    );
  const reloading = query.isPlaceholderData;
  return (
    <>
      <InstanceBanners instances={result.instances} what="errors" />
      <div aria-busy={reloading || undefined} className={cn("transition-opacity", reloading && "opacity-60")}>
        <Rows rows={rows} hostNames={hostNames} now={query.dataUpdatedAt} showInstance={showInstance} />
      </div>
      <div className="mt-4 flex flex-wrap items-center gap-3 text-[13px] text-muted">
        <span>
          {formatNumber(rows.length)} {rows.length === 1 ? "error" : "errors"}
        </span>
        {result.hasMore ? (
          <Button variant="secondary" size="sm" onClick={result.loadMore} pending={result.loadingMore}>
            Load more
          </Button>
        ) : (
          <span>No older errors in this range.</span>
        )}
      </div>
      {query.isFetchNextPageError && <ProblemAlert className="mt-3" problem={toProblem(query.error)} />}
    </>
  );
}
