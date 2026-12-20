import { RotateCw } from "lucide-react";
import { useEffect } from "react";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { SkeletonRows } from "../../components/ui/skeleton";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { cn } from "../../lib/cn";
import { formatNumber } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { fineMs } from "../analytics/labels";
import { requestTime, requestTimeFull, statusTone } from "../analytics/RequestDetail";
import { InstanceBanners } from "../fleet/InstanceBanners";
import type { Selection, Tagged } from "../fleet/lists";
import { useErrorRows } from "./api";
import { NoErrors } from "./GroupsTab";
import { hostKey, hostLabel, type ErrorFilters, type ErrorRow } from "./model";

const sourceNames: Record<string, string> = { stream: "stream", system: "system" };

function Rows({ rows, hostNames, now, showInstance }: { rows: Tagged<ErrorRow>[]; hostNames: Map<string, string> | null; now: number; showInstance: boolean }) {
  return (
    <Table>
      <THead>
        <tr>
          <TH>Time</TH>
          <TH>Host</TH>
          {showInstance && <TH>Instance</TH>}
          <TH>Request</TH>
          <TH>Status</TH>
          <TH className="hidden sm:table-cell">Upstream status</TH>
          <TH>Cause</TH>
          <TH className="hidden md:table-cell">Upstream address</TH>
          <TH className="hidden lg:table-cell">Message</TH>
          <TH className="hidden xl:table-cell">Request ID</TH>
          <TH className="text-right">Duration</TH>
        </tr>
      </THead>
      <TBody>
        {rows.map((r) => {
          const ts = Date.parse(r.time);
          return (
            <TR key={`${r._instance ?? "local"}:${r.id}`}>
              <TD className="text-[13px] whitespace-nowrap tabular-nums" title={requestTimeFull(ts)}>
                {requestTime(ts, now)}
              </TD>
              <TD className="max-w-40 text-[13px]">
                <span className={cn("block truncate", r.host_id === "_" && "text-muted italic")} title={r.domain || undefined}>
                  {hostLabel(r.host_id === "_" ? "_" : hostKey(r._instance, r.host_id), hostNames)}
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
        })}
      </TBody>
    </Table>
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
