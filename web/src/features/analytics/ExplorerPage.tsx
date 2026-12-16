import { useQueryClient } from "@tanstack/react-query";
import { BarChart3, ListFilter, RotateCw } from "lucide-react";
import { useCallback, useId, useState, type ReactNode } from "react";
import { qk } from "../../api/keys";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { SkeletonRows } from "../../components/ui/skeleton";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { cn } from "../../lib/cn";
import { formatBytes, formatDateTime, formatNumber } from "../../lib/format";
import { problemCode, toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { useAnalyticsSettings } from "../hosts/api";
import { AnalyticsOff } from "../settings/AnalyticsSettingsForm";
import { OFF, useRequests, type AnalyticsRequest } from "./api";
import { AnalyticsViews, BotsSelect, CsvLink } from "./components/AnalyticsNav";
import { FilterBar } from "./components/FilterBar";
import { RangePicker } from "./components/RangePicker";
import { countryName } from "./isoNumeric";
import { deviceLabel, domainLabel, filterNames, filterValueLabel, fineMs } from "./labels";
import { requestTime, requestTimeFull, RequestDetail, statusTone } from "./RequestDetail";
import { cleanFilter, DAY_MS, MINUTE_MS, resolveRange, useAnalyticsState, withFilter, withoutFilter, type AnalyticsState, type FilterKey } from "./state";

type Change = (next: AnalyticsState) => void;

/**
 * A value of a row that filters by itself on click (a second click removes the filter). Values the filter cannot
 * take (empty, too long) are plain text.
 */
export function FilterValue({
  k,
  value,
  state,
  onChange,
  children,
  className,
}: {
  k: FilterKey;
  value: string;
  state: AnalyticsState;
  onChange: Change;
  children?: ReactNode;
  className?: string;
}) {
  const v = cleanFilter(k, value);
  const content = children ?? (value || "–");
  if (v === undefined) return <span className={cn("block truncate", className)}>{content}</span>;
  const active = state.filters[k] === v;
  const label = filterValueLabel(k, v);
  return (
    <button
      type="button"
      aria-pressed={active}
      title={active ? `Remove filter ${filterNames[k]} ${label}` : `Show only ${filterNames[k]}: ${label}`}
      onClick={() => onChange(active ? withoutFilter(state, k) : withFilter(state, k, v))}
      className={cn(
        "-mx-1 block max-w-full truncate rounded px-1 text-left decoration-accent/60 underline-offset-2 hover:bg-raised hover:underline",
        active && "bg-accent-soft/70",
        className,
      )}
    >
      {content}
    </button>
  );
}

function Rows({ rows, state, onChange, now, onOpen }: { rows: AnalyticsRequest[]; state: AnalyticsState; onChange: Change; now: number; onOpen: (r: AnalyticsRequest) => void }) {
  return (
    <Table>
      <THead>
        <tr>
          <TH>Time</TH>
          <TH>Domain</TH>
          <TH>Request</TH>
          <TH>Status</TH>
          <TH className="text-right">Time taken</TH>
          <TH className="hidden text-right sm:table-cell">Sent</TH>
          <TH>IP address</TH>
          <TH>Country</TH>
          <TH className="hidden md:table-cell">Browser, OS, device</TH>
          <TH className="hidden xl:table-cell">Referrer</TH>
        </tr>
      </THead>
      <TBody>
        {rows.map((r) => (
          <TR key={r.id}>
            <TD className="whitespace-nowrap">
              <button
                type="button"
                onClick={() => onOpen(r)}
                title={`${requestTimeFull(r.ts)}. Show all details`}
                className="rounded text-left text-[13px] tabular-nums text-accent hover:underline"
              >
                {requestTime(r.ts, now)}
              </button>
            </TD>
            <TD className="max-w-60 font-mono text-[13px] whitespace-nowrap">
              <FilterValue k="domain" value={r.domain} state={state} onChange={onChange}>
                {r.domain === "_" ? <span className="text-muted italic">{domainLabel("_")}</span> : r.domain}
              </FilterValue>
            </TD>
            <TD className="max-w-72 font-mono text-[13px]">
              <span className="flex min-w-0 items-baseline gap-2">
                <span className="shrink-0 text-xs text-muted">{r.method}</span>
                <FilterValue k="path" value={r.path} state={state} onChange={onChange} className="min-w-0">
                  {r.path}
                  {r.query && <span className="text-muted">?{r.query}</span>}
                </FilterValue>
              </span>
            </TD>
            <TD>
              <FilterValue k="status" value={String(r.status)} state={state} onChange={onChange} className="mx-0 w-fit px-0 hover:bg-transparent">
                <Badge tone={statusTone(r.status)} className="font-mono">
                  {r.status}
                </Badge>
              </FilterValue>
            </TD>
            <TD className="text-right text-[13px] whitespace-nowrap tabular-nums">{fineMs(r.request_ms)}</TD>
            <TD className="hidden text-right text-[13px] whitespace-nowrap tabular-nums sm:table-cell" title={`${formatNumber(r.bytes_out)} bytes`}>
              {formatBytes(r.bytes_out)}
            </TD>
            <TD className="max-w-60 font-mono text-[13px] whitespace-nowrap">
              {r.ip ? (
                <FilterValue k="ip" value={r.ip} state={state} onChange={onChange} />
              ) : (
                <span className="text-muted" title="Not stored (privacy level of the host)">
                  –
                </span>
              )}
            </TD>
            <TD className="whitespace-nowrap text-[13px]">
              {r.country ? (
                <FilterValue k="country" value={r.country} state={state} onChange={onChange}>
                  <span title={countryName(r.country)}>{r.country}</span>
                </FilterValue>
              ) : (
                <span className="text-muted">–</span>
              )}
            </TD>
            <TD className="hidden max-w-52 text-[13px] whitespace-nowrap md:table-cell">
              <span className="flex min-w-0 items-baseline gap-1.5">
                {r.browser ? <FilterValue k="browser" value={r.browser} state={state} onChange={onChange} className="min-w-0 shrink" /> : <span className="text-muted">–</span>}
                <span className="truncate text-xs text-muted">{[r.os, r.device && deviceLabel(r.device)].filter(Boolean).join(", ")}</span>
              </span>
            </TD>
            <TD className="hidden max-w-48 font-mono text-[13px] whitespace-nowrap xl:table-cell">
              {r.referrer_domain ? <FilterValue k="referrer_domain" value={r.referrer_domain} state={state} onChange={onChange} /> : <span className="text-muted">–</span>}
            </TD>
          </TR>
        ))}
      </TBody>
    </Table>
  );
}

/** Single stored requests (spec §6.4): same URL filters as the overview, cursor paging, details, CSV export. */
export function ExplorerPage() {
  const can = useCan();
  const [state, setState] = useAnalyticsState();
  const [now, setNow] = useState(() => Date.now());
  const [open, setOpen] = useState<AnalyticsRequest | null>(null);
  const qc = useQueryClient();
  const ids = useId();
  // Relative ranges end at the start of the next minute (resolveRange floors "now" to the minute), so the list and the
  // CSV include the requests of the current minute.
  const end = Math.floor(now / MINUTE_MS) * MINUTE_MS + MINUTE_MS;
  const requests = useRequests(state, end);
  const days = useAnalyticsSettings().data?.raw_retention_days;

  const change = useCallback(
    (next: AnalyticsState) => {
      if (next.range !== state.range || next.from !== state.from || next.to !== state.to) setNow(Date.now());
      setState(next);
    },
    [setState, state.range, state.from, state.to],
  );

  const refresh = () => {
    setNow(Date.now());
    void qc.invalidateQueries({ queryKey: qk.analytics });
  };

  const header = <PageHeader title="Requests" description="Single stored requests, newest first. Click a value to filter by it, or the time to see every detail." actions={<AnalyticsViews state={state} />} />;

  if (!can("analytics:read")) {
    return (
      <>
        {header}
        <EmptyState icon={<BarChart3 />} title="No access to analytics" description="Your account or token needs the analytics:read permission." />
      </>
    );
  }
  if (problemCode(requests.error) === OFF) {
    return (
      <>
        {header}
        <AnalyticsOff hint={toProblem(requests.error).hint} />
      </>
    );
  }

  const rows = requests.data?.pages.flatMap((p) => p.items ?? []) ?? [];
  const filtered = Object.keys(state.filters).length > 0 || state.bots !== "include";
  const { from } = resolveRange(state, end);
  const oldest = days !== undefined ? now - days * DAY_MS : undefined;
  const reloading = requests.isPlaceholderData;

  let body: ReactNode;
  if (requests.isPending) {
    body = <SkeletonRows rows={10} />;
  } else if (requests.isError && rows.length === 0) {
    body = (
      <div className="space-y-3">
        <ProblemAlert problem={toProblem(requests.error)} />
        <Button variant="secondary" size="sm" onClick={() => requests.refetch()} pending={requests.isFetching}>
          <RotateCw aria-hidden />
          Try again
        </Button>
      </div>
    );
  } else if (rows.length === 0) {
    body = filtered ? (
      <EmptyState
        icon={<ListFilter />}
        title="No requests match these filters"
        description="Try a longer range or remove a filter."
        action={
          <Button variant="secondary" onClick={() => change({ ...state, bots: "include", filters: {} })}>
            Clear filters
          </Button>
        }
      />
    ) : (
      <EmptyState
        icon={<ListFilter />}
        title="No requests in this range"
        description="Requests to your hosts show up here a few seconds after nginx answers them. Choose a longer range, or open the live view to watch new ones arrive."
      />
    );
  } else {
    body = (
      <>
        {requests.isError && !requests.isFetchNextPageError && <ProblemAlert className="mb-3" problem={toProblem(requests.error)} />}
        <div aria-busy={reloading || undefined} className={cn("transition-opacity", reloading && "opacity-60")}>
          <Rows rows={rows} state={state} onChange={change} now={now} onOpen={setOpen} />
        </div>
        <div className="mt-4 flex flex-wrap items-center gap-3 text-[13px] text-muted">
          <span>
            {formatNumber(rows.length)} {rows.length === 1 ? "request" : "requests"}
          </span>
          {requests.hasNextPage ? (
            <Button variant="secondary" size="sm" onClick={() => requests.fetchNextPage()} pending={requests.isFetchingNextPage}>
              Load more
            </Button>
          ) : (
            <span>No older requests in this range.</span>
          )}
        </div>
        {requests.isFetchNextPageError && <ProblemAlert className="mt-3" problem={toProblem(requests.error)} />}
      </>
    );
  }

  return (
    <>
      {header}
      <div className="space-y-5">
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-x-5 gap-y-3">
            <RangePicker state={state} onChange={change} now={now} />
            <BotsSelect state={state} onChange={change} id={`${ids}-bots`} />
            <div className="flex items-center gap-2 sm:ml-auto">
              <CsvLink state={state} now={end} />
              <Button variant="ghost" size="icon" aria-label="Refresh now" title="Refresh now" onClick={refresh}>
                <RotateCw className={requests.isFetching && !requests.isFetchingNextPage ? "animate-spin" : undefined} aria-hidden />
              </Button>
            </div>
          </div>
          <FilterBar state={state} onChange={change} />
          {oldest !== undefined && from < oldest && (
            <p className="text-xs text-muted">
              Single requests are kept for {days} days, so this list goes back to {formatDateTime(oldest)} only.
            </p>
          )}
        </div>
        {body}
      </div>
      <RequestDetail request={open} now={now} onClose={() => setOpen(null)} />
    </>
  );
}
