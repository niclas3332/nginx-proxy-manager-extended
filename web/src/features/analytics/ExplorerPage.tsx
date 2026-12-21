import { BarChart3, Info, ListFilter, RotateCw } from "lucide-react";
import { useCallback, useId, useState, type ReactNode } from "react";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { SkeletonRows } from "../../components/ui/skeleton";
import { SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { cn } from "../../lib/cn";
import { formatBytes, formatDateTime, formatNumber } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { ProfileLink } from "../threats/ProfileLink";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { useFleetInstances, useSelection, rowKey } from "../fleet/lists";
import { AnalyticsOff } from "../settings/AnalyticsSettingsForm";
import {
  analyticsOff,
  noAnswer,
  useRawDays,
  useRequests,
  type FleetRequest,
} from "./api";
import { useBlockState, type BlockIndex } from "./blockState";
import { AnalyticsViews, BotsSelect, CsvLink } from "./components/AnalyticsNav";
import {
  AddressBadge,
  RefusedBadge,
  RowBlockMenu,
  UABadge,
} from "./components/BlockBadges";
import { FilterBar } from "./components/FilterBar";
import { RangePicker } from "./components/RangePicker";
import { fieldNames, type CondField } from "./conds";
import { countryName } from "./isoNumeric";
import {
  condValueLabel,
  deviceLabel,
  domainLabel,
  durationText,
  longLivedKind,
} from "./labels";
import {
  requestTime,
  requestTimeFull,
  RequestDetail,
  statusTone,
} from "./RequestDetail";
import {
  cleanFilter,
  clearFilters,
  DAY_MS,
  filterSelection,
  hasFilters,
  isValue,
  resolveRange,
  toggleIs,
  useAnalyticsNow,
  useAnalyticsState,
  type AnalyticsState,
  type SetOpts,
} from "./state";

type Change = (next: AnalyticsState) => void;

/**
 * A value of a row that filters by itself on click (an "is" condition; a second click removes it). Values the
 * filter cannot take (empty, too long) are plain text.
 */
export function FilterValue({
  k,
  value,
  state,
  onChange,
  children,
  className,
}: {
  k: CondField;
  value: string;
  state: AnalyticsState;
  onChange: Change;
  children?: ReactNode;
  className?: string;
}) {
  const v = cleanFilter(k, value);
  const content = children ?? (value || "–");
  if (v === undefined)
    return <span className={cn("block truncate", className)}>{content}</span>;
  const active = isValue(state, k) === v;
  const label = condValueLabel(k, v);
  return (
    <button
      type="button"
      aria-pressed={active}
      title={
        active
          ? `Remove filter ${fieldNames[k]} ${label}`
          : `Show only ${fieldNames[k]}: ${label}`
      }
      onClick={() => onChange(toggleIs(state, k, v))}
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

type Row = FleetRequest;

function Rows({
  rows,
  state,
  onChange,
  now,
  onOpen,
  showInstance,
  blocks,
}: {
  rows: Row[];
  state: AnalyticsState;
  onChange: Change;
  now: number;
  onOpen: (r: Row) => void;
  showInstance: boolean;
  blocks: BlockIndex;
}) {
  // The filters above ask the server; the column headers sort the loaded requests (newest first by default).
  const table = useDataTable(rows, {
    sorts: {
      time: { value: (r) => r.ts, desc: true },
      instance: (r) => r._instanceName ?? "",
      domain: (r) => r.domain,
      request: (r) => r.path,
      status: (r) => r.status,
      taken: { value: (r) => (r.long_lived ? null : r.request_ms), desc: true },
      sent: { value: (r) => r.bytes_out, desc: true },
      ip: (r) => r.ip || null,
      country: (r) => r.country || null,
    },
    // No URL sync: useAnalyticsState rewrites the URL to its canonical form, which would drop the table's parameters.
    initial: { sort: { key: "time", dir: "desc" } },
  });
  return (
    <Table>
      <THead>
        <tr>
          <SortTH table={table} sortKey="time">
            Time
          </SortTH>
          {showInstance && (
            <SortTH table={table} sortKey="instance">
              Instance
            </SortTH>
          )}
          <SortTH table={table} sortKey="domain">
            Domain
          </SortTH>
          <SortTH table={table} sortKey="request">
            Request
          </SortTH>
          <SortTH table={table} sortKey="status">
            Status
          </SortTH>
          <SortTH table={table} sortKey="taken" className="text-right">
            Time taken
          </SortTH>
          <SortTH
            table={table}
            sortKey="sent"
            className="hidden text-right sm:table-cell"
          >
            Sent
          </SortTH>
          <SortTH table={table} sortKey="ip">
            IP address
          </SortTH>
          <SortTH table={table} sortKey="country">
            Country
          </SortTH>
          <TH className="hidden md:table-cell">Browser, OS, device</TH>
          <TH className="hidden xl:table-cell">Referrer</TH>
          <TH className="w-9">
            <span className="sr-only">Actions</span>
          </TH>
        </tr>
      </THead>
      <TBody>
        {table.rows.map((r) => (
          <TR
            key={rowKey(
              r as Row & {
                id: number;
                _instance: string | null;
                _instanceName: string;
              },
            )}
          >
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
            {showInstance && (
              <TD className="max-w-40 truncate text-[13px] whitespace-nowrap">
                {r._instanceName}
              </TD>
            )}
            <TD className="max-w-60 font-mono text-[13px] whitespace-nowrap">
              <FilterValue
                k="domain"
                value={r.domain}
                state={state}
                onChange={onChange}
              >
                {r.domain === "_" ? (
                  <span className="text-muted italic">{domainLabel("_")}</span>
                ) : (
                  r.domain
                )}
              </FilterValue>
            </TD>
            <TD className="max-w-72 font-mono text-[13px]">
              <span className="flex min-w-0 items-baseline gap-2">
                <span className="shrink-0 text-xs text-muted">{r.method}</span>
                <FilterValue
                  k="path"
                  value={r.path}
                  state={state}
                  onChange={onChange}
                  className="min-w-0"
                >
                  {r.path}
                  {r.query && <span className="text-muted">?{r.query}</span>}
                </FilterValue>
              </span>
            </TD>
            <TD>
              <span className="flex items-center gap-1.5 whitespace-nowrap">
                <FilterValue
                  k="status"
                  value={String(r.status)}
                  state={state}
                  onChange={onChange}
                  className="mx-0 w-fit px-0 hover:bg-transparent"
                >
                  <Badge tone={statusTone(r.status)} className="font-mono">
                    {r.status}
                  </Badge>
                </FilterValue>
                <RefusedBadge blocked={r.blocked} />
              </span>
            </TD>
            <TD
              className={cn(
                "text-right text-[13px] whitespace-nowrap tabular-nums",
                r.long_lived && "text-muted",
              )}
              title={
                r.long_lived
                  ? `${longLivedKind(r.status)}: connection open, not a response time`
                  : undefined
              }
            >
              {durationText(r)}
            </TD>
            <TD
              className="hidden text-right text-[13px] whitespace-nowrap tabular-nums sm:table-cell"
              title={`${formatNumber(r.bytes_out)} bytes`}
            >
              {formatBytes(r.bytes_out)}
            </TD>
            <TD className="max-w-60 font-mono text-[13px] whitespace-nowrap">
              {r.ip ? (
                <span className="flex min-w-0 items-center gap-1.5">
                  <FilterValue
                    k="ip"
                    value={r.ip}
                    state={state}
                    onChange={onChange}
                    className="min-w-0"
                  />
                  <ProfileLink
                    ip={r.ip}
                    instance={r._instance}
                    className="shrink-0 text-muted"
                    title={`${r.ip}: address profile (location, network, blocks, traffic)`}
                  >
                    <Info className="size-3.5" aria-hidden />
                    <span className="sr-only">Address profile of {r.ip}</span>
                  </ProfileLink>
                  <AddressBadge
                    ip={r.ip}
                    info={blocks.ip(r)}
                    instance={r._instance}
                  />
                </span>
              ) : (
                <span
                  className="text-muted"
                  title="Not stored (privacy level of the host)"
                >
                  –
                </span>
              )}
            </TD>
            <TD className="whitespace-nowrap text-[13px]">
              {r.country ? (
                <FilterValue
                  k="country"
                  value={r.country}
                  state={state}
                  onChange={onChange}
                >
                  <span title={countryName(r.country)}>{r.country}</span>
                </FilterValue>
              ) : (
                <span className="text-muted">–</span>
              )}
            </TD>
            <TD className="hidden max-w-52 text-[13px] whitespace-nowrap md:table-cell">
              <span className="flex min-w-0 items-baseline gap-1.5">
                {r.browser ? (
                  <FilterValue
                    k="browser"
                    value={r.browser}
                    state={state}
                    onChange={onChange}
                    className="min-w-0 shrink"
                  />
                ) : (
                  <span className="text-muted">–</span>
                )}
                <span className="truncate text-xs text-muted">
                  {[r.os, r.device && deviceLabel(r.device)]
                    .filter(Boolean)
                    .join(", ")}
                </span>
                <UABadge match={blocks.ua(r)} instance={r._instance} />
              </span>
            </TD>
            <TD className="hidden max-w-48 font-mono text-[13px] whitespace-nowrap xl:table-cell">
              {r.referrer_domain ? (
                <FilterValue
                  k="referrer_domain"
                  value={r.referrer_domain}
                  state={state}
                  onChange={onChange}
                />
              ) : (
                <span className="text-muted">–</span>
              )}
            </TD>
            <TD className="w-9 py-0">
              {r.ip && (
                <RowBlockMenu
                  ip={r.ip}
                  instance={r._instance}
                  info={blocks.ip(r)}
                />
              )}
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
  // Relative ranges include the current minute; a filter change in a new minute moves them forward, as on the overview.
  const { now, refresh, freshen, reset } = useAnalyticsNow();
  const [open, setOpen] = useState<Row | null>(null);
  const ids = useId();
  const fleet = useFleetInstances();
  const sel = useSelection();
  const result = useRequests(state, now);
  const requests = result.query;
  const days = useRawDays(state);
  const showInstance = fleet.isController && sel.value === "all";
  // Block state of the addresses and user agents of the loaded rows (one lookup per page of rows).
  const blocks = useBlockState(result.items, {
    selection: filterSelection(state.filters),
  });
  // A controller whose instances all failed has no query error; a problem from the instances stands in for it.
  const error =
    requests.error ??
    (result.items.length === 0 && !requests.isPending
      ? noAnswer(result.instances)
      : null);

  const change = useCallback(
    (next: AnalyticsState, opts?: SetOpts) => {
      if (
        next.range !== state.range ||
        next.from !== state.from ||
        next.to !== state.to
      )
        reset();
      else freshen();
      setState(next, opts);
    },
    [setState, reset, freshen, state.range, state.from, state.to],
  );

  const header = (
    <PageHeader
      title="Requests"
      description="Single stored requests, newest first. Click a value to filter by it, or the time to see every detail."
      actions={<AnalyticsViews state={state} />}
    />
  );

  if (!can("analytics:read", "any")) {
    return (
      <>
        {header}
        <EmptyState
          icon={<BarChart3 />}
          title="No access to analytics"
          description="Your account or token needs the analytics:read permission."
        />
      </>
    );
  }
  if (analyticsOff(requests.error, result.instances)) {
    return (
      <>
        {header}
        <AnalyticsOff hint={toProblem(requests.error).hint} />
      </>
    );
  }

  const rows: Row[] = result.items;
  const filtered = hasFilters(state);
  const { from } = resolveRange(state, now);
  const oldest = days !== undefined ? now - days * DAY_MS : undefined;
  const reloading = requests.isPlaceholderData;

  let body: ReactNode;
  if (requests.isPending) {
    body = <SkeletonRows rows={10} />;
  } else if (error && rows.length === 0) {
    body = (
      <div className="space-y-3">
        <ProblemAlert problem={toProblem(error)} />
        <Button
          variant="secondary"
          size="sm"
          onClick={() => requests.refetch()}
          pending={requests.isFetching}
        >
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
          <Button
            variant="secondary"
            onClick={() => change(clearFilters(state))}
          >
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
        {requests.isError && !requests.isFetchNextPageError && (
          <ProblemAlert className="mb-3" problem={toProblem(requests.error)} />
        )}
        <div
          aria-busy={reloading || undefined}
          className={cn("transition-opacity", reloading && "opacity-60")}
        >
          <Rows
            rows={rows}
            state={state}
            onChange={change}
            now={now}
            onOpen={setOpen}
            showInstance={showInstance}
            blocks={blocks}
          />
        </div>
        <div className="mt-4 flex flex-wrap items-center gap-3 text-[13px] text-muted">
          <span>
            {formatNumber(rows.length)}{" "}
            {rows.length === 1 ? "request" : "requests"}
          </span>
          {result.hasMore ? (
            <Button
              variant="secondary"
              size="sm"
              onClick={result.loadMore}
              pending={result.loadingMore}
            >
              Load more
            </Button>
          ) : (
            <span>No older requests in this range.</span>
          )}
        </div>
        {requests.isFetchNextPageError && (
          <ProblemAlert className="mt-3" problem={toProblem(requests.error)} />
        )}
      </>
    );
  }

  return (
    <>
      {header}
      <InstanceBanners instances={result.instances} what="requests" />
      <div className="space-y-5">
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-x-5 gap-y-3">
            <RangePicker state={state} onChange={change} now={now} />
            <BotsSelect state={state} onChange={change} id={`${ids}-bots`} />
            <div className="flex items-center gap-2 sm:ml-auto">
              <CsvLink state={state} now={now} />
              <Button
                variant="ghost"
                size="icon"
                aria-label="Refresh now"
                title="Refresh now"
                onClick={refresh}
              >
                <RotateCw
                  className={
                    requests.isFetching && !requests.isFetchingNextPage
                      ? "animate-spin"
                      : undefined
                  }
                  aria-hidden
                />
              </Button>
            </div>
          </div>
          <FilterBar
            state={state}
            now={now}
            onChange={change}
            hidden={result.hidden}
            rawNote={
              days !== undefined ? `which are kept for ${days} days` : undefined
            }
          />
          {oldest !== undefined && from < oldest && (
            <p className="text-xs text-muted">
              Single requests are kept for {days} days, so this list goes back
              to {formatDateTime(oldest)} only.
            </p>
          )}
        </div>
        {body}
      </div>
      <RequestDetail
        request={open}
        now={now}
        onClose={() => setOpen(null)}
        blocks={blocks}
      />
    </>
  );
}
