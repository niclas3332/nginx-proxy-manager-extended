import { useQueries } from "@tanstack/react-query";
import { BarChart3, Pause, Play, Radio, RotateCw, TriangleAlert } from "lucide-react";
import { useId, useMemo, useState } from "react";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, THead, TR } from "../../components/ui/table";
import { cn } from "../../lib/cn";
import { formatNumber } from "../../lib/format";
import { useCan } from "../auth/useMe";
import { useRunsOnTargets } from "../fleet/RunsOn";
import { analyticsSettingsQuery } from "../hosts/api";
import { selectionRef, useFleetInstances, useSelection, type Selection } from "../fleet/lists";
import { groupNotes } from "../fleet/notes";
import { limitBadge } from "../rules/model";
import { refusedHelp, refusedLabel } from "../threats/labels";
import { ProfileLink } from "../threats/ProfileLink";
import { liveParams, type FleetRequest } from "./api";
import { useBlockState, type BlockIndex } from "./blockState";
import { AnalyticsViews, BotsSelect } from "./components/AnalyticsNav";
import { FilterBar, HiddenTraffic } from "./components/FilterBar";
import { countryName } from "./isoNumeric";
import { domainLabel, durationText, longLivedKind } from "./labels";
import { requestClock, requestTimeFull, RequestDetail, statusTone } from "./RequestDetail";
import { filterSelection, queryString, useAnalyticsState, type AnalyticsParams, type AnalyticsState, type ChangeState, type Traffic } from "./state";
import { LIVE_MAX_ROWS, liveRowKey, useLiveStream, type LiveSource, type LiveStream } from "./useLiveStream";

const TOO_MANY = "too_many_live_streams";

const rateFmt = new Intl.NumberFormat("en-GB", { maximumFractionDigits: 1 });

// Left edge of a row in the color of its status class, so errors stand out while the list moves.
const edge: Record<string, string> = {
  ok: "border-l-ok",
  accent: "border-l-accent",
  warn: "border-l-warn",
  danger: "border-l-danger",
  neutral: "border-l-line",
};

// One fixed grid for the header and every row: columns never change width, rows never change height.
const grid =
  "grid grid-cols-[4.25rem_3rem_minmax(0,1fr)_4rem] items-center gap-x-3 sm:grid-cols-[4.75rem_3.25rem_3.75rem_minmax(0,12rem)_minmax(0,1fr)_4.5rem_2.75rem] lg:grid-cols-[4.75rem_3.25rem_3.75rem_minmax(0,14rem)_minmax(0,1fr)_4.5rem_2.75rem_9.5rem]";
// With several instances the domain column is followed by the instance name.
const gridInstance =
  "grid grid-cols-[4.25rem_3rem_minmax(0,1fr)_4rem] items-center gap-x-3 sm:grid-cols-[4.75rem_3.25rem_3.75rem_minmax(0,12rem)_minmax(0,1fr)_4.5rem_2.75rem] lg:grid-cols-[4.75rem_3.25rem_3.75rem_minmax(0,14rem)_minmax(0,1fr)_4.5rem_2.75rem_9.5rem_8rem]";

function StatusLine({ live }: { live: LiveStream }) {
  const { status, reconnecting } = live;
  let dot = "bg-muted";
  let text = "Connecting…";
  if (status === "open") {
    dot = "bg-ok motion-safe:animate-pulse";
    text = "Live";
  } else if (status === "paused") {
    dot = "bg-warn";
    text = reconnecting ? "Paused, reconnecting…" : "Paused";
  } else if (status === "closed") {
    dot = "bg-danger";
    text = "Stopped";
  } else if (reconnecting) {
    dot = "bg-warn motion-safe:animate-pulse";
    text = "Reconnecting…";
  }
  return (
    <div className="flex items-center gap-3 text-[13px]">
      <span className="inline-flex items-center gap-2 font-medium" role="status">
        <span className={cn("size-2 rounded-full", dot)} aria-hidden />
        {text}
      </span>
      <span className="text-muted tabular-nums" title="Requests per second over the last 10 seconds">
        {rateFmt.format(live.rate)} requests/s
      </span>
    </div>
  );
}

function LiveRow({ r, onOpen, showInstance, blocks }: { r: FleetRequest; onOpen: (r: FleetRequest) => void; showInstance: boolean; blocks: BlockIndex }) {
  const domain = r.domain === "_" ? domainLabel("_") : r.domain;
  const ipState = blocks.ip(r)?.state;
  return (
    <li className="relative animate-row-in">
      <button
        type="button"
        onClick={() => onOpen(r)}
        title={`${requestTimeFull(r.ts)}. Show all details`}
        className={cn(showInstance ? gridInstance : grid, "h-12 w-full border-l-2 px-3 text-left text-[13px] hover:bg-raised/60 sm:h-9", edge[statusTone(r.status)])}
      >
        <span className="tabular-nums text-muted">{requestClock(r.ts)}</span>
        <span>
          <Badge tone={statusTone(r.status)} className="px-1.5 font-mono">
            {r.status}
          </Badge>
        </span>
        <span className="hidden truncate font-mono text-xs text-muted sm:block">{r.method}</span>
        <span className="hidden truncate font-mono sm:block">{domain}</span>
        {/* Narrow screens: path on the first line, domain below (fixed height, so rows stay the same size). */}
        <span className="min-w-0 font-mono">
          <span className="block truncate">
            {r.blocked && (
              <span className="mr-1.5 rounded-full bg-danger-soft px-1.5 py-px font-sans text-[11px] font-medium text-danger" title={refusedHelp[r.blocked]}>
                {limitBadge(r.blocked) ?? `Refused: ${refusedLabel(r.blocked)}`}
              </span>
            )}
            {r.path}
            {r.query && <span className="text-muted">?{r.query}</span>}
          </span>
          <span className="block truncate text-xs text-muted sm:hidden">{domain}</span>
        </span>
        <span
          className={cn("text-right tabular-nums", r.long_lived && "text-muted")}
          title={r.long_lived ? `${longLivedKind(r.status)}: connection open, not a response time` : undefined}
        >
          {durationText(r)}
        </span>
        <span className="hidden text-muted sm:block" title={r.country ? countryName(r.country) : "Unknown country"}>
          {r.country || "–"}
        </span>
        {/* The address is drawn over this column outside the button (a link inside a button is not allowed). */}
        <span className="hidden lg:block" aria-hidden />
        {showInstance && <span className="hidden truncate text-xs text-muted lg:block">{r._instanceName}</span>}
      </button>
      <span
        className={cn(
          "pointer-events-none absolute inset-y-0 hidden w-[9.5rem] min-w-0 items-center truncate font-mono text-xs text-muted lg:flex",
          showInstance ? "right-[9.5rem]" : "right-3",
        )}
      >
        {ipState === "blocked" && <span className="mr-1 font-sans font-medium text-danger">Blocked</span>}
        {ipState === "was_blocked" && <span className="mr-1 font-sans font-medium text-warn">Was blocked</span>}
        {r.ip ? <ProfileLink ip={r.ip} instance={r._instance} className="pointer-events-auto block min-w-0 truncate" title={`${r.ip}: address profile`} /> : "–"}
      </span>
    </li>
  );
}

const segments: { value: Traffic; label: string; help: string }[] = [
  { value: "all", label: "All", help: "Every request, also from your own addresses, private networks and npme's checks" },
  { value: "remote", label: "Remote only", help: "Requests from other addresses" },
  { value: "local", label: "Local only", help: "Requests from your own addresses, private networks and npme's checks" },
];

/**
 * Segmented control of the traffic classes of the live view; none pressed = what Settings → Analytics hides on each
 * streamed instance (the server leaves those classes out, like the analytics queries). Below it the same "Own traffic
 * hidden — Show" line as on the analytics pages, while a streamed instance hides a class.
 */
function TrafficSegments({ state, onChange, sources }: { state: AnalyticsState; onChange: (next: AnalyticsState) => void; sources: LiveSource[] }) {
  const settings = useQueries({ queries: sources.map((s) => analyticsSettingsQuery(s.ref)) });
  // Until the settings are read the defaults apply: own traffic, special addresses and npme's checks are hidden.
  const hidden = settings.some((q) => !q.data || q.data.hide?.own !== false || q.data.hide?.special !== false || q.data.hide?.checks !== false);
  return (
    <div className="flex flex-wrap items-center gap-2">
      <div role="group" aria-label="Traffic" className="inline-flex rounded-lg border border-line bg-surface p-0.5">
        {segments.map((x) => (
          <button
            key={x.value}
            type="button"
            title={x.help}
            aria-pressed={state.traffic === x.value}
            onClick={() => onChange({ ...state, traffic: state.traffic === x.value ? "" : x.value })}
            className={cn("flex h-7 items-center rounded-md px-2.5 text-[13px] font-medium text-muted transition-colors hover:text-ink", state.traffic === x.value && "bg-raised text-ink")}
          >
            {x.label}
          </button>
        ))}
      </div>
      {state.traffic === "" && <HiddenTraffic state={state} hidden={hidden} onChange={onChange} />}
    </div>
  );
}

/** "Limited in this stream": per domain the rows a request rate (429) or a connection limit (503) refused. */
function LimitedTable({ rows, showInstance }: { rows: FleetRequest[]; showInstance: boolean }) {
  const list = useMemo(() => {
    const m = new Map<string, { domain: string; instance: string; rate: number; conn: number }>();
    for (const r of rows) {
      if (r.blocked !== "rate" && r.blocked !== "conn") continue;
      const k = `${r._instance ?? "local"}|${r.domain}`;
      const e = m.get(k) ?? { domain: r.domain === "_" ? domainLabel("_") : r.domain, instance: r._instanceName ?? "", rate: 0, conn: 0 };
      if (r.blocked === "rate") e.rate++;
      else e.conn++;
      m.set(k, e);
    }
    return [...m.entries()].sort((a, b) => b[1].rate + b[1].conn - (a[1].rate + a[1].conn));
  }, [rows]);
  const table = useDataTable(list, {
    sorts: {
      domain: ([, e]) => e.domain,
      instance: ([, e]) => e.instance,
      rate: { value: ([, e]) => e.rate, desc: true },
      conn: { value: ([, e]) => e.conn, desc: true },
    },
  });
  if (list.length === 0) return null;
  return (
    <section aria-labelledby="limited-title" className="space-y-2">
      <h2 id="limited-title" className="text-[15px] font-semibold">
        Limited in this stream
      </h2>
      <Table>
        <THead>
          <tr>
            <SortTH table={table} sortKey="domain">Domain</SortTH>
            {showInstance && <SortTH table={table} sortKey="instance">Instance</SortTH>}
            <SortTH table={table} sortKey="rate" className="text-right">Rate limited (429)</SortTH>
            <SortTH table={table} sortKey="conn" className="text-right">Upstream full (503)</SortTH>
          </tr>
        </THead>
        <TBody>
          {table.rows.map(([k, e]) => (
            <TR key={k}>
              <TD className="max-w-64 truncate font-mono text-[13px]">{e.domain}</TD>
              {showInstance && <TD className="max-w-32 truncate text-[13px]">{e.instance}</TD>}
              <TD className="text-right text-[13px] tabular-nums">{formatNumber(e.rate)}</TD>
              <TD className="text-right text-[13px] tabular-nums">{formatNumber(e.conn)}</TD>
            </TR>
          ))}
        </TBody>
      </Table>
    </section>
  );
}

function LiveView({
  params,
  sources,
  selection,
  state,
  onChange,
}: {
  params: AnalyticsParams;
  sources: LiveSource[];
  selection: Selection;
  state: AnalyticsState;
  onChange: ChangeState;
}) {
  const live = useLiveStream(params, sources);
  const showInstance = sources.length > 1;
  // Block state of the shown rows, looked up once the list stands still for 2 s.
  const blocks = useBlockState(live.rows, { selection, debounceMs: 2_000 });
  // Suggestions of the filter builder read the last 24 hours up to the time the view opened.
  const [now] = useState(() => Date.now());
  const [open, setOpen] = useState<{ r: FleetRequest; at: number } | null>(null);
  const ids = useId();
  const tooMany = live.problem?.code === TOO_MANY;

  return (
    <div className="space-y-4">
      <div className="space-y-3">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-3">
          <StatusLine live={live} />
          {live.status === "paused" ? (
            <Button size="sm" onClick={live.resume}>
              <Play aria-hidden />
              Resume
              {live.pending > 0 && <span className="tabular-nums">({formatNumber(live.pending)} new)</span>}
            </Button>
          ) : (
            <Button size="sm" variant="secondary" onClick={live.pause} disabled={live.status === "closed"}>
              <Pause aria-hidden />
              Pause
            </Button>
          )}
          <div className="sm:ml-auto">
            <BotsSelect state={state} onChange={onChange} id={`${ids}-bots`} />
          </div>
        </div>
        <TrafficSegments state={state} onChange={onChange} sources={sources} />
        <FilterBar state={state} now={now} onChange={onChange} trafficLine={false} />
        <p className="text-xs text-muted">
          Shows requests from the moment this page connects, so the time range does not apply here; the filters, the bots setting and the traffic choice do. The newest {LIVE_MAX_ROWS} stay
          on screen. Pause stops the list from moving; new requests are still counted.
        </p>
      </div>

      {live.status === "closed" && live.problem && (
        <div className="space-y-3">
          {tooMany ? (
            <div role="alert" className="flex gap-3 rounded-lg bg-warn-soft/60 px-3.5 py-3 text-sm">
              <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
              <div className="min-w-0 space-y-1">
                <p className="font-medium">Too many live views are open</p>
                <p className="text-[13px] text-muted">
                  At most 8 live views can be open at the same time, and at most 3 per user or token. Close a live view in another tab, or wait until one ends, then try again.
                </p>
              </div>
            </div>
          ) : (
            <ProblemAlert problem={live.problem} />
          )}
          <Button variant="secondary" size="sm" onClick={live.retry}>
            <RotateCw aria-hidden />
            Try again
          </Button>
        </div>
      )}
      {/* The same problem on several instances is shown once with their names. */}
      {live.status !== "closed" &&
        groupNotes(
          live.stopped.map((x) => ({
            name: x.name,
            text: x.problem.code === TOO_MANY ? "too many live views are open on this instance (at most 3 per user or token)." : (x.problem.detail ?? x.problem.code),
          })),
        ).map((g) => {
          const x = live.stopped.find((s) => s.name === g.names[0])!;
          return (
            <div key={g.text} className="space-y-2">
              <ProblemAlert problem={{ ...x.problem, detail: `${g.names.join(", ")}: ${g.text}` }} />
            </div>
          );
        })}
      {live.status !== "closed" && live.stopped.length > 0 && (
        <Button variant="secondary" size="sm" onClick={live.retry}>
          <RotateCw aria-hidden />
          Try again
        </Button>
      )}
      {live.status !== "closed" && live.stopped.length === 0 && live.problem && (
        <p role="status" className="rounded-lg bg-warn-soft/60 px-3.5 py-2.5 text-[13px]">
          {live.problem.detail || "The live stream is not available."} Trying again in a few seconds; the wait grows with each failed try, up to 30 seconds.
        </p>
      )}
      {live.dropped > 0 && (
        <p role="status" className="rounded-lg bg-warn-soft/60 px-3.5 py-2.5 text-[13px]">
          {formatNumber(live.dropped)} {live.dropped === 1 ? "request was" : "requests were"} left out because this page could not keep up. The request list has all of them.
        </p>
      )}

      <div className="overflow-hidden rounded-xl border border-line bg-surface">
        <div className={cn(showInstance ? gridInstance : grid, "h-8 border-b border-l-2 border-line border-l-transparent bg-raised/50 px-3 text-xs font-medium text-muted")} aria-hidden>
          <span>Time</span>
          <span>Status</span>
          <span className="hidden sm:block">Method</span>
          <span className="hidden sm:block">Domain</span>
          <span>
            <span className="sm:hidden">Request</span>
            <span className="hidden sm:inline">Path</span>
          </span>
          <span className="text-right">Time taken</span>
          <span className="hidden sm:block">Country</span>
          <span className="hidden lg:block">IP address</span>
          {showInstance && <span className="hidden lg:block">Instance</span>}
        </div>
        {live.rows.length === 0 ? (
          <div className="px-6 py-12 text-center">
            <Radio className="mx-auto mb-3 size-5 text-muted" aria-hidden />
            <p className="text-[15px] font-semibold">{live.status === "open" ? "Waiting for requests" : live.status === "closed" ? "Not connected" : "Connecting…"}</p>
            <p className="mx-auto mt-1 max-w-md text-sm text-muted">
              New requests to your hosts that match the filters appear here within a few seconds of nginx answering them.
            </p>
          </div>
        ) : (
          <ul className={cn("divide-y divide-line/70", live.status === "paused" && "opacity-80")} aria-label="Live requests, newest first">
            {live.rows.map((r) => (
              <LiveRow key={liveRowKey(r)} r={r} showInstance={showInstance} blocks={blocks} onOpen={(row) => setOpen({ r: row, at: Date.now() })} />
            ))}
          </ul>
        )}
      </div>
      <LimitedTable rows={live.rows} showInstance={showInstance} />
      <RequestDetail request={open?.r ?? null} now={open?.at ?? 0} onClose={() => setOpen(null)} blocks={blocks} />
    </div>
  );
}

/** Requests as they arrive (spec §6.4), over Server-Sent Events, with the filters of the analytics URL. */
export function LivePage() {
  const can = useCan();
  const [state, setState] = useAnalyticsState();
  const params = liveParams(state);
  const fleet = useFleetInstances();
  const sel = useSelection();
  const targets = useRunsOnTargets();
  // One stream per instance: All = this instance and every online one (at most 10), else the selected instance (a
  // host filter narrows it to the host's instance).
  const one = filterSelection(state.filters) ?? sel.value;
  const sources: LiveSource[] = !fleet.isController
    ? [{ ref: null, name: "" }]
    : one === "all"
      ? targets.slice(0, 10)
      : [targets.find((t) => t.ref === selectionRef(one)) ?? { ref: selectionRef(one) ?? null, name: fleet.nameOf(selectionRef(one) ?? null) }];
  const key = `${queryString(params)}|${sources.map((s) => s.ref ?? "local").join(",")}`;
  // All: the instances without a stream (above the 10, offline or of another npme version), named so none goes missing.
  const leftOut = fleet.isController && one === "all" ? targets.slice(10).map((t) => t.name) : [];
  const unreachable = fleet.isController && one === "all" ? fleet.instances.filter((i) => !targets.some((t) => t.ref === i.id)).map((i) => i.name) : [];
  const header = <PageHeader title="Live" description="Requests to your hosts as nginx answers them, newest at the top. Click a row for all its details." actions={<AnalyticsViews state={state} />} />;

  if (!can("analytics:read", "any")) {
    return (
      <>
        {header}
        <EmptyState icon={<BarChart3 />} title="No access to analytics" description="Your account or token needs the analytics:read permission." />
      </>
    );
  }
  return (
    <>
      {header}
      {(leftOut.length > 0 || unreachable.length > 0) && (
        <p role="note" className="mb-4 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-[13px]">
          {leftOut.length > 0 && `Live shows at most 10 instances at once, so ${leftOut.join(", ")} ${leftOut.length === 1 ? "is" : "are"} not shown; pick one in the instance selector to watch it. `}
          {unreachable.length > 0 && `${unreachable.join(", ")} ${unreachable.length === 1 ? "is" : "are"} offline or ${unreachable.length === 1 ? "runs" : "run"} another npme version, so ${unreachable.length === 1 ? "it has" : "they have"} no live view here.`}
        </p>
      )}
      {/* Other filters: a new stream with an empty list. */}
      <LiveView key={key} params={params} sources={sources} selection={one} state={state} onChange={setState} />
    </>
  );
}
