import { ChevronRight, History, RotateCw } from "lucide-react";
import { Fragment, useState } from "react";
import { EmptyState } from "../../components/EmptyState";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge, type BadgeTone } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Select } from "../../components/ui/select";
import { SkeletonRows } from "../../components/ui/skeleton";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { cn } from "../../lib/cn";
import { formatDateTime } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { rowKey, useFleetInstances, useSelection } from "../fleet/lists";
import {
  useEventTypes,
  useNotifyEvents,
  type NotifyDelivery,
  type NotifyEvent,
} from "./api";

const anyType = "any";

const severityTone = (s: string): BadgeTone =>
  s === "critical" ? "danger" : s === "warning" ? "warn" : "neutral";
const statusTone = (s: string): BadgeTone =>
  s === "sent"
    ? "ok"
    : s === "failed"
      ? "danger"
      : s === "suppressed"
        ? "warn"
        : "neutral";

function Delivery({ d }: { d: NotifyDelivery }) {
  return (
    <li className="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-[13px]">
      <span className="font-medium">{d.channel_name || d.channel_type}</span>
      <Badge tone={statusTone(d.status)}>{d.status}</Badge>
      {d.reason && (
        <span className="text-muted">{d.reason.replaceAll("_", " ")}</span>
      )}
      {d.rule_name && <span className="text-muted">Rule: {d.rule_name}</span>}
      <span className="text-muted">
        {d.attempts} {d.attempts === 1 ? "attempt" : "attempts"}
      </span>
      {d.last_error && (
        <span className="min-w-0 break-words text-danger">{d.last_error}</span>
      )}
    </li>
  );
}

function Details({ e }: { e: NotifyEvent }) {
  const fields = Object.entries(e.fields ?? {});
  const deliveries = e.deliveries ?? [];
  return (
    <div className="space-y-3">
      {e.message && (
        <p className="text-sm break-words whitespace-pre-wrap">{e.message}</p>
      )}
      {fields.length > 0 && (
        <dl className="grid grid-cols-[minmax(6rem,auto)_1fr] gap-x-4 gap-y-1 text-[13px]">
          {fields.map(([k, v]) => (
            <Fragment key={k}>
              <dt className="font-mono text-muted">{k}</dt>
              <dd className="min-w-0 break-words">{v}</dd>
            </Fragment>
          ))}
        </dl>
      )}
      <div>
        <p className="mb-1 text-xs font-medium text-muted">Deliveries</p>
        {deliveries.length === 0 ? (
          <p className="text-[13px] text-muted">
            No rule matched this event, so nothing was sent.
          </p>
        ) : (
          <ul className="space-y-1.5">
            {deliveries.map((d) => (
              <Delivery key={d.id} d={d} />
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

export function HistoryTab() {
  const [type, setType] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const types = useEventTypes();
  const result = useNotifyEvents(type);
  const history = result.query;
  const fleet = useFleetInstances();
  const sel = useSelection();
  const showInstance = fleet.isController && sel.value === "all";
  const events = result.items;
  const instanceName = new Map(events.map((e) => [e._instance ?? "local", e._instanceName]));
  const severityRank: Record<string, number> = { info: 0, warning: 1, critical: 2 };
  // Search, filters and sorting work on the loaded events; the event type filter above asks the server.
  const table = useDataTable(events, {
    search: (e) => [e.title, e.type_name || e.type, e.severity, e._instanceName],
    filters: [
      { key: "severity", label: "Severity", value: (e) => e.severity, kind: "chips" },
      ...(showInstance ? [{ key: "instance", label: "Instance", value: (e: (typeof events)[number]) => e._instance ?? "local", labelOf: (k: string) => instanceName.get(k) ?? k }] : []),
    ],
    sorts: {
      time: { value: (e) => e.time, desc: true },
      severity: { value: (e) => severityRank[e.severity] ?? -1, desc: true },
      type: (e) => e.type_name || e.type,
      ...(showInstance ? { instance: (e: (typeof events)[number]) => e._instanceName } : {}),
    },
    groups: [
      ...(showInstance ? [{ key: "instance", label: "Group by instance", value: (e: (typeof events)[number]) => ({ key: e._instance ?? "local", name: e._instanceName }) }] : []),
      { key: "type", label: "Group by type", value: (e) => e.type_name || e.type },
    ],
    initial: { sort: { key: "time", dir: "desc" } },
  });
  // The event types list does not contain notify.test: test messages appear only under "All events".
  const options = [
    { value: anyType, label: "All events" },
    ...(types.data ?? []).map((t) => ({ value: t.id, label: t.name })),
  ];

  return (
    <>
      <div className="mb-4 max-w-xs">
        <FormField label="Event type">
          <Select
            value={type || anyType}
            onValueChange={(v) => setType(v === anyType ? "" : v)}
            options={options}
          />
        </FormField>
      </div>
      <InstanceBanners instances={result.instances} what="notification history" />
      {history.isPending ? (
        <SkeletonRows rows={6} />
      ) : history.isError && !history.data ? (
        <div className="space-y-3">
          <ProblemAlert problem={toProblem(history.error)} />
          <Button
            variant="secondary"
            size="sm"
            onClick={() => history.refetch()}
            pending={history.isFetching}
          >
            <RotateCw aria-hidden />
            Try again
          </Button>
        </div>
      ) : events.length === 0 ? (
        <EmptyState
          icon={<History />}
          title={type ? "No events of this type" : "No events yet"}
          description="npme lists the events it created here, with what happened to each notification."
        />
      ) : (
        <>
          <DataTableToolbar table={table} label="Search loaded events" placeholder="Search loaded events" />
          {table.empty ? (
            <NoMatch table={table} what="loaded events" />
          ) : (
          <Table>
            <THead>
              <tr>
                <SortTH table={table} sortKey="time">Time</SortTH>
                {showInstance && <SortTH table={table} sortKey="instance">Instance</SortTH>}
                <SortTH table={table} sortKey="severity">Severity</SortTH>
                <SortTH table={table} sortKey="type" className="hidden sm:table-cell">Type</SortTH>
                <TH>Title</TH>
              </tr>
            </THead>
            <TBody>
              <DataTableRows table={table} colSpan={showInstance ? 5 : 4} row={(e) => {
                const id = rowKey(e);
                const expanded = open === id;
                return (
                  <Fragment key={id}>
                    <TR className={cn(expanded && "bg-raised/40")}>
                      <TD className="whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => setOpen(expanded ? null : id)}
                          aria-expanded={expanded}
                          aria-controls={`event-${id}`}
                          className="flex items-center gap-1.5 rounded text-left text-[13px]"
                        >
                          <ChevronRight
                            className={cn(
                              "size-4 shrink-0 text-muted transition-transform",
                              expanded && "rotate-90",
                            )}
                            aria-hidden
                          />
                          {formatDateTime(e.time)}
                        </button>
                      </TD>
                      {showInstance && <TD className="max-w-40 truncate text-[13px] whitespace-nowrap">{e._instanceName}</TD>}
                      <TD>
                        <Badge tone={severityTone(e.severity)}>
                          {e.severity}
                        </Badge>
                      </TD>
                      <TD className="hidden text-[13px] sm:table-cell">
                        {e.type_name || e.type}
                      </TD>
                      <TD className="max-w-64 sm:max-w-md">
                        <span className="block truncate">{e.title}</span>
                      </TD>
                    </TR>
                    {expanded && (
                      <tr id={`event-${id}`} className="bg-raised/40">
                        <td
                          colSpan={showInstance ? 5 : 4}
                          className="max-w-0 px-3 pt-1 pb-4 sm:pl-9"
                        >
                          <Details e={e} />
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
              {events.length} {events.length === 1 ? "event" : "events"}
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
              <span>No older events.</span>
            )}
          </div>
          {history.isFetchNextPageError && (
            <ProblemAlert className="mt-3" problem={toProblem(history.error)} />
          )}
        </>
      )}
    </>
  );
}
