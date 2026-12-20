import { RotateCw, ShieldCheck } from "lucide-react";
import { useId } from "react";
import { Link } from "react-router";
import { EmptyState } from "../../components/EmptyState";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { SkeletonRows } from "../../components/ui/skeleton";
import { Switch } from "../../components/ui/switch";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { formatDateTime } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { qk } from "../../api/keys";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { instancePath, useInstance, type InstanceRef } from "../fleet/instance";
import { useFleetInstances, useLivePages, useSelection } from "../fleet/lists";
import { incidentsPageSize, useIncidents, type UptimeIncident } from "./api";
import { formatDuration } from "./model";

type IncidentRow = UptimeIncident & { _instance?: InstanceRef; _instanceName?: string };

function IncidentTable({
  list,
  open,
  monitorId,
  showInstance,
  hasMore,
  loadingMore,
  loadMore,
  error,
}: {
  list: IncidentRow[];
  open: boolean;
  monitorId: string;
  showInstance: boolean;
  hasMore: boolean;
  loadingMore: boolean;
  loadMore: () => void;
  error: unknown;
}) {
  if (list.length === 0) {
    return (
      <EmptyState
        icon={<ShieldCheck />}
        title={open ? "No open incidents" : "No incidents"}
        description="An incident starts when a monitor goes down and ends when it is up again or paused."
      />
    );
  }
  return (
    <>
      <Table>
        <THead>
          <tr>
            {!monitorId && <TH>Monitor</TH>}
            {showInstance && <TH>Instance</TH>}
            <TH>Started</TH>
            <TH>Ended</TH>
            <TH className="hidden sm:table-cell">Duration</TH>
            <TH>Cause</TH>
          </tr>
        </THead>
        <TBody>
          {list.map((i) => (
            <TR key={`${i._instance ?? "local"}:${i.id}`}>
              {!monitorId && (
                <TD className="max-w-40 sm:max-w-64">
                  <Link to={instancePath(i._instance ?? null, `/uptime/monitors/${i.monitor_id}`)} className="block truncate font-medium hover:underline">
                    {i.monitor_name}
                  </Link>
                </TD>
              )}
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
              <TD className="max-w-48 text-[13px] sm:max-w-sm">
                <span className="block break-words">{i.cause || "–"}</span>
              </TD>
            </TR>
          ))}
        </TBody>
      </Table>
      <div className="mt-4 flex flex-wrap items-center gap-3 text-[13px] text-muted">
        <span>
          {list.length} {list.length === 1 ? "incident" : "incidents"}
        </span>
        {hasMore ? (
          <Button variant="secondary" size="sm" onClick={loadMore} pending={loadingMore}>
            Load more
          </Button>
        ) : (
          <span>No older incidents.</span>
        )}
      </div>
      {error !== null && error !== undefined && <ProblemAlert className="mt-3" problem={toProblem(error)} />}
    </>
  );
}

/** Incidents of one monitor on the current instance, newest first with "Load more". */
function MonitorIncidents({ open, monitorId }: { open: boolean; monitorId: string }) {
  const inst = useInstance();
  const incidents = useIncidents({ open, monitorId });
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
      monitorId={monitorId}
      showInstance={false}
      hasMore={incidents.hasNextPage}
      loadingMore={incidents.isFetchingNextPage}
      loadMore={() => void incidents.fetchNextPage()}
      error={incidents.isFetchNextPageError ? incidents.error : null}
    />
  );
}

/** Incidents of every selected instance, newest first (live, merged by start time). */
function AllIncidents({ open }: { open: boolean }) {
  const fleet = useFleetInstances();
  const selection = useSelection();
  const live = useLivePages<UptimeIncident>(
    "list-uptime-incidents",
    { limit: String(incidentsPageSize), ...(open ? { open: "true" } : {}) },
    (b) => (b as { incidents?: UptimeIncident[] | null }).incidents ?? [],
    (i) => Date.parse(i.started_at),
    { key: qk.uptimeIncidents({ open: String(open), monitor_id: "" }), refetchInterval: 30_000 },
  );
  const q = live.query;
  if (q.isPending) return <SkeletonRows rows={4} />;
  if (q.isError && !q.data) {
    return (
      <div className="space-y-3">
        <ProblemAlert problem={toProblem(q.error)} />
        <Button variant="secondary" size="sm" onClick={() => q.refetch()} pending={q.isFetching}>
          <RotateCw aria-hidden />
          Try again
        </Button>
      </div>
    );
  }
  return (
    <>
      <InstanceBanners instances={live.instances} what="incidents" />
      <IncidentTable
        list={live.items}
        open={open}
        monitorId=""
        showInstance={fleet.isController && selection.value === "all"}
        hasMore={live.hasMore}
        loadingMore={live.loadingMore}
        loadMore={live.loadMore}
        error={q.isFetchNextPageError ? q.error : null}
      />
    </>
  );
}

/**
 * Incidents newest first with "Load more". monitorId limits the list to one monitor (the monitor page; the monitor
 * column is left out there).
 */
export function IncidentList({ open = false, monitorId = "" }: { open?: boolean; monitorId?: string }) {
  return monitorId ? <MonitorIncidents open={open} monitorId={monitorId} /> : <AllIncidents open={open} />;
}

/** /uptime/incidents: all incidents, optionally only the open ones. */
export function IncidentsTab({ openOnly, onOpenOnlyChange }: { openOnly: boolean; onOpenOnlyChange: (v: boolean) => void }) {
  const id = useId();
  return (
    <div className="space-y-4">
      <div className="flex items-center gap-2.5">
        <Switch id={id} checked={openOnly} onCheckedChange={onOpenOnlyChange} />
        <label htmlFor={id} className="text-sm">
          Open only
        </label>
      </div>
      <IncidentList open={openOnly} />
    </div>
  );
}
