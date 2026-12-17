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
import { useIncidents } from "./api";
import { formatDuration } from "./model";

/**
 * Incidents newest first with "Load more". monitorId limits the list to one monitor (the monitor page; the monitor
 * column is left out there).
 */
export function IncidentList({ open = false, monitorId = "" }: { open?: boolean; monitorId?: string }) {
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
            <TH>Started</TH>
            <TH>Ended</TH>
            <TH className="hidden sm:table-cell">Duration</TH>
            <TH>Cause</TH>
          </tr>
        </THead>
        <TBody>
          {list.map((i) => (
            <TR key={i.id}>
              {!monitorId && (
                <TD className="max-w-40 sm:max-w-64">
                  <Link to={`/uptime/monitors/${i.monitor_id}`} className="block truncate font-medium hover:underline">
                    {i.monitor_name}
                  </Link>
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
  );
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
