import { CircleCheck, Plus } from "lucide-react";
import { Link } from "react-router";
import { EmptyState } from "../../components/EmptyState";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Skeleton } from "../../components/ui/skeleton";
import { cn } from "../../lib/cn";
import { formatDateTime, formatNumber, formatRelative } from "../../lib/format";
import { useCan } from "../auth/useMe";
import { useUptimeOverview, type UptimeOverview } from "./api";

const shownDown = 5;

function Count({ label, n, tone, to }: { label: string; n: number; tone: string; to: string }) {
  return (
    <Link to={to} className="-mx-2 block rounded-md px-2 py-1 hover:bg-raised">
      <span className={cn("block text-2xl font-semibold tracking-tight tabular-nums", n > 0 ? tone : "text-muted")}>{formatNumber(n)}</span>
      <span className="text-[13px] text-muted">{label}</span>
    </Link>
  );
}

function Overview({ o }: { o: UptimeOverview }) {
  const down = o.down_monitors ?? [];
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-3 gap-3">
        <Count label="Up" n={o.up} tone="text-ok" to="/uptime" />
        <Count label="Down" n={o.down} tone="text-danger" to="/uptime?state=down" />
        <Count label="Paused" n={o.paused} tone="text-ink" to="/uptime?state=paused" />
      </div>
      {(o.pending > 0 || o.unknown > 0) && (
        <p className="text-[13px] text-muted">
          {[
            o.pending > 0 && `${formatNumber(o.pending)} waiting for the first check`,
            o.unknown > 0 && `${formatNumber(o.unknown)} cannot run (unknown)`,
          ]
            .filter(Boolean)
            .join(", ")}
          .
        </p>
      )}
      {down.length > 0 ? (
        <div>
          <h3 className="mb-1 text-[13px] font-medium text-muted">Down</h3>
          <ul className="-mx-2">
            {down.slice(0, shownDown).map((m) => (
              <li key={m.id}>
                <Link to={`/uptime/monitors/${m.id}`} className="flex items-baseline justify-between gap-3 rounded-md px-2 py-1.5 hover:bg-raised">
                  <span className="flex min-w-0 items-center gap-2 text-sm">
                    <span className="size-2 shrink-0 rounded-full bg-danger" aria-hidden />
                    <span className="truncate font-medium">{m.name}</span>
                  </span>
                  <span className="shrink-0 text-xs text-muted" title={formatDateTime(m.since)}>
                    since {formatRelative(m.since)}
                  </span>
                </Link>
              </li>
            ))}
          </ul>
          {down.length > shownDown && (
            <Link to="/uptime?state=down" className="mt-1 inline-block text-[13px] text-accent hover:underline">
              {down.length - shownDown} more down
            </Link>
          )}
        </div>
      ) : (
        <p className="flex items-center gap-2 text-sm">
          <CircleCheck className="size-4 text-ok" aria-hidden />
          No monitor is down.
        </p>
      )}
      <p className="border-t border-line pt-3 text-[13px] text-muted">
        {o.open_incidents === 0 ? (
          "No open incidents."
        ) : (
          <Link to="/uptime/incidents?open=1" className="text-accent hover:underline">
            {o.open_incidents === 1 ? "1 open incident" : `${formatNumber(o.open_incidents)} open incidents`}
          </Link>
        )}
      </p>
    </div>
  );
}

/** Dashboard card: monitors per state, the monitors that are down and the open incidents; refetched every 30 s. */
export function UptimeCard() {
  const can = useCan();
  const overview = useUptimeOverview();
  return (
    <Card>
      <CardHeader
        title="Uptime"
        actions={
          <Link to="/uptime" className="text-[13px] font-medium text-accent hover:underline">
            All monitors
          </Link>
        }
      />
      <CardContent>
        <QueryState
          query={overview}
          loading={<Skeleton className="h-28 w-full" />}
          isEmpty={(o) => o.up + o.down + o.paused + o.pending + o.unknown === 0}
          empty={
            <EmptyState
              title="No monitors yet"
              description="A monitor checks a host, address, port or certificate on a schedule."
              action={
                can("uptime:write", "*") && (
                  <Button asChild size="sm">
                    <Link to="/uptime/monitors/new">
                      <Plus aria-hidden />
                      Add monitor
                    </Link>
                  </Button>
                )
              }
            />
          }
        >
          {(o) => <Overview o={o} />}
        </QueryState>
      </CardContent>
    </Card>
  );
}
