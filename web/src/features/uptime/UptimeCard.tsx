import { CircleCheck } from "lucide-react";
import { useMemo } from "react";
import { Link } from "react-router";
import { EmptyState } from "../../components/EmptyState";
import { QueryState } from "../../components/QueryState";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Skeleton } from "../../components/ui/skeleton";
import { cn } from "../../lib/cn";
import { formatDateTime, formatNumber, formatRelative } from "../../lib/format";
import { useCan } from "../auth/useMe";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { instancePath } from "../fleet/instance";
import { useLiveFleet, useSelection, withData, type Tagged } from "../fleet/lists";
import { NewOnInstanceButton } from "../fleet/RunsOn";
import { qk } from "../../api/keys";
import type { UptimeOverview } from "./api";

type Down = NonNullable<UptimeOverview["down_monitors"]>[number];

/** The overviews of every instance as one: counts added, down monitors of all instances (tagged). */
type Merged = Omit<UptimeOverview, "down_monitors"> & { down_monitors: Tagged<Down>[] };

function pickOverview(b: unknown): UptimeOverview[] {
  return [b as UptimeOverview];
}

function mergeOverviews(list: Tagged<UptimeOverview>[]): Merged {
  const sum = (f: (o: UptimeOverview) => number) => list.reduce((n, o) => n + (f(o) ?? 0), 0);
  return {
    up: sum((o) => o.up),
    down: sum((o) => o.down),
    paused: sum((o) => o.paused),
    pending: sum((o) => o.pending),
    unknown: sum((o) => o.unknown),
    open_incidents: sum((o) => o.open_incidents),
    down_monitors: list
      .flatMap((o) => (o.down_monitors ?? []).map((m) => ({ ...m, _instance: o._instance, _instanceName: o._instanceName })))
      .sort((a, b) => Date.parse(a.since) - Date.parse(b.since)),
  } as Merged;
}

const shownDown = 5;

function Count({ label, n, tone, to }: { label: string; n: number; tone: string; to: string }) {
  return (
    <Link to={to} className="-mx-2 block rounded-md px-2 py-1 hover:bg-raised">
      <span className={cn("block text-2xl font-semibold tracking-tight tabular-nums", n > 0 ? tone : "text-muted")}>{formatNumber(n)}</span>
      <span className="text-[13px] text-muted">{label}</span>
    </Link>
  );
}

function Overview({ o, withInstance, showInstance }: { o: Merged; withInstance: (path: string) => string; showInstance: boolean }) {
  const down = o.down_monitors;
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-3 gap-3">
        <Count label="Up" n={o.up} tone="text-ok" to={withInstance("/uptime")} />
        <Count label="Down" n={o.down} tone="text-danger" to={withInstance("/uptime?state=down")} />
        <Count label="Paused" n={o.paused} tone="text-ink" to={withInstance("/uptime?state=paused")} />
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
              <li key={`${m._instance ?? "local"}:${m.id}`}>
                <Link to={instancePath(m._instance, `/uptime/monitors/${m.id}`)} className="flex items-baseline justify-between gap-3 rounded-md px-2 py-1.5 hover:bg-raised">
                  <span className="flex min-w-0 items-center gap-2 text-sm">
                    <span className="size-2 shrink-0 rounded-full bg-danger" aria-hidden />
                    <span className="truncate font-medium">{m.name}</span>
                    {showInstance && <span className="truncate text-xs text-muted">{m._instanceName}</span>}
                  </span>
                  <span className="shrink-0 text-xs text-muted" title={formatDateTime(m.since)}>
                    since {formatRelative(m.since)}
                  </span>
                </Link>
              </li>
            ))}
          </ul>
          {down.length > shownDown && (
            <Link to={withInstance("/uptime?state=down")} className="mt-1 inline-block text-[13px] text-accent hover:underline">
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
          <Link to={withInstance("/uptime/incidents?open=1")} className="text-accent hover:underline">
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
  const selection = useSelection();
  const live = useLiveFleet<UptimeOverview>("get-uptime-overview", {}, pickOverview, { key: qk.uptimeOverview, refetchInterval: 30_000 });
  const merged = useMemo(() => (live.query.data ? mergeOverviews(live.query.data) : undefined), [live.query.data]);
  // Links keep the selected instance.
  const withInstance = (path: string) =>
    selection.value === "all" ? path : `${path}${path.includes("?") ? "&" : "?"}instance=${encodeURIComponent(selection.value)}`;
  return (
    <Card>
      <CardHeader
        title="Uptime"
        actions={
          <Link to={withInstance("/uptime")} className="text-[13px] font-medium text-accent hover:underline">
            All monitors
          </Link>
        }
      />
      <CardContent>
        <InstanceBanners instances={live.instances} what="uptime" />
        <QueryState
          query={withData(live.query, merged)}
          loading={<Skeleton className="h-28 w-full" />}
          isEmpty={(o) => o.up + o.down + o.paused + o.pending + o.unknown === 0}
          empty={
            <EmptyState
              title="No monitors yet"
              description="A monitor checks a host, address, port or certificate on a schedule."
              action={can("uptime:write", "*") && <NewOnInstanceButton to="/uptime/monitors/new" label="Add monitor" />}
            />
          }
        >
          {(o) => <Overview o={o} withInstance={withInstance} showInstance={selection.value === "all" && live.instances !== null} />}
        </QueryState>
      </CardContent>
    </Card>
  );
}
