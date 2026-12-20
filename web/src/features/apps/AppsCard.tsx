import { Link } from "react-router";
import { QueryState } from "../../components/QueryState";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Skeleton } from "../../components/ui/skeleton";
import { cn } from "../../lib/cn";
import { formatNumber, formatPercent } from "../../lib/format";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, listPath } from "../fleet/instance";
import { selectionRef, useFleetInstances, useMergedList, useSelection } from "../fleet/lists";
import { appsQuery, useAppsSystem, type App, type AppsSystem } from "./api";
import { formatBytes } from "./model";

function Count({ label, n, tone, to }: { label: string; n: number; tone: string; to: string }) {
  return (
    <Link to={to} className="-mx-2 block rounded-md px-2 py-1 hover:bg-raised">
      <span className={cn("block text-2xl font-semibold tracking-tight tabular-nums", n > 0 ? tone : "text-muted")}>{formatNumber(n)}</span>
      <span className="text-[13px] text-muted">{label}</span>
    </Link>
  );
}

/** Memory of the whole container (npme, nginx and all apps) against its limit. */
export function ContainerMemory({ c }: { c: AppsSystem["container"] }) {
  if (!c.cgroup_v2) return <p className="text-[13px] text-muted">The container memory cannot be read (needs cgroup v2).</p>;
  if (c.limit <= 0) {
    return (
      <p className="text-[13px] text-muted">
        The container uses {formatBytes(c.working_set)} and has no memory limit, so the memory guard is off (docker run --memory sets one).
      </p>
    );
  }
  const ratio = Math.min(1, c.working_set / c.limit);
  return (
    <div className="space-y-1.5">
      <p className="flex justify-between gap-3 text-[13px]">
        <span className="text-muted">Container memory (npme, nginx and all apps)</span>
        <span className="whitespace-nowrap tabular-nums">
          {formatBytes(c.working_set)} of {formatBytes(c.limit)}
        </span>
      </p>
      <div
        className="h-2 overflow-hidden rounded-full bg-raised"
        role="meter"
        aria-label="Container memory"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={Math.round(ratio * 100)}
        aria-valuetext={formatPercent(ratio)}
      >
        <div className={cn("h-full rounded-full", ratio >= 0.9 ? "bg-danger" : ratio >= 0.75 ? "bg-warn" : "bg-accent")} style={{ width: `${ratio * 100}%` }} />
      </div>
    </div>
  );
}

function Overview({ apps, system, to }: { apps: App[]; system: AppsSystem | undefined; to: string }) {
  const n = (...states: string[]) => apps.filter((a) => states.includes(a.state)).length;
  const stopped = n("stopped", "stopping");
  const starting = n("starting");
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-3 gap-3">
        <Count label="Running" n={n("running")} tone="text-ok" to={to} />
        <Count label="Unhealthy" n={n("unhealthy", "backoff")} tone="text-warn" to={to} />
        <Count label="Crashed" n={n("crashed")} tone="text-danger" to={to} />
      </div>
      {(stopped > 0 || starting > 0) && (
        <p className="text-[13px] text-muted">
          {[starting > 0 && `${formatNumber(starting)} starting`, stopped > 0 && `${formatNumber(stopped)} stopped`].filter(Boolean).join(", ")}.
        </p>
      )}
      {system && (
        <div className="border-t border-line pt-3">
          <ContainerMemory c={system.container} />
        </div>
      )}
    </div>
  );
}

/**
 * Dashboard card: apps per state (of every selected instance) and the container memory of this instance, or of the one
 * selected instance; hidden while apps are not enabled anywhere.
 */
export function AppsCard() {
  const fleet = useFleetInstances();
  const sel = useSelection();
  // The memory belongs to one instance: the selected one, with All this instance.
  const ref = selectionRef(sel.value) ?? null;
  return (
    <InstanceProvider value={ref}>
      <AppsCardBody remote={fleet.isController} />
    </InstanceProvider>
  );
}

function AppsCardBody({ remote }: { remote: boolean }) {
  const sel = useSelection();
  const system = useAppsSystem();
  const enabled = system.data?.enabled ?? false;
  const { query: apps, instances } = useMergedList({ op: "list-apps", local: { ...appsQuery, refetchInterval: 10_000 }, pick: (b) => (b as { apps?: App[] | null }).apps ?? [], enabled: enabled || remote });
  // Other instances have apps without this instance having them: the card shows when any app exists.
  if (!remote && (!system.data || !enabled)) return null;
  if (remote && !enabled && (apps.data ?? []).length === 0) return null;
  const to = listPath(selectionRef(sel.value) ?? null, "/apps");
  return (
    <Card>
      <CardHeader
        title="Apps"
        actions={
          <Link to={to} className="text-[13px] font-medium text-accent hover:underline">
            All apps
          </Link>
        }
      />
      <CardContent>
        <InstanceBanners instances={instances} what="apps" />
        {system.data && enabled && !system.data.available ? (
          <p className="text-[13px] text-warn">Apps cannot run on this instance: {system.data.reason}</p>
        ) : (
          <QueryState query={apps} loading={<Skeleton className="h-24 w-full" />}>
            {(list) => <Overview apps={list} system={enabled ? system.data : undefined} to={to} />}
          </QueryState>
        )}
      </CardContent>
    </Card>
  );
}
