import { useMemo } from "react";
import { Link } from "react-router";
import { QueryState } from "../../components/QueryState";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Skeleton } from "../../components/ui/skeleton";
import { cn } from "../../lib/cn";
import { formatNumber, formatPercent } from "../../lib/format";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { groupNotes, instanceSetText } from "../fleet/notes";
import { InstanceProvider, useInstance } from "../fleet/instance";
import { selectionRef, useFleetInstances, useLiveFleet, useMergedList, useSelection, type Tagged } from "../fleet/lists";
import { appsQuery, appsSystemLiveKey, useAppsSystem, type App, type AppsSystem } from "./api";
import { formatBytes } from "./model";

function Count({ label, n, tone, to }: { label: string; n: number; tone: string; to: string }) {
  return (
    <Link to={to} className="-mx-2 block rounded-md px-2 py-1 hover:bg-raised">
      <span className={cn("block text-2xl font-semibold tracking-tight tabular-nums", n > 0 ? tone : "text-muted")}>{formatNumber(n)}</span>
      <span className="text-[13px] text-muted">{label}</span>
    </Link>
  );
}

/**
 * Memory of the whole container (npme, nginx and all apps) against its limit. name: the instance it belongs to (the
 * dashboard under All shows one line per instance).
 */
export function ContainerMemory({ c, name }: { c: AppsSystem["container"]; name?: string }) {
  const the = name ? `${name}: the` : "The";
  if (!c.cgroup_v2) return <p className="text-[13px] text-muted">{the} container memory cannot be read (needs cgroup v2).</p>;
  if (c.limit <= 0) {
    return (
      <p className="text-[13px] text-muted">
        {the} container uses {formatBytes(c.working_set)} and has no memory limit, so the memory guard is off (docker run --memory sets one).
      </p>
    );
  }
  const ratio = Math.min(1, c.working_set / c.limit);
  return (
    <div className="space-y-1.5">
      <p className="flex justify-between gap-3 text-[13px]">
        <span className="min-w-0 truncate text-muted">{name ?? "Container memory (npme, nginx and all apps)"}</span>
        <span className="whitespace-nowrap tabular-nums">
          {formatBytes(c.working_set)} of {formatBytes(c.limit)}
        </span>
      </p>
      <div
        className="h-2 overflow-hidden rounded-full bg-raised"
        role="meter"
        aria-label={name ? `Container memory of ${name}` : "Container memory"}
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

/** The container memory of every instance with apps on that can run them (named when there are several instances). */
type Memory = { key: string; name?: string; c: AppsSystem["container"] };

function Overview({ apps, memory, named, to }: { apps: App[]; memory: Memory[]; named: boolean; to: string }) {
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
      {memory.length > 0 && (
        <div className="space-y-3 border-t border-line pt-3">
          {named && <p className="text-[13px] font-medium">Container memory (npme, nginx and all apps)</p>}
          {memory.map((m) => (
            <ContainerMemory key={m.key} c={m.c} name={m.name} />
          ))}
        </div>
      )}
    </div>
  );
}

const pickSystem = (b: unknown) => [b as AppsSystem];

/**
 * Dashboard card: apps per state (of every selected instance) and the container memory of the one selected instance,
 * or under All on a controller one memory line per instance with apps on; hidden while apps are not enabled anywhere.
 */
export function AppsCard() {
  const fleet = useFleetInstances();
  const sel = useSelection();
  // One selected instance (or no controller): the system status is that instance's.
  const ref = selectionRef(sel.value) ?? null;
  const all = fleet.isController && sel.value === "all";
  return (
    <InstanceProvider value={ref}>
      <AppsCardBody remote={fleet.isController} all={all} />
    </InstanceProvider>
  );
}

function AppsCardBody({ remote, all }: { remote: boolean; all: boolean }) {
  const inst = useInstance();
  const one = useAppsSystem(!all);
  const many = useLiveFleet<AppsSystem>("get-apps-system", {}, pickSystem, { key: appsSystemLiveKey, refetchInterval: 60_000, enabled: all });
  const systems: Tagged<AppsSystem>[] = useMemo(
    () => (all ? (many.query.data ?? []) : one.data ? [{ ...one.data, _instance: inst, _instanceName: "" }] : []),
    [all, many.query.data, one.data, inst],
  );
  const on = systems.filter((s) => s.enabled);
  const enabled = on.length > 0;
  const { query: apps, instances } = useMergedList({ op: "list-apps", local: { ...appsQuery, refetchInterval: 10_000 }, pick: (b) => (b as { apps?: App[] | null }).apps ?? [], enabled: enabled || remote });
  // Other instances have apps without this instance having them: the card shows when any app exists.
  if (!remote && (!one.data || !enabled)) return null;
  if (remote && !enabled && (apps.data ?? []).length === 0) return null;
  const to = "/apps";
  const blocked = on.filter((s) => !s.available);
  const memory: Memory[] = on.filter((s) => s.available).map((s) => ({ key: s._instance ?? "local", name: all ? s._instanceName : undefined, c: s.container }));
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
        {all && <InstanceBanners instances={many.instances} what="the container memory" />}
        {!all && blocked.length > 0 ? (
          <p className="text-[13px] text-warn">Apps cannot run on this instance: {blocked[0].reason}</p>
        ) : (
          <>
            {groupNotes(blocked.map((s) => ({ name: s._instanceName, text: s.reason || "reason unknown" }))).map((g) => (
              <p key={g.text} className="mb-3 text-[13px] text-warn">
                Apps cannot run on {instanceSetText(g.names, systems.length)}: {g.text}
              </p>
            ))}
            <QueryState query={apps} loading={<Skeleton className="h-24 w-full" />}>
              {(list) => <Overview apps={list} memory={memory} named={all} to={to} />}
            </QueryState>
          </>
        )}
      </CardContent>
    </Card>
  );
}
