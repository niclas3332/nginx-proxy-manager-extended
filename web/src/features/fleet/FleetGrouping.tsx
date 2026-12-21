// Fleet grouping on a page: identical entries of several instances as one row ("All instances" / "2 of 4"), with a
// "Show per instance" switch that lists every instance's copy on its own row (to edit or delete one of them).
//
//   const g = useFleetGrouping(query.data, (r) => `${r.ip}|${r.reason}`, instances);
//   const table = useDataTable(g.entries, { search: (e) => [e.row.ip, ...instanceNames(e)], filters: [g.instanceFilter], … });
//   <DataTableToolbar table={table} label="Search blocks"><PerInstanceToggle grouping={g} /></DataTableToolbar>
//   …<TD><InstancesCell entry={e} total={g.total} /></TD>
import { useId, useState } from "react";
import { Link } from "react-router";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Switch } from "../../components/ui/switch";
import type { FilterDef, GroupDef } from "../../lib/dataTable";
import { answeredInstances, groupByFleet, instanceKeys, instancesLabel, instanceTotal, type FleetEntry } from "./fleetGroup";
import type { InstanceRef } from "./context";
import { useFleetInstances, type ListInstance, type Tagged } from "./lists";

export type { FleetEntry } from "./fleetGroup";

export type FleetGrouping<T> = {
  /** The rows to show: grouped entries, or one entry per row while perInstance is on. */
  entries: FleetEntry<T>[];
  /** Number of instances of the list (the M of "N of M"). */
  total: number;
  /** The list has rows of more than one instance (else grouping changes nothing and the switch is hidden). */
  multi: boolean;
  perInstance: boolean;
  setPerInstance: (on: boolean) => void;
  /** An "Instance" filter over the entries (an entry matches every instance it is on). */
  instanceFilter: FilterDef<FleetEntry<T>>;
  /** A grouping by instance: "All instances", one group per instance for single entries, "Some instances" for the rest. */
  instanceGroup: GroupDef<FleetEntry<T>>;
};

/**
 * Groups the rows of a merged list by sameKey. instances = the instance states of the list (useMergedList,
 * useLiveFleet; null without a fleet). rows undefined = not loaded (no entries).
 */
export function useFleetGrouping<T>(rows: readonly Tagged<T>[] | undefined, sameKey: (row: Tagged<T>) => string, instances: ListInstance[] | null): FleetGrouping<T> {
  const { localName } = useFleetInstances();
  const [perInstance, setPerInstance] = useState(false);
  const of = answeredInstances(instances, localName);
  const list = rows ?? [];
  const total = instanceTotal(list, of);
  const names = new Map(of.map((i) => [i.ref ?? "local", i.name]));
  for (const r of list) names.set(r._instance ?? "local", r._instanceName);
  return {
    entries: groupByFleet(list, sameKey, of, perInstance),
    total,
    multi: total > 1,
    perInstance,
    setPerInstance,
    instanceFilter: { key: "instance", label: "Instance", value: instanceKeys, labelOf: (k) => names.get(k) ?? k },
    instanceGroup: {
      key: "instance",
      label: "Group by instance",
      value: (e) =>
        e.all ? "All instances" : e.instances.length === 1 ? { key: e.instances[0].ref ?? "local", name: e.instances[0].name } : "Some instances",
      last: ["Some instances", "All instances"],
    },
  };
}

/** "Show per instance" switch; hidden while the list has rows of one instance only. */
export function PerInstanceToggle<T>({ grouping }: { grouping: FleetGrouping<T> }) {
  const id = useId();
  if (!grouping.multi) return null;
  return (
    <span className="inline-flex items-center gap-2 text-[13px]">
      <Switch id={id} checked={grouping.perInstance} onCheckedChange={grouping.setPerInstance} />
      <label htmlFor={id} title="Lists every instance's copy on its own row, to change or remove it on one instance only.">
        Show per instance
      </label>
    </span>
  );
}

/**
 * Instance cell of a fleet-grouped row: the instance's name, "All instances", or "2 of 4" with the names below.
 * href = link of one instance's copy (its detail page): the names become links, so each copy can be opened and edited.
 */
export function InstancesCell({ entry, total, href }: { entry: Pick<FleetEntry<unknown>, "instances" | "all">; total: number; href?: (ref: InstanceRef) => string }) {
  const label = instancesLabel(entry, total);
  const names = entry.instances.map((i) => i.name).join(", ");
  if (entry.instances.length === 1) {
    return (
      <span className="block truncate text-[13px]" title={names}>
        {label}
      </span>
    );
  }
  return (
    <span className="block text-[13px]">
      <Badge tone={entry.all ? "accent" : "neutral"} title={names}>
        {label}
      </Badge>
      <span className="mt-0.5 block text-xs text-muted">
        {href
          ? entry.instances.map((i, n) => (
              <span key={i.ref ?? "local"}>
                {n > 0 && ", "}
                <Link to={href(i.ref)} className="relative z-10 hover:text-ink hover:underline">
                  {i.name}
                </Link>
              </span>
            ))
          : names}
      </span>
    </span>
  );
}

/**
 * Action cell of an entry on several instances: switches the list to "Show per instance", where every copy has its
 * own row with its edit and delete actions.
 */
export function EditPerInstanceButton<T>({ grouping, name }: { grouping: FleetGrouping<T>; name: string }) {
  return (
    <Button variant="ghost" size="sm" className="relative z-10" aria-label={`Edit ${name} per instance`} title="Lists every instance's copy on its own row" onClick={() => grouping.setPerInstance(true)}>
      Edit per instance
    </Button>
  );
}

/** An "Instance" filter over rows of a merged list that are not fleet-grouped (each row is one instance's object). */
export function instanceFilterOf<T>(rows: readonly Tagged<T>[] | undefined): FilterDef<Tagged<T>> {
  const names = new Map((rows ?? []).map((r) => [r._instance ?? "local", r._instanceName]));
  return { key: "instance", label: "Instance", value: (r) => r._instance ?? "local", labelOf: (k) => names.get(k) ?? k };
}

/** "Group by instance" over rows of a merged list that are not fleet-grouped. */
export function instanceGroupOf<T>(): GroupDef<Tagged<T>> {
  return { key: "instance", label: "Group by instance", value: (r) => ({ key: r._instance ?? "local", name: r._instanceName }) };
}
