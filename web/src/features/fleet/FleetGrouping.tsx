// Fleet grouping on a page: identical entries of several instances as one row ("All instances" / "2 of 4"). One copy
// is reached through the row's menu ("Edit only on one instance…", see copies.tsx).
//
//   const g = useFleetGrouping(query.data, (r) => `${r.ip}|${r.reason}`, instances);
//   const table = useDataTable(g.entries, { search: (e) => [e.row.ip, ...instanceNames(e)], filters: [g.instanceFilter], … });
//   …<TD><InstancesCell entry={e} total={g.total} /></TD>
import { ChevronDown } from "lucide-react";
import { Link } from "react-router";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuTrigger } from "../../components/ui/dropdown-menu";
import type { FilterDef, GroupDef } from "../../lib/dataTable";
import { answeredInstances, groupByFleet, instanceKeys, instancesLabel, instanceTotal, type FleetEntry } from "./fleetGroup";
import type { InstanceRef } from "./context";
import { useFleetInstances, type ListInstance, type Tagged } from "./lists";

export type { FleetEntry } from "./fleetGroup";

export type FleetGrouping<T> = {
  /** The rows to show: identical entries of several instances grouped. */
  entries: FleetEntry<T>[];
  /** Number of instances of the list (the M of "N of M"). */
  total: number;
  /** The list has rows of more than one instance. */
  multi: boolean;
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
  const of = answeredInstances(instances, localName);
  const list = rows ?? [];
  const total = instanceTotal(list, of);
  const names = new Map(of.map((i) => [i.ref ?? "local", i.name]));
  for (const r of list) names.set(r._instance ?? "local", r._instanceName);
  return {
    entries: groupByFleet(list, sameKey, of),
    total,
    multi: total > 1,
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

/**
 * Instance cell of a fleet-grouped row: the instance's name, "All instances" (the names only in the title: listing every
 * instance wastes space), or "2 of 4" with the names below. href = link of one instance's copy (its detail page): the
 * names below become links, and "All instances" opens a small menu with one link per instance.
 */
export function InstancesCell({ entry, total, href }: { entry: Pick<FleetEntry<unknown>, "instances" | "all">; total: number; href?: (ref: InstanceRef) => string }) {
  const label = instancesLabel(entry, total);
  const names = entry.instances.map((i) => i.name).join(", ");
  if (entry.all && entry.instances.length > 1 && href) {
    // "All instances" with a small menu that opens one instance's copy (no list of every name in the row).
    return (
      <DropdownMenu>
        <DropdownMenuTrigger className="relative z-10 inline-flex items-center gap-1 text-[13px] hover:text-accent" title={names}>
          {label}
          <ChevronDown className="size-3.5 text-muted" aria-hidden />
        </DropdownMenuTrigger>
        <DropdownMenuContent align="start">
          <DropdownMenuLabel>Open the copy on</DropdownMenuLabel>
          {entry.instances.map((i) => (
            <DropdownMenuItem key={i.ref ?? "local"} asChild>
              <Link to={href(i.ref)}>{i.name}</Link>
            </DropdownMenuItem>
          ))}
        </DropdownMenuContent>
      </DropdownMenu>
    );
  }
  if (entry.instances.length === 1 || entry.all) {
    return (
      <span className="block truncate text-[13px]" title={names}>
        {label}
      </span>
    );
  }
  return (
    <span className="block text-[13px]">
      <span title={names}>{label}</span>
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

/** An "Instance" filter over rows of a merged list that are not fleet-grouped (each row is one instance's object). */
export function instanceFilterOf<T>(rows: readonly Tagged<T>[] | undefined): FilterDef<Tagged<T>> {
  const names = new Map((rows ?? []).map((r) => [r._instance ?? "local", r._instanceName]));
  return { key: "instance", label: "Instance", value: (r) => r._instance ?? "local", labelOf: (k) => names.get(k) ?? k };
}

/** "Group by instance" over rows of a merged list that are not fleet-grouped. */
export function instanceGroupOf<T>(): GroupDef<Tagged<T>> {
  return { key: "instance", label: "Group by instance", value: (r) => ({ key: r._instance ?? "local", name: r._instanceName }) };
}
