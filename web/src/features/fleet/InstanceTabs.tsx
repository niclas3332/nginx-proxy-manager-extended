// "All" tab plus one tab per instance above a list page of a fleet controller (owner UX round 2026-12-21, item 14).
//
// The tabs are the instance selector of the sidebar shown on the page: selecting a tab writes ?instance= exactly as
// the selector does, so both always show the same instance and every link that keeps ?instance= keeps the tab. A
// page that shows the tabs loads the list of every instance once (useMergedList with selection "all") and filters
// it here, so every tab carries its count and the switch between tabs needs no request.
import type { ReactNode } from "react";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { cn } from "../../lib/cn";
import type { InstanceRef } from "./context";
import { StateDot } from "./InstanceSelector";
import { useFleetInstances, useSelection, type Selection } from "./lists";
import type { ListInstance } from "./merge";
import { stateLabel, type FleetState } from "./model";

/** Tab key of a row: "local" for this instance, else the instance ID (the values of the selector). */
export function instanceKey(x: { _instance: InstanceRef }): string {
  return x._instance ?? "local";
}

/** The rows of a selection: all = every row, otherwise the rows of that instance. */
export function inSelection<T extends { _instance: InstanceRef }>(items: T[], sel: Selection): T[] {
  return sel === "all" ? items : items.filter((x) => instanceKey(x) === sel);
}

/** The instance states of a selection, for InstanceBanners under one tab (null stays null: no fleet). */
export function instancesInSelection(instances: ListInstance[] | null, sel: Selection): ListInstance[] | null {
  if (instances === null || sel === "all") return instances;
  return instances.filter((i) => i.id === sel);
}

/** Rows per tab key, plus "all". */
export function countByInstance(items: { _instance: InstanceRef }[]): Map<string, number> {
  const out = new Map<string, number>([["all", items.length]]);
  for (const x of items) {
    const k = instanceKey(x);
    out.set(k, (out.get(k) ?? 0) + 1);
  }
  return out;
}

/** States in which an instance takes no change: the tab says so next to its name. */
const unreachable: FleetState[] = ["offline", "connecting", "version_mismatch"];

/**
 * The tabs: All, this instance, every other instance (name, state dot, count; offline instances marked). items = the
 * rows the counts are made of (usually the list after the page's own filters, before the instance filter); without
 * items (a paged list that never holds every row) the tabs show no counts. note
 * adds a short text to a tab (key "all", "local" or an instance ID), for example "2 down". Renders nothing without a
 * fleet controller, and nothing on a /i/<id>/… page (the page belongs to one instance).
 */
export function InstanceTabs({
  items,
  note,
  className,
}: {
  items?: { _instance: InstanceRef }[];
  note?: (key: string) => ReactNode;
  className?: string;
}) {
  const fleet = useFleetInstances();
  const sel = useSelection();
  if (!fleet.isController) return null;
  const counts = items ? countByInstance(items) : null;
  const tabs: { key: Selection; name: string; state: FleetState | null }[] = [
    { key: "all", name: "All instances", state: null },
    { key: "local", name: fleet.localName, state: "online" },
    ...fleet.instances.map((i) => ({ key: i.id, name: i.name, state: i.state })),
  ];
  return (
    <Tabs value={sel.value} onValueChange={(v) => sel.set(v)} className={className}>
      <TabsList aria-label="Instance">
        {tabs.map((t) => {
          const off = t.state !== null && unreachable.includes(t.state);
          return (
            <TabsTrigger key={t.key} value={t.key} className={cn(off && "text-muted")}>
              {t.state !== null && <StateDot state={t.state} />}
              <span className="max-w-40 truncate">{t.name}</span>
              {counts && <span className="text-xs text-muted tabular-nums">{counts.get(t.key) ?? 0}</span>}
              {off && t.state !== null && <span className="text-xs font-normal text-warn">{stateLabel(t.state).toLowerCase()}</span>}
              {note?.(t.key)}
            </TabsTrigger>
          );
        })}
      </TabsList>
    </Tabs>
  );
}
