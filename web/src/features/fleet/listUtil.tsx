// Small helpers the merged list pages share (certificates, DNS credentials, access lists, networks, proxy profiles).
import { Fragment, useMemo, useState, type ReactNode } from "react";
import { GroupRow } from "../../components/GroupRow";
import { groupNested, groupOptions, isGroupBy } from "../../lib/domainGroup";
import { useSearchParams } from "react-router";
import { FormField } from "../../components/FormField";
import { Select } from "../../components/ui/select";
import { useFleetInstances } from "./lists";
import type { ListInstance, Tagged } from "./merge";
import { useInstance, type InstanceRef } from "./context";
import { InstanceProvider } from "./instance";
import { RunsOnField, useDefaultRunsOn } from "./RunsOn";

/** Instances that cannot take a change now (offline, other version): their rows stay readable, the actions are off. */
export function useReadOnlyInstances(instances: ListInstance[] | null): Set<string> {
  return useMemo(
    () => new Set((instances ?? []).filter((i) => i.ref !== null && (i.state === "offline" || i.state === "version_mismatch")).map((i) => i.id)),
    [instances],
  );
}

/** Table rows, optionally in one foldable group per instance (key = instance ID or "local"). */
export function InstanceRows<T extends Tagged<object>>({
  items,
  grouped,
  colSpan,
  row,
}: {
  items: T[];
  grouped: boolean;
  colSpan: number;
  row: (item: T) => ReactNode;
}) {
  const [folded, setFolded] = useState<Set<string>>(() => new Set());
  if (!grouped) return <>{items.map(row)}</>;
  const toggle = (key: string) =>
    setFolded((f) => {
      const next = new Set(f);
      if (!next.delete(key)) next.add(key);
      return next;
    });
  return (
    <>
      {groupNested(items, (x) => ({ key: x._instance ?? "local", name: x._instanceName })).flatMap((g) => [
        <GroupRow key={`group:${g.key}`} name={g.name} count={g.items.length} colSpan={colSpan} open={!folded.has(g.key)} onToggle={() => toggle(g.key)} />,
        ...(folded.has(g.key) ? [] : g.items.map(row)),
      ])}
    </>
  );
}

/** Whether the list is grouped by instance (?group=instance, only on a controller). */
export function useGroupedByInstance(): boolean {
  const fleet = useFleetInstances();
  const [params] = useSearchParams();
  const g = params.get("group");
  return fleet.isController && isGroupBy(g) && g === "instance";
}

/** "Group by instance" select of a list page; only a controller sees it. */
export function InstanceGroupSelect() {
  const fleet = useFleetInstances();
  const [params, setParams] = useSearchParams();
  if (!fleet.isController) return null;
  const g = params.get("group");
  const value = isGroupBy(g) && g === "instance" ? "instance" : "none";
  return (
    <FormField label={<span className="sr-only">Grouping</span>} className="sm:w-52">
      <Select
        value={value}
        onValueChange={(v) =>
          setParams(
            (p) => {
              if (v === "none") p.delete("group");
              else p.set("group", v);
              return p;
            },
            { replace: true },
          )
        }
        options={groupOptions({ domain: false, instance: true })}
      />
    </FormField>
  );
}

/**
 * Body of a create/edit dialog of a merged list. Mounted while the dialog is open, so "Runs on" starts fresh each
 * time. create: a controller with All selected gets the "Runs on" field, and the children work on the picked instance
 * (InstanceProvider); editing keeps the instance of the surrounding provider (the row's).
 */
export function RunsOnBody({ create, children }: { create: boolean; children: ReactNode }) {
  const ctx = useInstance();
  const initial = useDefaultRunsOn();
  const [picked, setPicked] = useState<InstanceRef>(initial);
  const target: InstanceRef = create ? picked : ctx;
  return (
    <InstanceProvider value={target}>
      {create && <RunsOnField value={picked} onChange={setPicked} />}
      {/* A new instance gets a fresh form: its lists and rights differ. */}
      <Fragment key={target ?? "local"}>{children}</Fragment>
    </InstanceProvider>
  );
}

/** Note that replaces uploads, upload URLs and workflow generators on another instance (they come with F4). */
export function UploadsLaterNote({ what = "Uploads" }: { what?: string }) {
  const inst = useInstance();
  const fleet = useFleetInstances();
  const ui = inst === null ? undefined : fleet.find(inst)?.ui_url;
  return (
    <p role="status" className="rounded-lg border border-line bg-raised px-3.5 py-2.5 text-[13px]">
      {what} to other instances come later; use the instance’s own UI.
      {ui && (
        <>
          {" "}
          <a href={ui} target="_blank" rel="noreferrer noopener" className="font-medium underline underline-offset-2">
            Open it<span className="sr-only"> (opens in a new tab)</span>
          </a>
        </>
      )}
    </p>
  );
}
