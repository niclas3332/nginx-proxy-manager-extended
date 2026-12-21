import { useId } from "react";
import { useLocation } from "react-router";
import { Select, type SelectOption } from "../../components/ui/select";
import { cn } from "../../lib/cn";
import { pathInstance } from "./instance";
import { useFleetInstances, useSelection } from "./lists";
import { stateLabel, stateTone, type FleetState } from "./model";

const dotClass = { ok: "bg-ok", danger: "bg-danger", warn: "bg-warn", neutral: "bg-muted" };

/** Connection state of an instance as a small coloured dot (the state name for screen readers). */
export function StateDot({ state }: { state: FleetState }) {
  return (
    <>
      <span className={cn("size-2 shrink-0 rounded-full", dotClass[stateTone(state)])} aria-hidden />
      <span className="sr-only">({stateLabel(state)})</span>
    </>
  );
}

/**
 * The instance selector (All · this instance · other instances) of the sidebar and the mobile header. It writes
 * ?instance= (list pages read it). Shown only on a fleet controller with instances; on a /i/<id>/… detail page it
 * shows that instance and is disabled (the page belongs to it).
 */
export function InstanceSelector({ className }: { className?: string }) {
  const fleet = useFleetInstances();
  const sel = useSelection();
  const { pathname } = useLocation();
  const labelId = useId();
  if (!fleet.isController) return null;
  const onPath = pathInstance(pathname);
  const options: SelectOption[] = [
    { value: "all", label: "All" },
    { value: "local", label: fleet.localName, description: "This instance", icon: <StateDot state="online" /> },
    ...fleet.instances.map((i) => ({ value: i.id, label: i.name, icon: <StateDot state={i.state} /> })),
  ];
  return (
    <div className={className}>
      <span id={labelId} className="sr-only">
        Instance
      </span>
      <Select
        aria-labelledby={labelId}
        value={onPath ?? sel.value}
        onValueChange={sel.set}
        options={options}
        disabled={onPath !== null}
        className="h-8"
      />
    </div>
  );
}
