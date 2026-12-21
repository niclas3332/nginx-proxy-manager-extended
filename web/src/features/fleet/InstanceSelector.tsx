import { useId } from "react";
import { useLocation, useNavigate } from "react-router";
import { Select, type SelectOption } from "../../components/ui/select";
import { cn } from "../../lib/cn";
import { useFleetInstances, useSelection, type Selection } from "./lists";
import { stateLabel, stateTone, type FleetState } from "./model";
import { sectionPath, withSelectionParam } from "./selection";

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
 * The instance selector (All · this instance · other instances) of the sidebar and the mobile header: the user's
 * selection (selection.ts), which only it and the instance tabs change. Shown only on a fleet controller with
 * instances. It always shows the selection, also on a /i/<id>/… detail page (the page names its own instance);
 * choosing there opens the list page of the same section with the new selection.
 */
export function InstanceSelector({ className }: { className?: string }) {
  const fleet = useFleetInstances();
  const sel = useSelection();
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const labelId = useId();
  if (!fleet.isController) return null;
  const choose = (v: Selection) => {
    sel.set(v);
    const list = sectionPath(pathname);
    if (list !== null) navigate(withSelectionParam(list, v));
  };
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
        value={sel.chosen}
        onValueChange={choose}
        options={options}
        className="h-8"
      />
    </div>
  );
}
