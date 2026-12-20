import { useId } from "react";
import { FormField } from "../../components/FormField";
import { Badge } from "../../components/ui/badge";
import { Checkbox } from "../../components/ui/checkbox";
import { RadioCards } from "../../components/ui/radio-cards";
import { useFleetInstances } from "../fleet/lists";
import { stateLabel, stateTone } from "../fleet/model";
import { downRules, type CheckFromMode, type DownRule, type MonitorFormValues } from "./model";

type CheckFrom = MonitorFormValues["checkFrom"];

/**
 * "Check from" of a monitor on a fleet controller: this instance, the ticked instances (this one included) or every
 * instance of the fleet (this one included). Instances that are not online are marked; they are ignored until they
 * are back.
 */
export function CheckFromField({ value, onChange, error }: { value: CheckFrom; onChange: (v: CheckFrom) => void; error?: string }) {
  const fleet = useFleetInstances();
  const listId = useId();
  const options: { value: CheckFromMode; title: string; description: string }[] = [
    { value: "local", title: "This instance", description: `Only ${fleet.localName} runs the check.` },
    { value: "selected", title: "Selected instances", description: "The instances you tick run the check, this one too if ticked." },
    { value: "all", title: "All instances", description: "This instance and every instance of the fleet, also ones added later." },
  ];
  const rows = [
    { id: "local", name: fleet.localName, note: <span className="text-xs text-muted">This instance</span> },
    ...[...fleet.instances]
      .sort((a, b) => a.name.localeCompare(b.name))
      .map((i) => ({
        id: i.id,
        name: i.name,
        note:
          i.state === "online" && !i.compatible ? (
            <Badge tone="warn">Runs another npme version</Badge>
          ) : i.state !== "online" ? (
            <Badge tone={stateTone(i.state)} dot>
              {stateLabel(i.state)}
            </Badge>
          ) : null,
      })),
  ];
  const toggle = (id: string, on: boolean) => {
    const rest = value.instances.filter((x) => x !== id);
    onChange({ ...value, instances: on ? [...rest, id] : rest });
  };
  const changeMode = (mode: CheckFromMode) =>
    // The first switch to Selected starts with this instance ticked.
    onChange({ mode, instances: mode === "selected" && value.instances.length === 0 ? ["local"] : value.instances });
  return (
    <div className="space-y-3">
      <FormField label="Check from" error={value.mode === "selected" ? undefined : error}>
        <RadioCards value={value.mode} onValueChange={(v) => changeMode(v as CheckFromMode)} options={options} columns={3} />
      </FormField>
      {value.mode === "selected" && (
        <fieldset className="min-w-0" aria-describedby={`${listId}-help`} aria-invalid={error ? true : undefined}>
          <legend className="mb-1.5 text-sm font-medium">Instances</legend>
          <ul className="divide-y divide-line rounded-lg border border-line">
            {rows.map((r) => (
              <li key={r.id} className="flex items-center gap-3 px-3 py-2">
                <Checkbox
                  id={`${listId}-${r.id}`}
                  checked={value.instances.includes(r.id)}
                  onCheckedChange={(c) => toggle(r.id, c === true)}
                  aria-invalid={error ? true : undefined}
                />
                <label htmlFor={`${listId}-${r.id}`} className="min-w-0 flex-1 truncate text-sm">
                  {r.name}
                </label>
                {r.note}
              </li>
            ))}
          </ul>
          {error && <p className="mt-1.5 text-[13px] text-danger">{error}</p>}
          <p id={`${listId}-help`} className="mt-1.5 text-[13px] text-muted">
            Up to 20 other instances. An instance that is offline or runs another npme version does not check until it is back.
          </p>
        </fieldset>
      )}
    </div>
  );
}

/** "Down rule" of a monitor that checks from several locations. */
export function DownRuleField({ value, onChange }: { value: DownRule; onChange: (v: DownRule) => void }) {
  return (
    <FormField
      label="Down rule"
      help="Offline or unknown locations are ignored. Each location counts as failed after the set number of failed checks in a row."
    >
      <RadioCards value={value} onValueChange={(v) => onChange(v as DownRule)} options={downRules} columns={3} />
    </FormField>
  );
}
