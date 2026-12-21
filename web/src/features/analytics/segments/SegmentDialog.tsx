import { useId, useState } from "react";
import { Controller, useForm, useWatch } from "react-hook-form";
import type { Problem } from "../../../api/client";
import { FormField } from "../../../components/FormField";
import { ProblemAlert } from "../../../components/ProblemAlert";
import { Button } from "../../../components/ui/button";
import { Checkbox } from "../../../components/ui/checkbox";
import { Dialog, DialogClose, DialogContent, DialogFooter } from "../../../components/ui/dialog";
import { Input } from "../../../components/ui/input";
import { Select } from "../../../components/ui/select";
import { Switch } from "../../../components/ui/switch";
import { toast } from "../../../components/ui/toast";
import { fieldErrors, problemCode, toProblem } from "../../../lib/problem";
import { StaleNote, useStaleGuard } from "../../../lib/useStaleGuard";
import type { InstanceRef } from "../../fleet/context";
import { useFleetInstances, useSelection } from "../../fleet/lists";
import { RunsOnField, useDefaultRunsOn } from "../../fleet/RunsOn";
import { useHostName } from "../api";
import { condText } from "../labels";
import { parseScopedId, type AnalyticsState } from "../state";
import { AlertFields } from "./AlertFields";
import { createSegment, updateSegment, type FleetSegment } from "./api";
import {
  alertBody,
  alertErrors,
  DEFAULT_ALERT,
  fromTrafficChoice,
  MAX_SEGMENT_NAME,
  SEGMENT_RANGES,
  segmentHost,
  segmentRange,
  segmentRangeNames,
  segmentToState,
  stateToSegment,
  toTrafficChoice,
  trafficChoices,
  type Segment,
  type SegmentFormValues,
  type SegmentInput,
  type SegmentRange,
} from "./model";

const rangeOptions = SEGMENT_RANGES.map((r) => ({ value: r, label: segmentRangeNames[r] }));
const botNames: Record<string, string> = { exclude: "Without bots", only: "Bots only" };

function editValues(s: Segment): SegmentFormValues {
  return {
    name: s.name,
    range: (SEGMENT_RANGES as string[]).includes(s.range) ? (s.range as SegmentRange) : "7d",
    traffic: toTrafficChoice(s.traffic),
    pinned: s.pinned,
    compare: s.compare,
    fleet: s.fleet,
    useCurrent: false,
    alert: { ...DEFAULT_ALERT, ...s.alert },
  };
}

/** The filters a saved filter applies, as chip texts ("Path starts with /api"), host and bots included. */
function FilterSummary({ state }: { state: AnalyticsState }) {
  const hostName = useHostName();
  const parts: string[] = [];
  if (state.filters.host) parts.push(`Host is ${hostName(state.filters.host)}`);
  for (const c of state.conds) {
    const t = condText(c);
    parts.push(`${t.field} ${t.op} ${t.values}`);
  }
  if (state.bots !== "include") parts.push(botNames[state.bots]);
  if (parts.length === 0) return <p className="text-[13px] text-muted">No filters: every request.</p>;
  return (
    <ul className="flex flex-wrap gap-1.5">
      {parts.map((p, i) => (
        <li key={i} className="max-w-full truncate rounded-full border border-line bg-raised/60 px-2.5 py-0.5 text-[13px]" title={p}>
          {p}
        </li>
      ))}
    </ul>
  );
}

function SwitchRow({ id, label, help, checked, onChange }: { id: string; label: string; help: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <div className="flex items-start justify-between gap-4">
      <div className="min-w-0">
        <label htmlFor={id} className="text-sm font-medium">
          {label}
        </label>
        <p id={`${id}-help`} className="mt-0.5 text-[13px] text-muted">
          {help}
        </p>
      </div>
      <Switch id={id} checked={checked} onCheckedChange={onChange} aria-describedby={`${id}-help`} className="mt-0.5" />
    </div>
  );
}

const shownFields = ["name", "range", "traffic", "alert.metric", "alert.op", "alert.threshold", "alert.window_minutes", "alert.min_requests"];

function SegmentForm({ state, segment, onDone }: { state: AnalyticsState; segment?: FleetSegment; onDone: (s: Segment) => void }) {
  const fleet = useFleetInstances();
  const sel = useSelection();
  const hostInstance = state.filters.host ? parseScopedId(state.filters.host).instance : null;
  const remoteHost = hostInstance !== null;
  const defaultTarget = useDefaultRunsOn();
  // Where a local saved filter is stored: an edited one stays where it is; a new one goes to the selected instance
  // (All: "Save on", the instance of the host filter first). Fleet saved filters are stored on this controller.
  const [target, setTarget] = useState<InstanceRef>(segment ? segment._instance : sel.value === "all" && hostInstance !== null ? hostInstance : defaultTarget);
  const owner = segment ? segment._instance : target;
  // Only this controller stores fleet saved filters.
  const fleetSwitch = (fleet.isController && (!segment || segment._instance === null)) || !!segment?.fleet;
  const form = useForm<SegmentFormValues>({
    defaultValues: segment
      ? editValues(segment)
      : {
          name: "",
          range: segmentRange(state.range),
          traffic: toTrafficChoice(state.traffic),
          pinned: false,
          compare: state.compare,
          fleet: fleet.isController && (sel.value === "all" || remoteHost),
          useCurrent: true,
          alert: DEFAULT_ALERT,
        },
  });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  const guard = useStaleGuard(form, segment ? String(segment.updated_at) : undefined, () => (segment ? editValues(segment) : form.getValues()), pending);
  const ids = useId();
  const serverErrors = problem ? fieldErrors(problem) : {};
  const useCurrent = useWatch({ control: form.control, name: "useCurrent" });
  const asFleet = useWatch({ control: form.control, name: "fleet" });
  const shown = segment && !useCurrent ? segmentToState(segment) : state;

  const submit = form.handleSubmit(async (v) => {
    setProblem(null);
    let bad = false;
    if (v.alert.enabled) {
      for (const [k, msg] of Object.entries(alertErrors(v.alert))) {
        form.setError(`alert.${k}` as `alert.${keyof SegmentFormValues["alert"]}`, { message: msg });
        bad = true;
      }
    }
    // The filters: those of the view (new, or "replace"), else the stored ones (their host in the form of v.fleet).
    let filters: Pick<SegmentInput, "filters" | "host" | "bots">;
    if (!segment || v.useCurrent) {
      const f = stateToSegment(state, v.fleet, v.fleet ? null : owner);
      if (f.hostError) {
        setProblem({ status: 422, code: "invalid_input", detail: f.hostError });
        bad = true;
      }
      filters = { filters: f.filters, host: f.host, bots: f.bots };
    } else {
      const h = segmentHost(segmentToState(segment).filters.host, v.fleet, v.fleet ? null : owner);
      if (h.error) {
        setProblem({ status: 422, code: "invalid_input", detail: h.error });
        bad = true;
      }
      filters = { filters: segment.filters ?? [], host: h.host ?? "", bots: segment.bots };
    }
    if (bad) return;
    const body: SegmentInput = {
      name: v.name.trim(),
      range: v.range,
      traffic: fromTrafficChoice(v.traffic),
      pinned: v.pinned,
      compare: v.compare,
      ...filters,
      ...(fleetSwitch ? { fleet: v.fleet } : {}),
    };
    // A switched-off alert keeps its settings when the saved filter had one.
    if (v.alert.enabled) body.alert = alertBody(v.alert);
    else if (segment?.alert) body.alert = { ...segment.alert, enabled: false };
    setPending(true);
    try {
      const on = v.fleet ? null : owner;
      const saved = segment ? await updateSegment(segment.id, body, segment._instance) : await createSegment(body, on);
      form.reset(v);
      toast({ title: segment ? `Saved filter “${saved.name}” updated` : `Filter saved as “${saved.name}”` });
      onDone(saved);
    } catch (e) {
      const p = toProblem(e);
      if (problemCode(e) === "segment_exists") form.setError("name", { message: "Another saved filter has this name." });
      else setProblem(p);
    } finally {
      setPending(false);
    }
  });

  return (
    <form noValidate onSubmit={submit} className="space-y-4">
      {guard.stale && <StaleNote what="saved filter" onReload={guard.reload} />}
      <FormField label="Name" required error={form.formState.errors.name?.message ?? serverErrors.name}>
        <Input
          autoFocus
          maxLength={MAX_SEGMENT_NAME}
          placeholder="Retro plugin"
          {...form.register("name", {
            validate: (n) => (n.trim().length >= 1 && n.trim().length <= MAX_SEGMENT_NAME) || `Enter a name of 1 to ${MAX_SEGMENT_NAME} characters.`,
          })}
        />
      </FormField>
      <div className="space-y-2">
        <p className="text-sm font-medium">Filters</p>
        <FilterSummary state={shown} />
        {segment && (
          <label className="flex items-center gap-2 text-[13px]" htmlFor={`${ids}-cur`}>
            <Controller control={form.control} name="useCurrent" render={({ field }) => <Checkbox id={`${ids}-cur`} checked={field.value} onCheckedChange={(c) => field.onChange(c === true)} />} />
            Replace them with the filters of this view
          </label>
        )}
      </div>
      <div className="grid gap-4 sm:grid-cols-2">
        <FormField label="Range" error={serverErrors.range} help="The range it opens with and the dashboard card shows.">
          <Controller control={form.control} name="range" render={({ field }) => <Select value={field.value} onValueChange={(x) => field.onChange(x as SegmentRange)} options={rangeOptions} />} />
        </FormField>
        <FormField label="Own traffic" error={serverErrors.traffic}>
          <Controller control={form.control} name="traffic" render={({ field }) => <Select value={field.value} onValueChange={field.onChange} options={trafficChoices} />} />
        </FormField>
      </div>
      <Controller
        control={form.control}
        name="pinned"
        render={({ field }) => <SwitchRow id={`${ids}-pin`} label="Pin to the dashboard" help="Shows a card with requests, visitors and the status split." checked={field.value} onChange={field.onChange} />}
      />
      <Controller
        control={form.control}
        name="compare"
        render={({ field }) => <SwitchRow id={`${ids}-cmp`} label="Compare with the previous period" help="The card and the views show the range of the same length before." checked={field.value} onChange={field.onChange} />}
      />
      {fleetSwitch && (
        <Controller
          control={form.control}
          name="fleet"
          render={({ field }) => (
            <SwitchRow
              id={`${ids}-fleet`}
              label="Run on all instances"
              help={`Under All the views, the card and the alert add up every instance. Off: only ${fleet.nameOf(segment ? segment._instance : target)}.`}
              checked={field.value}
              onChange={field.onChange}
            />
          )}
        />
      )}
      {!segment && !asFleet && <RunsOnField value={target} onChange={setTarget} />}
      {segment && segment._instance !== null && <p className="text-[13px] text-muted">Stored on {segment._instanceName}.</p>}
      <AlertFields form={form} serverErrors={serverErrors} />
      <ProblemAlert problem={problem} fields={shownFields} />
      <DialogFooter>
        <DialogClose asChild>
          <Button variant="secondary">Cancel</Button>
        </DialogClose>
        <Button type="submit" pending={pending}>
          {segment ? "Save changes" : "Save filter"}
        </Button>
      </DialogFooter>
    </form>
  );
}

/**
 * "Save current filters…" (no segment) or "Edit" of a saved filter: name, range, own traffic, pin, compare, fleet and
 * alert. The form mounts on open, so every open starts from the current values.
 */
export function SegmentDialog({
  open,
  onOpenChange,
  state,
  segment,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  state: AnalyticsState;
  segment?: FleetSegment;
  onSaved?: (s: Segment) => void;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        title={segment ? `Edit saved filter “${segment.name}”` : "Save current filters"}
        description={segment ? undefined : "Saved filters are shared by every admin of this instance."}
      >
        <SegmentForm
          key={segment?.id ?? "new"}
          state={state}
          segment={segment}
          onDone={(s) => {
            onOpenChange(false);
            onSaved?.(s);
          }}
        />
      </DialogContent>
    </Dialog>
  );
}

