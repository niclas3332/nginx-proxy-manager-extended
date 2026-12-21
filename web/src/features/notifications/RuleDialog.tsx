import { Plus } from "lucide-react";
import { useMemo, useState } from "react";
import { Controller, useForm, useWatch } from "react-hook-form";
import type { Problem } from "../../api/client";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogFooter,
} from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { Select } from "../../components/ui/select";
import { SkeletonRows } from "../../components/ui/skeleton";
import { toast } from "../../components/ui/toast";
import { toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useCan } from "../auth/useMe";
import { CopiesScope, saveOnCopies, useCopies, type Copy } from "../fleet/copies";
import { useInstance } from "../fleet/instance";
import { useFleetInstances } from "../fleet/lists";
import { fleetIdOf } from "../fleet/fleetPick";
import { SharingProgress } from "../fleet/FleetPickNotes";
import { useFleetOffers, useFleetResolve } from "../fleet/useFleetPick";
import { RunsOnBody } from "../fleet/listUtil";
import { useHosts, type Host } from "../hosts/api";
import { ChannelDialog } from "./ChannelDialog";
import {
  saveRule,
  useChannels,
  useEventTypes,
  type NotifyChannel,
  type NotifyEventType,
  type NotifyRule,
  type NotifyRuleInput,
} from "./api";

type Values = {
  name: string;
  eventTypes: string[];
  hostIds: string[];
  channelIds: string[];
  repeat: string;
  quietStart: string;
  quietEnd: string;
};

export const repeatOptions = [
  { value: "0", label: "Never" },
  { value: "15", label: "15 min" },
  { value: "60", label: "1 h" },
  { value: "360", label: "6 h" },
  { value: "1440", label: "24 h" },
  { value: "10080", label: "7 days" },
];

export const repeatLabel = (minutes: number) =>
  repeatOptions.find((o) => o.value === String(minutes))?.label ??
  `${minutes} min`;

const all = "*";

/** Hosts that still exist; without a host list (no permission to read hosts) the stored selection stays as it is. */
function existingHosts(ids: string[], hosts: Host[] | undefined): string[] {
  return hosts ? ids.filter((id) => hosts.some((h) => h.id === id)) : ids;
}

// The stored host IDs stay, also those of deleted hosts: a rule whose hosts were all deleted matches nothing, and
// dropping them would turn it into "all hosts". They go away when the user changes the host selection.
const toValues = (r: NotifyRule | undefined): Values => ({
  name: r?.name ?? "",
  eventTypes: r?.event_types ?? [],
  hostIds: r?.host_ids ?? [],
  channelIds: r?.channel_ids ?? [],
  repeat: String(r?.repeat_minutes ?? 1440),
  quietStart: r?.quiet_start ?? "",
  quietEnd: r?.quiet_end ?? "",
});

function placeErrors(p: Problem): {
  fields: Record<string, string>;
  alert: Problem | null;
} {
  if (p.code === "name_taken")
    return {
      fields: { name: [p.detail, p.hint].filter(Boolean).join(" ") },
      alert: null,
    };
  return { fields: {}, alert: p };
}

function CheckRow({
  id,
  label,
  hint,
  checked,
  disabled,
  onChange,
}: {
  id: string;
  label: string;
  hint?: string;
  checked: boolean;
  disabled?: boolean;
  onChange: (c: boolean) => void;
}) {
  return (
    <div className="flex items-start gap-2.5">
      <Checkbox
        id={id}
        checked={checked}
        disabled={disabled}
        onCheckedChange={(c) => onChange(c === true)}
        className="mt-0.5"
      />
      <label htmlFor={id} className="min-w-0 text-sm">
        {label}
        {hint && <span className="block text-xs text-muted">{hint}</span>}
      </label>
    </div>
  );
}

const toggle = (list: string[], id: string, on: boolean) =>
  on ? [...list.filter((x) => x !== id), id] : list.filter((x) => x !== id);

function RuleForm({
  rule,
  events,
  channels,
  hosts,
  copyBody,
  onDone,
}: {
  rule?: NotifyRule;
  events: NotifyEventType[];
  channels: NotifyChannel[];
  hosts: Host[] | undefined;
  copyBody?: CopyBody;
  onDone: () => void;
}) {
  const inst = useInstance();
  const copies = useCopies();
  const fleetInstances = useFleetInstances();
  const form = useForm<Values>({ defaultValues: toValues(rule) });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  // On another fleet instance the controller's channels are offered too: the save shares the chosen ones first.
  const fleet = useFleetOffers<NotifyChannel>("notify_channel", channels);
  const resolve = useFleetResolve();
  const [sharing, setSharing] = useState<string | null>(null);
  const [addingChannel, setAddingChannel] = useState(false);
  const canAddChannel = useCan()("notifications:write");
  const guard = useStaleGuard(
    form,
    rule?.updated_at,
    () => toValues(rule),
    pending,
  );
  const placed = useMemo(
    () => (problem ? placeErrors(problem) : null),
    [problem],
  );
  const [eventTypes, hostIds, watchedChannels] = useWatch({
    control: form.control,
    name: ["eventTypes", "hostIds", "channelIds"],
  });
  const deletedHosts = hostIds.length - existingHosts(hostIds, hosts).length;
  const hadHosts = (rule?.host_ids ?? []).length > 0;
  const allEvents = eventTypes.includes(all);
  const hostScoped =
    allEvents || events.some((e) => e.host_scoped && eventTypes.includes(e.id));
  const repeatChoices = repeatOptions.some(
    (o) => o.value === form.getValues("repeat"),
  )
    ? repeatOptions
    : [
        ...repeatOptions,
        {
          value: form.getValues("repeat"),
          label: `${form.getValues("repeat")} min`,
        },
      ];

  const submit = form.handleSubmit(async (v) => {
    setProblem(null);
    setPending(true);
    try {
      const channelIds: string[] = [];
      for (const c of v.channelIds) channelIds.push(await resolve("notify_channel", c, setSharing));
      setSharing(null);
      if (channelIds.some((c, i) => c !== v.channelIds[i])) form.setValue("channelIds", channelIds);
      const body: NotifyRuleInput = {
        name: v.name.trim(),
        event_types: v.eventTypes,
        host_ids: hostScoped ? v.hostIds : [],
        channel_ids: channelIds,
        repeat_minutes: Number(v.repeat),
        quiet_start: v.quietStart,
        quiet_end: v.quietEnd,
        enabled: rule?.enabled ?? true,
      };
      const saved = await saveRule(body, rule?.id, inst);
      // The other identical copies of a grouped row get the same change.
      if (rule) await saveOnCopies(copies, async (c) => saveRule(copyBody ? copyBody(body, c) : body, c.id, c.ref), fleetInstances.nameOf(inst));
      toast({
        title: rule ? "Rule saved" : "Rule added",
        description: saved.name,
      });
      onDone();
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setSharing(null);
      setPending(false);
    }
  });

  // The error appears under the empty field.
  const bothOrNeither = (value: string, other: string) =>
    value !== "" || other === "" || "Set both times or neither.";

  return (
    <form
      noValidate
      onSubmit={(e) => {
        e.stopPropagation();
        void submit(e);
      }}
      className="space-y-5"
    >
      <CopiesScope />
      {guard.stale && <StaleNote what="rule" onReload={guard.reload} />}
      <FormField
        label="Name"
        required
        error={form.formState.errors.name?.message ?? placed?.fields.name}
      >
        <Input
          autoFocus={Boolean(rule)}
          placeholder="Certificates"
          {...form.register("name", {
            validate: (v) => v.trim() !== "" || "Enter a name.",
          })}
        />
      </FormField>

      <Controller
        control={form.control}
        name="eventTypes"
        rules={{
          validate: (v) => v.length > 0 || "Choose at least one event.",
        }}
        render={({ field }) => (
          <FormField
            label="Events"
            required
            error={form.formState.errors.eventTypes?.message}
          >
            <div
              role="group"
              className="max-h-56 space-y-2.5 overflow-y-auto rounded-lg border border-line p-3"
            >
              <CheckRow
                id="ev-all"
                label="All events"
                checked={allEvents}
                onChange={(c) => field.onChange(c ? [all] : [])}
              />
              {events.map((e) => (
                <CheckRow
                  key={e.id}
                  id={`ev-${e.id}`}
                  label={e.name}
                  hint={e.description}
                  checked={allEvents || field.value.includes(e.id)}
                  disabled={allEvents}
                  onChange={(c) => field.onChange(toggle(field.value, e.id, c))}
                />
              ))}
            </div>
          </FormField>
        )}
      />

      <Controller
        control={form.control}
        name="hostIds"
        render={({ field }) => (
          <FormField
            label="Only for these hosts"
            help={
              hostScoped
                ? "Empty: all hosts. Events that do not belong to a host never match a rule with hosts."
                : "Applies to events that belong to a host; choose such an event first."
            }
          >
            <div>
              <div
                role="group"
                className="max-h-40 space-y-2.5 overflow-y-auto rounded-lg border border-line p-3"
              >
                {(hosts ?? []).length === 0 && (
                  <p className="text-sm text-muted">
                    {hosts
                      ? "No hosts yet."
                      : "Hosts are not readable with your permissions."}
                  </p>
                )}
                {(hosts ?? []).map((h) => (
                  <CheckRow
                    key={h.id}
                    id={`host-${h.id}`}
                    label={h.name}
                    checked={hostIds.includes(h.id)}
                    disabled={!hostScoped}
                    onChange={(c) =>
                      field.onChange(
                        toggle(existingHosts(field.value, hosts), h.id, c),
                      )
                    }
                  />
                ))}
              </div>
              {hostScoped && deletedHosts > 0 && (
                <p className="mt-1.5 text-[13px] text-warn">
                  {deletedHosts === 1
                    ? "1 selected host was deleted."
                    : `${deletedHosts} selected hosts were deleted.`}{" "}
                  The rule matches nothing for deleted hosts. Changing the host
                  selection removes them.
                </p>
              )}
              {hostScoped && hadHosts && hostIds.length === 0 && (
                <p className="mt-1.5 text-[13px] text-warn">
                  No host selected: the rule applies to all hosts.
                </p>
              )}
            </div>
          </FormField>
        )}
      />

      <Controller
        control={form.control}
        name="channelIds"
        rules={{
          validate: (v) => v.length > 0 || "Choose at least one channel.",
        }}
        render={({ field }) => (
          <FormField
            label="Send to"
            required
            error={form.formState.errors.channelIds?.message}
          >
            <div
              role="group"
              className="max-h-40 space-y-2.5 overflow-y-auto rounded-lg border border-line p-3"
            >
              {channels.length === 0 && fleet.offers.length === 0 && (
                <p className="text-sm text-muted">No channel yet: add one here.</p>
              )}
              {channels.map((c) => (
                <CheckRow
                  key={c.id}
                  id={`ch-${c.id}`}
                  label={c.name}
                  hint={c.enabled ? undefined : "Disabled"}
                  checked={field.value.includes(c.id)}
                  onChange={(on) =>
                    field.onChange(toggle(field.value, c.id, on))
                  }
                />
              ))}
              {fleet.offers.length > 0 && (
                <p className="pt-1 text-xs font-medium text-muted">{fleet.group}</p>
              )}
              {fleet.offers.map((o) => (
                <CheckRow
                  key={o.item.id}
                  id={`ch-${o.item.id}`}
                  label={o.item.name}
                  hint={
                    o.reason ??
                    ([o.item.enabled ? "" : "Disabled", o.shared ? "already shared, its copy is on the way" : ""]
                      .filter(Boolean)
                      .join(" · ") ||
                      undefined)
                  }
                  checked={field.value.includes(o.item.id)}
                  disabled={Boolean(o.reason)}
                  onChange={(on) =>
                    field.onChange(toggle(field.value, o.item.id, on))
                  }
                />
              ))}
              {canAddChannel && (
                <Button variant="ghost" size="sm" onClick={() => setAddingChannel(true)}>
                  <Plus aria-hidden />
                  New channel
                </Button>
              )}
              <ChannelDialog
                open={addingChannel}
                onOpenChange={setAddingChannel}
                onCreated={(c) => field.onChange(toggle(field.value, c.id, true))}
              />
            </div>
          </FormField>
        )}
      />

      <Controller
        control={form.control}
        name="repeat"
        render={({ field }) => (
          <FormField
            label="Repeat"
            help="Sends the event again while the problem lasts, for example while a monitor stays down."
          >
            <Select
              value={field.value}
              onValueChange={field.onChange}
              options={repeatChoices}
            />
          </FormField>
        )}
      />

      <div>
        <p className="mb-1.5 text-sm font-medium">Quiet hours</p>
        <div className="grid grid-cols-2 gap-3">
          <FormField
            label="From"
            error={form.formState.errors.quietStart?.message}
          >
            <Input
              type="time"
              {...form.register("quietStart", {
                validate: (s, v) => bothOrNeither(s, v.quietEnd),
              })}
            />
          </FormField>
          <FormField
            label="Until"
            error={form.formState.errors.quietEnd?.message}
          >
            <Input
              type="time"
              {...form.register("quietEnd", {
                validate: (e, v) => bothOrNeither(e, v.quietStart),
              })}
            />
          </FormField>
        </div>
        <p className="mt-1.5 text-[13px] text-muted">
          Times in the server time zone. Critical events are sent at once.
        </p>
      </div>

      {watchedChannels.some((c) => fleetIdOf(c) !== null) && (
        <p className="text-[13px] text-muted">
          Channels from {fleet.controllerName} are shared with {fleet.instanceName} when you save; the copies are
          read-only and stay shared (change them on {fleet.controllerName}).
        </p>
      )}
      <SharingProgress text={sharing} />
      <ProblemAlert problem={placed?.alert ?? null} fields={[]} />
      <DialogFooter>
        <DialogClose asChild>
          <Button variant="secondary">Cancel</Button>
        </DialogClose>
        <Button type="submit" pending={pending}>
          {rule ? "Save rule" : "Add rule"}
        </Button>
      </DialogFooter>
    </form>
  );
}

/** The channels and hosts of the dialog's instance (InstanceProvider), then the form. */
/** The body for another copy of the rule (host and channel IDs differ per instance); absent = the same body. */
type CopyBody = (body: NotifyRuleInput, copy: Copy) => NotifyRuleInput;

function RuleDialogBody({ rule, copyBody, onDone }: { rule?: NotifyRule; copyBody?: CopyBody; onDone: () => void }) {
  const can = useCan();
  const events = useEventTypes();
  const channels = useChannels();
  const hosts = useHosts(can("hosts:read"));
  const loading =
    events.isPending ||
    channels.isPending ||
    (can("hosts:read") && hosts.isPending);
  const failed = events.error ?? channels.error;
  if (failed) return <ProblemAlert problem={toProblem(failed)} />;
  if (loading || !events.data || !channels.data) return <SkeletonRows />;
  return (
    <RuleForm
      key={rule?.id ?? "new"}
      rule={rule}
      events={events.data}
      channels={channels.data}
      hosts={hosts.data}
      copyBody={copyBody}
      onDone={onDone}
    />
  );
}

/**
 * Add (rule undefined) or edit a notification rule. Add asks "Runs on" under All on a controller; edit works on the
 * instance of the surrounding provider. Channels and hosts are those of that instance.
 */
export function RuleDialog({
  open,
  onOpenChange,
  rule,
  copyBody,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  rule?: NotifyRule;
  /** The body for the other identical copies a save also changes (useCopies). */
  copyBody?: CopyBody;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        title={rule ? `Edit "${rule.name}"` : "Add rule"}
        description="A rule sends the events you choose to the channels you choose."
        className="max-w-lg"
      >
        {open && (
          <RunsOnBody create={!rule}>
            <RuleDialogBody rule={rule} copyBody={copyBody} onDone={() => onOpenChange(false)} />
          </RunsOnBody>
        )}
      </DialogContent>
    </Dialog>
  );
}
