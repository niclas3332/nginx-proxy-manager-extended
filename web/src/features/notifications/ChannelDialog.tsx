import { useMemo, useState } from "react";
import { CopiesScope, saveOnCopies, useCopies } from "../fleet/copies";
import { useInstance } from "../fleet/instance";
import { useFleetInstances } from "../fleet/lists";
import { RunsOnBody } from "../fleet/listUtil";
import { ShareCard } from "../fleet/ShareCard";
import { Controller, useForm, useWatch } from "react-hook-form";
import type { Problem } from "../../api/client";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogFooter,
} from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { Select } from "../../components/ui/select";
import { SkeletonRows } from "../../components/ui/skeleton";
import { Switch } from "../../components/ui/switch";
import { Textarea } from "../../components/ui/textarea";
import { toast } from "../../components/ui/toast";
import { fieldErrors, toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import {
  saveChannel,
  useChannelTypes,
  useEventTypes,
  type NotifyChannel,
  type NotifyChannelInput,
  type NotifyChannelType,
} from "./api";
import {
  channelInput,
  secretsError,
  type ChannelFormValues,
  type FieldSpec,
} from "./channelForm";

/** Top-level names of the webhook template data (Go field names), see the webhook format of the channel. */
const templateBase = [
  ".Type",
  ".TypeName",
  ".Severity",
  ".Title",
  ".Message",
  ".Time",
  ".URL",
  ".Color",
  ".Hosts",
  ".Version",
  ".AdminURL",
];

const toValues = (
  c: NotifyChannel | undefined,
  fields: FieldSpec[],
): ChannelFormValues => ({
  name: c?.name ?? "",
  enabled: c?.enabled ?? true,
  // Secrets stay empty: the API never returns them. Defaults are shown for new channels.
  values: Object.fromEntries(
    fields
      .filter((f) => !f.secret)
      .map((f) => [f.name, c ? (c.config[f.name] ?? "") : f.default]),
  ),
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
  const fields: Record<string, string> = {};
  let other = false;
  for (const [k, msg] of Object.entries(fieldErrors(p))) {
    if (k === "name" || k.startsWith("config.") || k.startsWith("secrets."))
      fields[k] = msg;
    else other = true;
  }
  if (Object.keys(fields).length > 0 && !other)
    return {
      fields,
      alert: {
        status: p.status,
        code: p.code,
        detail: "Fix the fields marked in red, then save again.",
      },
    };
  return { fields, alert: p };
}

function FieldInput({
  field,
  editing,
  form,
  error,
  templateNote,
  requiredExtra,
}: {
  field: FieldSpec;
  editing: boolean;
  form: ReturnType<typeof useForm<ChannelFormValues>>;
  error?: string;
  templateNote?: string;
  requiredExtra?: boolean;
}) {
  const name = `values.${field.name}` as const;
  const stored = editing && field.secret;
  const help =
    [field.help, templateNote].filter(Boolean).join(" ") || undefined;
  const label = (
    <>
      {field.label}
      {stored && (
        <span className="ml-2 text-xs font-normal text-muted">stored</span>
      )}
    </>
  );
  // Required fields are checked here; a stored secret may stay empty on edit (secretsError checks the rest).
  const required =
    (field.required && !(editing && field.secret)) || Boolean(requiredExtra);
  const rules = {
    validate: (v: string | undefined) =>
      !required ||
      (v ?? "").trim() !== "" ||
      `Enter ${field.label.toLowerCase()}.`,
  };
  if (field.kind === "select") {
    // FormField inside render: FormField gives its child the id and aria attributes, so the child must be the Select.
    return (
      <Controller
        control={form.control}
        name={name}
        render={({ field: c }) => (
          <FormField label={label} required={required} help={help} error={error}>
            <Select
              value={c.value || undefined}
              onValueChange={c.onChange}
              options={(field.options ?? []).map((o) => ({ value: o, label: o }))}
            />
          </FormField>
        )}
      />
    );
  }
  let control;
  if (field.kind === "textarea") {
    control = (
      <Textarea
        mono
        rows={7}
        maxLength={field.max_length}
        {...form.register(name, rules)}
      />
    );
  } else {
    control = (
      <Input
        type={
          field.secret
            ? "password"
            : field.kind === "number"
              ? "number"
              : "text"
        }
        autoComplete={field.secret ? "new-password" : "off"}
        spellCheck={false}
        mono={field.kind !== "emails"}
        maxLength={field.max_length}
        placeholder={stored ? "Stored — leave empty to keep" : undefined}
        {...form.register(name, rules)}
      />
    );
  }
  return (
    <FormField label={label} required={required} help={help} error={error}>
      {control}
    </FormField>
  );
}

function ChannelForm({
  channel,
  types,
  onDone,
}: {
  channel?: NotifyChannel;
  types: NotifyChannelType[];
  onDone: (saved?: NotifyChannel) => void;
}) {
  const inst = useInstance();
  const copies = useCopies();
  const fleet = useFleetInstances();
  const events = useEventTypes();
  const [typeId, setTypeId] = useState(channel?.type ?? "");
  const type = types.find((t) => t.id === typeId);
  const fields = useMemo<FieldSpec[]>(() => type?.fields ?? [], [type]);
  const editing = Boolean(channel);
  const form = useForm<ChannelFormValues>({
    defaultValues: toValues(channel, fields),
  });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  const guard = useStaleGuard(
    form,
    channel?.updated_at,
    () => toValues(channel, fields),
    pending,
  );
  const placed = useMemo(
    () => (problem ? placeErrors(problem) : null),
    [problem],
  );
  const err = (k: string) =>
    (k === "name" ? form.formState.errors.name?.message : undefined) ??
    placed?.fields[k];

  const pickType = (id: string) => {
    setTypeId(id);
    form.reset({
      ...toValues(undefined, types.find((t) => t.id === id)?.fields ?? []),
      name: form.getValues("name"),
    });
    setProblem(null);
  };

  // The webhook template and content type only apply to the custom format (the channel type says so in the help text).
  const format = useWatch({ control: form.control, name: "values.format" });
  const visible = useMemo(
    () =>
      fields.filter(
        (f) =>
          !(
            type?.id === "webhook" &&
            (f.name === "template" || f.name === "content_type") &&
            format !== "custom"
          ),
      ),
    [fields, type, format],
  );

  const templateFields = useMemo(() => {
    const keys = new Set<string>();
    for (const e of events.data ?? [])
      for (const k of e.fields ?? []) keys.add(k);
    return [...templateBase, ...[...keys].sort().map((k) => `.Fields.${k}`)];
  }, [events.data]);

  const submit = form.handleSubmit(async (v) => {
    setProblem(null);
    if (!type) {
      setProblem({
        status: 0,
        code: "invalid_input",
        detail: "Choose a channel type.",
      });
      return;
    }
    const secretProblem = secretsError(visible, v, editing);
    if (secretProblem) {
      setProblem({ status: 0, code: "invalid_input", detail: secretProblem });
      return;
    }
    setPending(true);
    try {
      const body = channelInput(type.id, visible, v) as NotifyChannelInput;
      const saved = await saveChannel(body, channel?.id, inst);
      // The other identical copies of a grouped row get the same change (same type and settings, so the same body).
      if (channel) await saveOnCopies(copies, (c) => saveChannel(body, c.id, c.ref), fleet.nameOf(inst));
      toast({
        title: editing ? "Channel saved" : "Channel added",
        description: saved.name,
      });
      onDone(saved);
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  });

  return (
    // stopPropagation: React passes events up through portals, so a submit here would also submit a form around the dialog.
    <form
      noValidate
      onSubmit={(e) => {
        e.stopPropagation();
        void submit(e);
      }}
      className="space-y-5"
    >
      <CopiesScope />
      {guard.stale && <StaleNote what="channel" onReload={guard.reload} />}
      <FormField label="Channel type" required help={type?.description}>
        <Select
          value={typeId || undefined}
          onValueChange={pickType}
          disabled={editing}
          options={types.map((t) => ({ value: t.id, label: t.name }))}
          placeholder="Choose a type…"
        />
      </FormField>
      {type && (
        <>
          <FormField
            label="Name"
            required
            help="A name you recognise in rules, for example “Phone”."
            error={err("name")}
          >
            <Input
              autoFocus={editing}
              placeholder="Phone"
              {...form.register("name", {
                validate: (v) => v.trim() !== "" || "Enter a name.",
              })}
            />
          </FormField>
          {visible.map((f) => (
            <FieldInput
              key={`${type.id}-${f.name}`}
              field={f}
              editing={editing}
              form={form}
              error={err(`config.${f.name}`) ?? err(`secrets.${f.name}`)}
              requiredExtra={
                type.id === "webhook" && f.name === "template"
              }
              templateNote={
                type.id === "webhook" && f.name === "template"
                  ? `Template fields: ${templateFields.join(", ")}.`
                  : undefined
              }
            />
          ))}
          {type.subscriptions && (
            <p className="text-[13px] text-muted">
              Browsers subscribe on your admin domain. Save the channel first,
              then subscribe from the channel list. On iPhone and iPad, add
              npme to the home screen first.
            </p>
          )}
          <div className="flex items-center justify-between gap-4">
            <label htmlFor="channel-enabled" className="text-sm font-medium">
              Enabled
            </label>
            <Controller
              control={form.control}
              name="enabled"
              render={({ field }) => (
                <Switch
                  id="channel-enabled"
                  checked={field.value}
                  onCheckedChange={field.onChange}
                />
              )}
            />
          </div>
        </>
      )}
      <ProblemAlert problem={placed?.alert ?? null} fields={[]} />
      <DialogFooter>
        <DialogClose asChild>
          <Button variant="secondary">Cancel</Button>
        </DialogClose>
        <Button type="submit" pending={pending} disabled={!type}>
          {editing ? "Save channel" : "Add channel"}
        </Button>
      </DialogFooter>
    </form>
  );
}

/** Add (channel undefined) or edit a notification channel. Secret values live only in this form. */
export function ChannelDialog({
  open,
  onOpenChange,
  channel,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  channel?: NotifyChannel;
  /** Inline add (rule dialog): the channel is added on the surrounding instance (no "Runs on") and handed over. */
  onCreated?: (c: NotifyChannel) => void;
}) {
  const types = useChannelTypes();
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        title={channel ? `Edit "${channel.name}"` : "Add channel"}
        description="A channel is a place npme sends notifications to. Rules decide which events go where."
        className="max-w-lg"
      >
        {open &&
          (types.isPending ? (
            <SkeletonRows />
          ) : types.isError ? (
            <ProblemAlert problem={toProblem(types.error)} />
          ) : (
            <>
              {/* Add asks "Runs on" under All on a controller; edit works on the instance of the surrounding provider. */}
              <RunsOnBody create={!channel && !onCreated}>
                <ChannelForm
                  key={channel?.id ?? "new"}
                  channel={channel}
                  types={types.data}
                  onDone={(c) => {
                    if (c && !channel) onCreated?.(c);
                    onOpenChange(false);
                  }}
                />
              </RunsOnBody>
              {channel && !channel.fleet_managed && (
                <ShareCard kind="notify_channel" id={channel.id} />
              )}
            </>
          ))}
      </DialogContent>
    </Dialog>
  );
}
