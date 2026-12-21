// Controls of the fleet form (useFleetForm): the same form for one instance and for every instance of the selection.
// A field with differing values shows "mixed" and, below it, the value of each instance as plain grey text; a changed
// field says where it is set when the user saves, with undo, and the values the instances had before.
import { useId, type ReactElement, type ReactNode } from "react";
import { FormField } from "../../components/FormField";
import { ListInput } from "../../components/ListInput";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Input } from "../../components/ui/input";
import { RadioCards, type RadioCardOption } from "../../components/ui/radio-cards";
import { Select, type SelectOption } from "../../components/ui/select";
import { Switch } from "../../components/ui/switch";
import { Textarea } from "../../components/ui/textarea";
import { cn } from "../../lib/cn";
import { StaleNote } from "../../lib/useStaleGuard";
import { beforeText, formatValue, mixedText } from "./formModel";
import { groupNotes, instanceSetLabel, instanceSetText } from "./notes";
import { InstanceProvider, type InstanceRef } from "./instance";
import { OneInstanceProvider, type FieldBinding, type FleetForm, type FormScope, type OwnBinding } from "./useFleetForm";

export { OneInstanceProvider, useFleetAll, useFleetForm } from "./useFleetForm";
export type { FieldBinding, FleetForm, OwnBinding } from "./useFleetForm";

/**
 * A settings form of exactly one instance outside the Settings page (a dialog opened from a page that needs the
 * setting): never the form of every instance, requests go to instance.
 */
export function OneInstanceSettings({ instance, children }: { instance: InstanceRef; children: ReactNode }) {
  return (
    <OneInstanceProvider value={true}>
      <InstanceProvider value={instance}>{children}</InstanceProvider>
    </OneInstanceProvider>
  );
}

/** "all 4 instances" or the one instance's name. */
export function scopeText(scope: FormScope): string {
  const n = scope.targets.length;
  if (scope.multi && n !== 1) return `all ${n} instances`;
  return scope.targets[0]?.name ?? "this instance";
}

/**
 * The line at the top of a fleet form: where a save goes ("Saves to: all 4 instances"), and the instances of the
 * selection that are not saved (offline, no answer, another version). Only on a controller; children add a note
 * (for example which instances follow shared settings).
 */
export function FleetScope<B, V>({ form, children }: { form: FleetForm<B, V>; children?: ReactNode }) {
  const s = form.scope;
  if (!s.fleet) return null;
  return (
    <div className="space-y-0.5 text-[13px]">
      <p>
        <span className="text-muted">Saves to: </span>
        <span className="font-medium">{scopeText(s)}</span>
        {s.multi && <span className="text-muted"> — choose one instance in the selector to change only that one</span>}
      </p>
      {s.skipped.length > 0 && (
        <p className="text-muted">
          Not saved on:{" "}
          {groupNotes(s.skipped.map((x) => ({ name: x.name, text: x.reason })))
            .map((g) => `${instanceSetText(g.names, s.total)} (${g.text})`)
            .join(" · ")}
        </p>
      )}
      {children}
    </div>
  );
}

/** "Set on all 4 instances when you save" / "Set on Hetzner when you save" / "Changed" without a fleet. */
function setText(scope: FormScope): string {
  if (!scope.fleet) return "Changed";
  return `Set on ${scopeText(scope)} when you save`;
}

/**
 * The line under a field: "Mixed npme, vicki: 30 · Hetzner: 14" while the values differ, or "Set on all 4 instances when you
 * save · undo" and "Before: …" while it is changed. Nothing otherwise.
 */
export function FieldNote<T>({ field, format = formatValue, id }: { field: FieldBinding<T>; format?: (v: T) => string; id?: string }) {
  if (field.changed) {
    return (
      <div id={id} className="mt-1.5 space-y-0.5 text-[13px]">
        <p className="text-accent">
          {setText(field.scope)} ·{" "}
          <button type="button" className="font-medium underline-offset-2 hover:underline" onClick={field.undo}>
            undo
          </button>
        </p>
        <p className="text-muted">Before: {beforeText(field.before, format)}</p>
      </div>
    );
  }
  if (field.mixed) {
    return (
      <p id={id} className="mt-1.5 text-[13px] text-muted">
        <span className="mr-1.5 font-medium text-warn">Mixed</span>
        {mixedText(field.values, format)}
      </p>
    );
  }
  return null;
}

type Common<T> = { field: FieldBinding<T>; label: ReactNode; help?: ReactNode; required?: boolean; format?: (v: T) => string; className?: string };

/** A FormField with the field's note below the control; for controls without their own Ff… component. */
export function FfField<T>({ field, label, help, required, format, className, children }: Common<T> & { children: ReactElement<object> }) {
  return (
    <div className={className}>
      <FormField label={label} help={help} required={required} error={field.error}>
        {children}
      </FormField>
      <FieldNote field={field} format={format} />
    </div>
  );
}

const mixedInput = "placeholder:text-warn";

/** A whole number (or decimal with step). Empty while mixed (placeholder "mixed"); emptied again = back to mixed. */
export function FfNumber({
  field,
  min,
  max,
  step,
  unit,
  inputClassName = "sm:max-w-40",
  ...rest
}: Common<number> & { min?: number; max?: number; step?: number; unit?: string; inputClassName?: string }) {
  const shown = field.raw ?? (field.value === undefined || Number.isNaN(field.value) ? "" : String(field.value));
  return (
    <FfField field={field} {...rest} format={rest.format ?? ((v) => (unit ? `${formatValue(v)} ${unit}` : formatValue(v)))}>
      <Input
        type="number"
        inputMode={step ? "decimal" : "numeric"}
        min={min}
        max={max}
        step={step}
        className={cn(inputClassName, field.mixed && mixedInput)}
        placeholder={field.mixed ? "mixed" : undefined}
        value={shown}
        onChange={(e) => {
          const t = e.target.value;
          if (t === "" && field.differs) field.undo();
          else field.set(t === "" ? Number.NaN : Number(t), t);
        }}
      />
    </FfField>
  );
}

/** A line of text. Empty while mixed; an emptied field is set empty on all (undo goes back to mixed). */
export function FfText({
  field,
  mono,
  placeholder,
  maxLength,
  type,
  inputClassName,
  ...rest
}: Common<string> & { mono?: boolean; placeholder?: string; maxLength?: number; type?: string; inputClassName?: string }) {
  return (
    <FfField field={field} {...rest}>
      <Input
        type={type}
        mono={mono}
        maxLength={maxLength}
        className={cn(inputClassName, field.mixed && mixedInput)}
        placeholder={field.mixed ? "mixed" : placeholder}
        value={field.value ?? ""}
        onChange={(e) => field.set(e.target.value)}
      />
    </FfField>
  );
}

/** Several lines of text (one entry per line). Empty while mixed; an emptied field is set empty on all (undo goes back). */
export function FfTextarea({ field, mono, placeholder, rows = 4, ...rest }: Common<string> & { mono?: boolean; placeholder?: string; rows?: number }) {
  return (
    <FfField field={field} {...rest}>
      <Textarea
        mono={mono}
        rows={rows}
        className={cn(field.mixed && mixedInput)}
        placeholder={field.mixed ? "mixed" : placeholder}
        value={field.value ?? ""}
        onChange={(e) => field.set(e.target.value)}
      />
    </FfField>
  );
}

/** A list of short values as chips (CIDRs, origins). Empty while mixed. */
export function FfList({ field, placeholder, ...rest }: Common<string[]> & { placeholder?: string }) {
  return (
    <FfField field={field} {...rest}>
      <ListInput value={field.value ?? []} placeholder={field.mixed ? "mixed" : placeholder} onChange={(v) => field.set(v)} />
    </FfField>
  );
}

/** A choice from a list; "— mixed —" while the values differ. */
export function FfSelect<T extends string>({ field, options, selectClassName, ...rest }: Common<T> & { options: SelectOption[]; selectClassName?: string }) {
  const label = (v: T) => options.find((o) => o.value === v)?.label ?? v;
  return (
    <FfField field={field} format={rest.format ?? label} {...rest}>
      <Select value={field.mixed ? undefined : field.value} placeholder="— mixed —" onValueChange={(v) => field.set(v as T)} options={options} className={selectClassName} />
    </FfField>
  );
}

/** A choice of a few cards; none picked while the values differ. */
export function FfRadioCards<T extends string>({ field, options, columns, ...rest }: Common<T> & { options: RadioCardOption[]; columns?: 1 | 2 | 3 }) {
  const label = (v: T) => options.find((o) => o.value === v)?.title ?? v;
  return (
    <FfField field={field} format={rest.format ?? label} {...rest}>
      <RadioCards value={field.mixed ? "" : (field.value ?? "")} onValueChange={(v) => field.set(v as T)} options={options} columns={columns} />
    </FfField>
  );
}

/** The striped look of a switch whose values differ (thumb in the middle). */
export const mixedSwitch =
  "bg-[repeating-linear-gradient(45deg,var(--color-warn-soft)_0_5px,var(--color-line)_5px_10px)] [&>span]:translate-x-[9px] [&>span]:bg-warn";

/** A switch; striped while the values differ (a click turns it on for all). */
export function FfSwitch({
  field,
  label,
  id,
  describedBy,
  disabled,
  className,
}: {
  field: FieldBinding<boolean>;
  label: string;
  id?: string;
  describedBy?: string;
  disabled?: boolean;
  className?: string;
}) {
  return (
    <Switch
      id={id}
      disabled={disabled}
      aria-label={id ? undefined : label}
      aria-describedby={describedBy}
      checked={field.mixed ? false : (field.value ?? false)}
      onCheckedChange={(c) => field.set(field.mixed ? true : c)}
      className={cn(field.mixed && mixedSwitch, className)}
      title={field.mixed ? "Mixed: click to turn it on for all" : undefined}
    />
  );
}

/** Label and help on the left, the switch on the right, the field's note below. */
export function FfSwitchRow({ field, label, help, children }: { field: FieldBinding<boolean>; label: string; help?: ReactNode; children?: ReactNode }) {
  const id = useId();
  return (
    <div>
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0">
          <label htmlFor={id} className="text-sm font-medium">
            {label}
          </label>
          {help && (
            <p id={`${id}-help`} className="mt-0.5 text-[13px] text-muted">
              {help}
            </p>
          )}
        </div>
        <FfSwitch field={field} label={label} id={id} describedBy={help ? `${id}-help` : undefined} className="mt-0.5" />
      </div>
      <FieldNote field={field} />
      {children}
    </div>
  );
}

/** A checkbox with its label; indeterminate while the values differ. */
export function FfCheckbox({ field, label }: { field: FieldBinding<boolean>; label: ReactNode }) {
  const id = useId();
  return (
    <div>
      <label htmlFor={id} className="flex items-start gap-2.5 text-sm">
        <Checkbox id={id} className="mt-0.5" checked={field.mixed ? "indeterminate" : (field.value ?? false)} onCheckedChange={(c) => field.set(c === true)} />
        {label}
      </label>
      <div className="pl-6.5">
        <FieldNote field={field} />
      </div>
    </div>
  );
}

/**
 * An instance-specific field (address, port, path, secret): one small control per instance, labelled with the
 * instance's name, saved to that instance only. One instance: the plain field.
 */
export function FfOwn<T>({
  own,
  label,
  help,
  required,
  format = formatValue,
  control,
}: {
  own: OwnBinding<T>;
  label: ReactNode;
  help?: ReactNode;
  required?: boolean;
  format?: (v: T) => string;
  /** The control of one instance's value. */
  control: (item: OwnBinding<T>["items"][number], ariaLabel: string) => ReactElement<object>;
}) {
  const id = useId();
  if (own.items.length <= 1) {
    const item = own.items[0];
    if (!item) return null;
    return (
      <div>
        <FormField label={label} help={help} required={required} error={item.error}>
          {control(item, typeof label === "string" ? label : "")}
        </FormField>
        {item.changed && (
          <p className="mt-1.5 text-[13px] text-muted">
            <span className="text-accent">
              {setText(own.scope)} ·{" "}
              <button type="button" className="font-medium underline-offset-2 hover:underline" onClick={item.undo}>
                undo
              </button>
            </span>{" "}
            · Before: {format(item.before)}
          </p>
        )}
      </div>
    );
  }
  return (
    <fieldset className="min-w-0">
      <legend id={`${id}-label`} className="mb-1.5 block text-sm font-medium">
        {label}
        {required && (
          <span className="ml-0.5 text-muted" aria-hidden>
            *
          </span>
        )}
        <span className="ml-2 text-xs font-normal text-muted">per instance</span>
      </legend>
      <div className="space-y-2">
        {own.items.map((item) => (
          <div key={item.id} className="grid items-start gap-x-3 gap-y-1 sm:grid-cols-[10rem_1fr]">
            <span className="truncate pt-2 text-[13px] text-muted" title={item.name}>
              {item.name}
            </span>
            <div className="min-w-0">
              {control(item, `${typeof label === "string" ? label : "Value"} on ${item.name}`)}
              {item.error && <p className="mt-1 text-[13px] text-danger">{item.error}</p>}
              {item.changed && (
                <p className="mt-1 text-[13px] text-muted">
                  <span className="text-accent">
                    Set on {item.name} when you save ·{" "}
                    <button type="button" className="font-medium underline-offset-2 hover:underline" onClick={item.undo}>
                      undo
                    </button>
                  </span>{" "}
                  · Before: {format(item.before)}
                </p>
              )}
            </div>
          </div>
        ))}
      </div>
      {help && <p className="mt-1.5 text-[13px] text-muted">{help}</p>}
    </fieldset>
  );
}

/**
 * A read-only value of every instance (a state, not a setting): the value once when every instance has it, else
 * "Mixed npme: works · vicki: not available".
 */
export function FleetInfo<B, V>({ form, label, text, children }: { form: FleetForm<B, V>; label: string; text: (b: B) => string; children?: (b: B) => ReactNode }) {
  const rows = form.rows;
  if (rows.length === 0) return null;
  const items = rows.map((r) => ({ id: r.id, name: r.name, value: text(r.body) }));
  const differs = items.some((i) => i.value !== items[0].value);
  return (
    <div>
      <h3 className="mb-2 text-sm font-medium">{label}</h3>
      {differs ? (
        <p className="text-[13px] text-muted">
          <span className="mr-1.5 font-medium text-warn">Mixed</span>
          {mixedText(items, (v) => v)}
        </p>
      ) : children ? (
        children(rows[0].body)
      ) : (
        <p className="text-sm">{items[0].value}</p>
      )}
    </div>
  );
}

/** "Someone else changed …": the instances whose values changed since the first edit; Load reloads (drops the edits). */
export function FleetStale<B, V>({ form, what }: { form: FleetForm<B, V>; what: string }) {
  if (form.stale.length === 0) return null;
  const on = form.scope.multi ? ` on ${instanceSetText(form.stale, form.scope.total)}` : "";
  return <StaleNote what={`${what}${on}`} onReload={form.discard} />;
}

/**
 * The end of a fleet form: the failures of the last save (per instance, with retry), the save and discard buttons and
 * how many changes go where. readOnly: the text instead of the buttons. onSave replaces the save (a confirm first).
 */
export function FleetSaveBar<B, V>({
  form,
  label,
  readOnly,
  readOnlyText,
  fields,
  canSaveClean,
  onSave,
  className,
}: {
  form: FleetForm<B, V>;
  label: string;
  readOnly?: boolean;
  readOnlyText?: string;
  /** Field names shown next to inputs (ProblemAlert lists the others). */
  fields?: string[];
  /** Save is possible without a change (stored settings were unreadable). */
  canSaveClean?: boolean;
  onSave?: () => void;
  className?: string;
}) {
  const save = onSave ?? (() => void form.save());
  const multiFailures = form.scope.multi && form.failures.length > 0;
  return (
    <div className={cn("space-y-3", className)}>
      {form.problem && <ProblemAlert problem={form.problem} fields={fields} />}
      {multiFailures && (
        <div role="alert" className="space-y-2 rounded-lg border border-danger/30 bg-danger-soft px-3.5 py-3 text-sm">
          <p className="font-medium">Not saved on {form.failures.length === 1 ? form.failures[0].name : `${form.failures.length} instances`}. Your changes are kept.</p>
          <ul className="space-y-1 text-[13px]">
            {/* The same error on several instances is listed once with their names. */}
            {groupNotes(
              form.failures.map((f) => ({ name: f.name, text: `${f.problem?.detail || f.problem?.title || f.problem?.code || "failed"}\n${f.problem?.hint ?? ""}` })),
            ).map((g) => {
              const [detail, hint] = g.text.split("\n");
              return (
                <li key={g.text}>
                  <span className="font-medium" title={g.names.join(", ")}>
                    {instanceSetLabel(g.names, form.scope.total)}:
                  </span>{" "}
                  {detail}
                  {hint && <span className="text-muted"> {hint}</span>}
                </li>
              );
            })}
          </ul>
          {!readOnly && (
            <Button variant="secondary" size="sm" pending={form.pending} disabled={!form.valid} onClick={save}>
              Retry on {form.failures.map((f) => f.name).join(", ")}
            </Button>
          )}
        </div>
      )}
      {readOnly ? (
        readOnlyText && <p className="text-[13px] text-muted">{readOnlyText}</p>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" pending={form.pending} disabled={(!form.dirty && !canSaveClean) || !form.valid || form.rows.length === 0} onClick={(e) => {
            e.preventDefault();
            save();
          }}>
            {label}
          </Button>
          {form.dirty && (
            <Button variant="ghost" onClick={form.discard} disabled={form.pending}>
              Discard changes
            </Button>
          )}
          {form.dirty && form.scope.fleet && (
            <span className="text-[13px] text-muted">
              {form.changes} {form.changes === 1 ? "change" : "changes"} → {scopeText(form.scope)}
            </span>
          )}
        </div>
      )}
    </div>
  );
}

/** A stored secret in a form: keep = send nothing, replace = send value, remove = send "". */
export type SecretValue = { action: "keep" | "replace" | "remove"; value: string };

export const keepSecret: SecretValue = { action: "keep", value: "" };

/** The value to send for a secret: undefined keeps the stored one. */
export function secretToSend(v: SecretValue): string | undefined {
  if (v.action === "replace") return v.value;
  if (v.action === "remove") return "";
  return undefined;
}

/** "Before" text of a secret field. */
export const secretText = (v: SecretValue) => (v.action === "replace" ? "a new value" : v.action === "remove" ? "removed" : "the stored value");

/** Checks a secret: a replace needs a value. */
export const secretRequired = (message: string) => (v: SecretValue) => (v.action === "replace" && v.value === "" ? message : undefined);

/** The control of a stored secret of one instance: set or not set with Set/Replace and Remove, or the new value. */
export function SecretControl({
  item,
  stored,
  ariaLabel,
  removeText = "It will be removed.",
}: {
  item: OwnBinding<SecretValue>["items"][number];
  stored: boolean;
  ariaLabel: string;
  removeText?: string;
}) {
  const v = item.value;
  if (v.action === "replace") {
    return (
      <div className="flex max-w-md gap-2">
        <Input type="password" autoComplete="new-password" aria-label={ariaLabel} value={v.value} onChange={(e) => item.set({ action: "replace", value: e.target.value })} />
        <Button type="button" variant="ghost" onClick={item.undo}>
          Cancel
        </Button>
      </div>
    );
  }
  if (v.action === "remove") {
    return (
      <div className="flex items-center gap-2 text-sm">
        <span>{removeText}</span>
        <Button type="button" variant="ghost" size="sm" onClick={item.undo}>
          Undo
        </Button>
      </div>
    );
  }
  return (
    <div className="flex flex-wrap items-center gap-2 text-sm">
      <span className="text-muted">{stored ? "set" : "not set"}</span>
      <Button type="button" variant="secondary" size="sm" onClick={() => item.set({ action: "replace", value: "" })}>
        {stored ? "Replace" : "Set"}
      </Button>
      {stored && (
        <Button type="button" variant="secondary" size="sm" onClick={() => item.set({ action: "remove", value: "" })}>
          Remove
        </Button>
      )}
    </div>
  );
}

/** Control of an instance-specific switch (FfOwn). */
export const ownSwitch = (item: OwnBinding<boolean>["items"][number], ariaLabel: string) => <Switch checked={item.value} onCheckedChange={item.set} aria-label={ariaLabel} />;

/** Control of an instance-specific line of text (FfOwn); mono for URLs, addresses and IDs. */
export const ownText =
  (o: { mono?: boolean; placeholder?: string; maxLength?: number; className?: string } = {}) =>
  (item: OwnBinding<string>["items"][number], ariaLabel: string) => (
    <Input mono={o.mono} autoComplete="off" placeholder={o.placeholder} maxLength={o.maxLength} className={o.className} aria-label={ariaLabel} value={item.value} onChange={(e) => item.set(e.target.value)} />
  );
