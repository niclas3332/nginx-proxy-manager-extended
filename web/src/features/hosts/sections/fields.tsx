import { useId, type ReactNode } from "react";
import {
  Controller,
  type FieldPath,
  type FieldPathValue,
  type UseFormReturn,
} from "react-hook-form";
import { Card, CardContent, CardHeader } from "../../../components/ui/card";
import { Checkbox } from "../../../components/ui/checkbox";
import { Switch } from "../../../components/ui/switch";
import { cn } from "../../../lib/cn";
import type { HostFormValues } from "../model";

export type HostFormApi = UseFormReturn<HostFormValues>;

/** One card of the host form. */
export function Section({
  title,
  description,
  children,
  id,
}: {
  title: string;
  description?: ReactNode;
  children: ReactNode;
  id?: string;
}) {
  return (
    <Card id={id}>
      <CardHeader title={title} description={description} />
      <CardContent className="space-y-5">{children}</CardContent>
    </Card>
  );
}

/** Error message of a field (client rule or API field error). */
export function errorOf(
  form: HostFormApi,
  name: FieldPath<HostFormValues>,
): string | undefined {
  return form.getFieldState(name, form.formState).error?.message;
}

type BoolPath = {
  [K in FieldPath<HostFormValues>]: FieldPathValue<
    HostFormValues,
    K
  > extends boolean
    ? K
    : never;
}[FieldPath<HostFormValues>];

/** On/off option with a label and a one-line explanation. */
export function SwitchField({
  form,
  name,
  label,
  help,
  disabled,
  onChanged,
}: {
  form: HostFormApi;
  name: BoolPath;
  label: string;
  help: ReactNode;
  disabled?: boolean;
  /** Called after the user changed the value. */
  onChanged?: (v: boolean) => void;
}) {
  const id = useId();
  const error = errorOf(form, name);
  return (
    <Controller
      control={form.control}
      name={name}
      render={({ field }) => (
        <div className="flex items-start justify-between gap-4">
          <div className="min-w-0">
            <label htmlFor={id} className="text-sm font-medium">
              {label}
            </label>
            <p id={`${id}-help`} className="mt-0.5 text-[13px] text-muted">
              {help}
            </p>
            {error && <p className="mt-1 text-[13px] text-danger">{error}</p>}
          </div>
          <Switch
            id={id}
            ref={field.ref}
            checked={field.value === true}
            onCheckedChange={(v) => {
              field.onChange(v);
              onChanged?.(v);
            }}
            onBlur={field.onBlur}
            disabled={disabled}
            aria-describedby={`${id}-help`}
            aria-invalid={error ? true : undefined}
            className="mt-0.5"
          />
        </div>
      )}
    />
  );
}

/**
 * Marks the block of a field that has no single input (radio cards, checkbox lists) for the form's focus-first-error
 * step: <div {...invalidBlock(error)}>…</div>
 */
export function invalidBlock(error: string | undefined): {
  "data-invalid"?: true;
} {
  return error ? { "data-invalid": true } : {};
}

/** Multi-select as a list of checkboxes: <CheckList value={ids} onChange={…} options={[{ value, label, detail }]} /> */
export function CheckList({
  value,
  onChange,
  options,
  label,
  invalid,
}: {
  value: string[];
  onChange: (v: string[]) => void;
  options: { value: string; label: string; detail?: ReactNode }[];
  label: string;
  invalid?: boolean;
}) {
  const base = useId();
  return (
    <ul
      role="group"
      aria-label={label}
      aria-invalid={invalid || undefined}
      className={cn(
        "divide-y divide-line rounded-lg border border-line",
        invalid && "border-danger",
      )}
    >
      {options.map((o, i) => {
        const id = `${base}-${i}`;
        const checked = value.includes(o.value);
        return (
          <li key={o.value} className="flex items-start gap-3 px-3 py-2.5">
            <Checkbox
              id={id}
              checked={checked}
              onCheckedChange={(c) =>
                onChange(
                  c === true
                    ? [...value, o.value]
                    : value.filter((v) => v !== o.value),
                )
              }
              className="mt-0.5"
            />
            <label htmlFor={id} className="min-w-0 flex-1 text-sm">
              <span className="font-medium">{o.label}</span>
              {o.detail && (
                <span className="mt-0.5 block text-[13px] text-muted">
                  {o.detail}
                </span>
              )}
            </label>
          </li>
        );
      })}
    </ul>
  );
}
