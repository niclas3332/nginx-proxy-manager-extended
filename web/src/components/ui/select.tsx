import { Check, ChevronDown } from "lucide-react";
import type { ReactNode } from "react";
import { Select as S } from "radix-ui";
import { cn } from "../../lib/cn";
import { fieldClass } from "./input";

/**
 * icon is shown before the label, in the list and in the closed select (for example a state dot). Options with a
 * group are listed under that heading; neighbouring options of the same group form one group.
 */
export type SelectOption = { value: string; label: string; description?: string; disabled?: boolean; icon?: ReactNode; group?: string };

function SelectItem({ o }: { o: SelectOption }) {
  return (
    <S.Item
      value={o.value}
      disabled={o.disabled}
      className="relative flex cursor-default flex-col rounded-md py-1.5 pr-8 pl-2.5 text-sm outline-none select-none data-disabled:opacity-50 data-highlighted:bg-raised"
    >
      <S.ItemText>
        {o.icon ? (
          <span className="inline-flex items-center gap-2">
            {o.icon}
            {o.label}
          </span>
        ) : (
          o.label
        )}
      </S.ItemText>
      {o.description && <span className="text-xs text-muted">{o.description}</span>}
      <S.ItemIndicator className="absolute top-2 right-2">
        <Check className="size-4 text-accent" aria-hidden />
      </S.ItemIndicator>
    </S.Item>
  );
}

/** Runs of neighbouring options with the same group (undefined = no heading). */
function groupsOf(options: SelectOption[]): { name: string | undefined; items: SelectOption[] }[] {
  const out: { name: string | undefined; items: SelectOption[] }[] = [];
  for (const o of options) {
    const last = out.at(-1);
    if (last && last.name === o.group) last.items.push(o);
    else out.push({ name: o.group, items: [o] });
  }
  return out;
}

type SelectProps = {
  value: string | undefined;
  onValueChange: (v: string) => void;
  options: SelectOption[];
  placeholder?: string;
  id?: string;
  disabled?: boolean;
  className?: string;
  "aria-invalid"?: boolean;
  "aria-label"?: string;
  "aria-labelledby"?: string;
  "aria-describedby"?: string;
};

/**
 * <Select value={v} onValueChange={setV} options={[{ value: "tcp", label: "TCP" }]} />
 * Radix does not allow "" as an option value; map "none" to "" in the form model instead.
 */
export function Select({ value, onValueChange, options, placeholder = "Choose…", id, className, ...rest }: SelectProps) {
  return (
    <S.Root value={value} onValueChange={onValueChange} disabled={rest.disabled}>
      <S.Trigger
        id={id}
        aria-invalid={rest["aria-invalid"]}
        aria-label={rest["aria-label"]}
        aria-labelledby={rest["aria-labelledby"]}
        aria-describedby={rest["aria-describedby"]}
        className={cn(fieldClass, "flex h-9 items-center justify-between gap-2 text-left data-placeholder:text-muted", className)}
      >
        <S.Value placeholder={placeholder} />
        <S.Icon>
          <ChevronDown className="size-4 text-muted" aria-hidden />
        </S.Icon>
      </S.Trigger>
      <S.Portal>
        <S.Content
          position="popper"
          sideOffset={4}
          className="z-50 max-h-(--radix-select-content-available-height) min-w-(--radix-select-trigger-width) overflow-hidden rounded-lg border border-line bg-surface shadow-lg animate-fade-in"
        >
          <S.Viewport className="p-1">
            {groupsOf(options).map((g, i) =>
              g.name === undefined ? (
                g.items.map((o) => <SelectItem key={o.value} o={o} />)
              ) : (
                <S.Group key={`group:${i}`}>
                  <S.Label className="px-2.5 pt-2 pb-1 text-xs font-medium text-muted">{g.name}</S.Label>
                  {g.items.map((o) => (
                    <SelectItem key={o.value} o={o} />
                  ))}
                </S.Group>
              ),
            )}
          </S.Viewport>
        </S.Content>
      </S.Portal>
    </S.Root>
  );
}
