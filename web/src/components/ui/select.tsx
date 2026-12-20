import { Check, ChevronDown } from "lucide-react";
import type { ReactNode } from "react";
import { Select as S } from "radix-ui";
import { cn } from "../../lib/cn";
import { fieldClass } from "./input";

/** icon is shown before the label, in the list and in the closed select (for example a state dot). */
export type SelectOption = { value: string; label: string; description?: string; disabled?: boolean; icon?: ReactNode };

type SelectProps = {
  value: string | undefined;
  onValueChange: (v: string) => void;
  options: SelectOption[];
  placeholder?: string;
  id?: string;
  disabled?: boolean;
  className?: string;
  "aria-invalid"?: boolean;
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
            {options.map((o) => (
              <S.Item
                key={o.value}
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
            ))}
          </S.Viewport>
        </S.Content>
      </S.Portal>
    </S.Root>
  );
}
