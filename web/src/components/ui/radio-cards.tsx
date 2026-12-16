import { RadioGroup } from "radix-ui";
import type { ReactNode } from "react";
import { cn } from "../../lib/cn";

export type RadioCardOption = { value: string; title: string; description?: ReactNode; icon?: ReactNode; disabled?: boolean };

/**
 * Pick one of a few choices that each need a one-line explanation (host kind, certificate source, network policy).
 * <RadioCards value={kind} onValueChange={setKind} options={[{ value: "proxy", title: "Proxy", description: "…" }]} />
 */
export function RadioCards({
  value,
  onValueChange,
  options,
  columns = 2,
  className,
  ...rest
}: {
  value: string | undefined;
  onValueChange: (v: string) => void;
  options: RadioCardOption[];
  columns?: 1 | 2 | 3;
  className?: string;
  id?: string;
  "aria-label"?: string;
  "aria-labelledby"?: string;
  "aria-describedby"?: string;
  "aria-invalid"?: boolean;
  "aria-required"?: boolean;
}) {
  return (
    <RadioGroup.Root
      value={value}
      onValueChange={onValueChange}
      className={cn("grid gap-2", columns === 2 && "sm:grid-cols-2", columns === 3 && "sm:grid-cols-3", className)}
      {...rest}
    >
      {options.map((o) => (
        <RadioGroup.Item
          key={o.value}
          value={o.value}
          disabled={o.disabled}
          className={cn(
            "flex items-start gap-3 rounded-lg border border-line bg-surface p-3 text-left transition-colors",
            "hover:border-muted/60 data-[state=checked]:border-accent data-[state=checked]:bg-accent-soft/60",
            "disabled:opacity-50",
          )}
        >
          <span className="mt-0.5 grid size-4 shrink-0 place-items-center rounded-full border border-line bg-surface in-data-[state=checked]:border-accent">
            <RadioGroup.Indicator className="size-2 rounded-full bg-accent" />
          </span>
          <span className="min-w-0">
            <span className="flex items-center gap-2 text-sm font-medium [&_svg]:size-4 [&_svg]:text-muted">
              {o.icon}
              {o.title}
            </span>
            {o.description && <span className="mt-0.5 block text-[13px] text-muted">{o.description}</span>}
          </span>
        </RadioGroup.Item>
      ))}
    </RadioGroup.Root>
  );
}
