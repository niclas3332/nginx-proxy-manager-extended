import { Switch as S } from "radix-ui";
import type { ComponentProps } from "react";
import { cn } from "../../lib/cn";

/** <Switch checked={on} onCheckedChange={setOn} aria-label="Enabled" /> */
export function Switch({ className, ...props }: ComponentProps<typeof S.Root>) {
  return (
    <S.Root
      className={cn(
        "inline-flex h-5 w-9 shrink-0 items-center rounded-full border border-transparent bg-line transition-colors",
        "data-[state=checked]:bg-accent disabled:opacity-50",
        className,
      )}
      {...props}
    >
      <S.Thumb className="block size-4 translate-x-0.5 rounded-full bg-white shadow-sm transition-transform data-[state=checked]:translate-x-[18px] dark:bg-ink dark:data-[state=checked]:bg-accent-ink" />
    </S.Root>
  );
}
