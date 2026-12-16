import type { ComponentProps } from "react";
import { cn } from "../../lib/cn";

/** Shared look of text inputs, textareas and select triggers. */
export const fieldClass =
  "w-full rounded-md border border-line bg-surface px-3 text-sm text-ink placeholder:text-muted/70 " +
  "focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:border-accent " +
  "aria-invalid:border-danger disabled:opacity-60";

/** <Input {...register("name")} />, or <Input mono /> for domains, IPs and codes. */
export function Input({ className, mono, ...props }: ComponentProps<"input"> & { mono?: boolean }) {
  return <input className={cn(fieldClass, "h-9", mono && "font-mono text-[13px]", className)} {...props} />;
}
