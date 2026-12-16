import type { ComponentProps } from "react";
import { cn } from "../../lib/cn";
import { fieldClass } from "./input";

/** <Textarea mono rows={8} {...register("snippet")} /> — mono for nginx snippets and PEM text. */
export function Textarea({ className, mono, ...props }: ComponentProps<"textarea"> & { mono?: boolean }) {
  return (
    <textarea
      spellCheck={mono ? false : undefined}
      className={cn(fieldClass, "min-h-20 py-2 leading-relaxed", mono && "font-mono text-[13px]", className)}
      {...props}
    />
  );
}
