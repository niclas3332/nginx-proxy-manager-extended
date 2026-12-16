import { Tooltip as T } from "radix-ui";
import type { ReactNode } from "react";

/** Mounted once in main.tsx. */
export const TooltipProvider = T.Provider;

/** <Tooltip content="Copy to clipboard"><Button size="icon" aria-label="Copy">…</Button></Tooltip> */
export function Tooltip({ content, children, side = "top" }: { content: ReactNode; children: ReactNode; side?: "top" | "right" | "bottom" | "left" }) {
  return (
    <T.Root>
      <T.Trigger asChild>{children}</T.Trigger>
      <T.Portal>
        <T.Content
          side={side}
          sideOffset={6}
          className="z-50 max-w-72 rounded-md bg-ink px-2 py-1 text-xs text-canvas shadow-md animate-fade-in"
        >
          {content}
        </T.Content>
      </T.Portal>
    </T.Root>
  );
}
