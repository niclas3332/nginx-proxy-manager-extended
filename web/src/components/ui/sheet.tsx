import { X } from "lucide-react";
import { Dialog as D } from "radix-ui";
import type { ComponentProps, ReactNode } from "react";
import { cn } from "../../lib/cn";

export const Sheet = D.Root;
export const SheetTrigger = D.Trigger;
export const SheetClose = D.Close;

/** Panel that slides in from the left (mobile navigation). <Sheet><SheetTrigger/><SheetContent title="Menu">…</SheetContent></Sheet> */
export function SheetContent({
  title,
  children,
  className,
  ...props
}: Omit<ComponentProps<typeof D.Content>, "title"> & { title: ReactNode }) {
  return (
    <D.Portal>
      <D.Overlay className="fixed inset-0 z-50 bg-ink/40 animate-fade-in dark:bg-black/60" />
      <D.Content
        aria-describedby={undefined}
        className={cn(
          "fixed inset-y-0 left-0 z-50 flex w-72 max-w-[85vw] flex-col border-r border-line bg-surface shadow-xl animate-slide-in-left",
          className,
        )}
        {...props}
      >
        <D.Title className="sr-only">{title}</D.Title>
        {children}
        <D.Close
          className="absolute top-3 right-3 grid size-8 place-items-center rounded-md text-muted hover:bg-raised hover:text-ink"
          aria-label="Close menu"
        >
          <X className="size-4" />
        </D.Close>
      </D.Content>
    </D.Portal>
  );
}
