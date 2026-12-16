import { X } from "lucide-react";
import { Dialog as D } from "radix-ui";
import type { ComponentProps, ReactNode } from "react";
import { cn } from "../../lib/cn";

export const Dialog = D.Root;
export const DialogTrigger = D.Trigger;
export const DialogClose = D.Close;

/**
 * <Dialog open={open} onOpenChange={setOpen}>
 *   <DialogContent title="Turn off two-factor login" description="Enter a current code to confirm.">
 *     …body…
 *     <DialogFooter><DialogClose asChild><Button variant="secondary">Cancel</Button></DialogClose> …</DialogFooter>
 *   </DialogContent>
 * </Dialog>
 * Esc, the close button and a click outside close it; focus returns to the trigger.
 */
export function DialogContent({
  title,
  description,
  children,
  className,
  wide,
  ...props
}: Omit<ComponentProps<typeof D.Content>, "title"> & { title: ReactNode; description?: ReactNode; wide?: boolean }) {
  return (
    <D.Portal>
      {/* The overlay is the scroll container, so tall dialogs scroll on small screens. */}
      <D.Overlay className="fixed inset-0 z-50 grid place-items-center overflow-y-auto bg-ink/40 p-3 animate-fade-in sm:p-6 dark:bg-black/60">
        <D.Content
          className={cn(
            // min-w-0: a grid item is otherwise as wide as its longest unbreakable line, wider than a 360 px screen.
            "relative w-full min-w-0 rounded-xl border border-line bg-surface p-5 shadow-xl animate-pop-in",
            wide ? "max-w-3xl" : "max-w-md",
            className,
          )}
          {...(description ? {} : { "aria-describedby": undefined })}
          {...props}
        >
          <div className="mb-4 pr-8">
            <D.Title className="text-base font-semibold">{title}</D.Title>
            {description && <D.Description className="mt-1 text-sm text-muted">{description}</D.Description>}
          </div>
          {children}
          <D.Close
            className="absolute top-3.5 right-3.5 grid size-8 place-items-center rounded-md text-muted hover:bg-raised hover:text-ink"
            aria-label="Close"
          >
            <X className="size-4" />
          </D.Close>
        </D.Content>
      </D.Overlay>
    </D.Portal>
  );
}

/** Button row at the bottom of a dialog; stacks on narrow screens with the main action on top. */
export function DialogFooter({ className, ...props }: ComponentProps<"div">) {
  return <div className={cn("mt-5 flex flex-col-reverse gap-2 sm:flex-row sm:justify-end", className)} {...props} />;
}
