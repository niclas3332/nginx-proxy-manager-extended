import type { ReactNode } from "react";
import { DiffView } from "./DiffView";
import { Button } from "./ui/button";
import { Dialog, DialogClose, DialogContent, DialogFooter } from "./ui/dialog";

/**
 * Shows the nginx diff of a dry run and asks to save. Pair with useDryRunSave:
 * <ChangePreviewDialog open={save.diff !== null} diff={save.diff ?? ""} pending={save.pending}
 *   onOpenChange={(o) => !o && save.reset()} onConfirm={…} title="Save host" />
 * children are shown above the diff (e.g. what else the change includes).
 */
export function ChangePreviewDialog({
  open,
  diff,
  pending,
  onConfirm,
  onOpenChange,
  title,
  confirmLabel = "Save changes",
  children,
}: {
  open: boolean;
  diff: string;
  pending?: boolean;
  onConfirm: () => void;
  onOpenChange: (open: boolean) => void;
  title: string;
  confirmLabel?: string;
  children?: ReactNode;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        wide
        title={title}
        description="These are the changes to the nginx configuration. npme tests the new configuration before it goes live."
      >
        {children}
        <DiffView diff={diff} />
        <DialogFooter>
          <DialogClose asChild>
            <Button variant="secondary">Back to editing</Button>
          </DialogClose>
          <Button pending={pending} onClick={onConfirm}>
            {confirmLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
