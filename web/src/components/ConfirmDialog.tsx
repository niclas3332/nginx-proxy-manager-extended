import { useState, type ReactNode } from "react";
import type { Problem } from "../api/client";
import { ProblemAlert } from "./ProblemAlert";
import { Button } from "./ui/button";
import { Dialog, DialogClose, DialogContent, DialogFooter, DialogTrigger } from "./ui/dialog";

/**
 * Asks before a destructive or far-reaching action. Name the object in the title.
 * <ConfirmDialog trigger={<Button variant="destructive">Delete</Button>} title='Delete host "shop"?'
 *   description="nginx stops serving shop.example.com." confirmLabel="Delete host" destructive
 *   onConfirm={() => del.mutateAsync(id)} pending={del.isPending} problem={del.error && toProblem(del.error)} />
 * Closes itself when onConfirm resolves; stays open (showing problem) when it rejects.
 * Controlled use: pass open + onOpenChange instead of trigger.
 */
export function ConfirmDialog({
  trigger,
  open,
  onOpenChange,
  title,
  description,
  confirmLabel,
  destructive,
  onConfirm,
  pending,
  problem,
  children,
}: {
  trigger?: ReactNode;
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  title: string;
  description?: ReactNode;
  confirmLabel: string;
  destructive?: boolean;
  onConfirm: () => unknown;
  pending?: boolean;
  problem?: Problem | null;
  children?: ReactNode;
}) {
  const [innerOpen, setInnerOpen] = useState(false);
  const isOpen = open ?? innerOpen;
  const setOpen = (o: boolean) => {
    setInnerOpen(o);
    onOpenChange?.(o);
  };
  return (
    <Dialog open={isOpen} onOpenChange={setOpen}>
      {trigger && <DialogTrigger asChild>{trigger}</DialogTrigger>}
      <DialogContent title={title} description={description}>
        {children}
        <ProblemAlert problem={problem ?? null} />
        <DialogFooter>
          <DialogClose asChild>
            <Button variant="secondary">Cancel</Button>
          </DialogClose>
          <Button
            variant={destructive ? "destructive" : "primary"}
            pending={pending}
            onClick={async () => {
              try {
                await onConfirm();
                setOpen(false);
              } catch {
                // The caller shows the error through problem.
              }
            }}
          >
            {confirmLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
