// Dialog for an action on an entry that exists on several instances (Unblock, Allow, Delete, …): the user picks the
// instances, the action runs on each picked one through the fleet proxy (clientFor), and the dialog lists the result
// per instance.
//
//   <InstanceChooserButton label="Unblock" title={`Unblock ${ip}`} actionLabel="Unblock"
//     targets={entry.rows.map((r) => ({ ref: r._instance, name: r._instanceName, row: r, skip: skip(r._instance) }))}
//     run={(row, client) => client.DELETE("/api/v1/scanner/blocks/{id}", …).then(unwrap)} />
import type { Client } from "openapi-fetch";
import { CircleCheck, CircleMinus, CircleX } from "lucide-react";
import { useCallback, useId, useState, type ReactNode } from "react";
import { clientFor } from "../../api/client";
import type { paths } from "../../api/schema";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Dialog, DialogClose, DialogContent, DialogFooter } from "../../components/ui/dialog";
import { toast } from "../../components/ui/toast";
import { can as canGrant } from "../../lib/grants";
import { toProblem } from "../../lib/problem";
import { useMe } from "../auth/useMe";
import type { InstanceRef } from "./context";

/** One instance the action can run on. skip = why it cannot (read-only, missing right); it is listed, not picked. */
export type ChooserTarget<R> = { ref: InstanceRef; name: string; row: R; skip?: string };

/** Result of the action on one instance. */
export type ChooserResult = { state: "ok" | "failed" | "skipped"; text?: string };

/**
 * Why an action cannot run on an instance, undefined = it can. readOnly = instance keys ("local" or ID) that are
 * offline or run another version (useReadOnlyInstances); scope = the right the action needs on all resources (a
 * remote instance gets only the caller's grants on all resources).
 */
export function useInstanceSkip(scope: string, readOnly: Set<string>): (ref: InstanceRef) => string | undefined {
  const grants = useMe().data?.grants;
  return useCallback(
    (ref: InstanceRef) => {
      if (readOnly.has(ref ?? "local")) return "read-only: offline or another npme version";
      if (!canGrant(grants ?? [], scope, "*")) return `missing right ${scope}`;
      return undefined;
    },
    [grants, scope, readOnly],
  );
}

type ChooserProps<R> = {
  title: string;
  description?: ReactNode;
  /** Text of the run button, e.g. "Unblock". */
  actionLabel: string;
  destructive?: boolean;
  targets: ChooserTarget<R>[];
  /**
   * Runs the action on one instance (client = the API client of that instance, through the fleet proxy for another
   * one). A returned text is shown next to the instance's result. Throwing = failed (the problem detail is shown).
   */
  run: (row: R, client: Client<paths>, ref: InstanceRef) => Promise<string | void>;
  /** Called once after a run (for example to refetch lists of the instances). */
  onFinished?: (results: ChooserResult[]) => void;
};

function ResultLine({ result }: { result: ChooserResult | undefined }) {
  if (!result) return null;
  const Icon = result.state === "ok" ? CircleCheck : result.state === "failed" ? CircleX : CircleMinus;
  const tone = result.state === "ok" ? "text-ok" : result.state === "failed" ? "text-danger" : "text-muted";
  const word = result.state === "ok" ? "Done" : result.state === "failed" ? "Failed" : "Skipped";
  return (
    <span className={`flex items-start gap-1.5 text-[13px] ${tone}`}>
      <Icon className="mt-0.5 size-4 shrink-0" aria-hidden />
      <span>
        {word}
        {result.text && <span className="text-muted">: {result.text}</span>}
      </span>
    </span>
  );
}

function ChooserBody<R>({ title, actionLabel, destructive, targets, run, onFinished }: ChooserProps<R>) {
  const id = useId();
  const [picked, setPicked] = useState<Set<number>>(() => new Set(targets.flatMap((t, i) => (t.skip ? [] : [i]))));
  const [results, setResults] = useState<ChooserResult[] | null>(null);
  const [running, setRunning] = useState(false);
  const runnable = targets.some((t) => !t.skip);

  const start = async () => {
    setRunning(true);
    const out = await Promise.all(
      targets.map(async (t, i): Promise<ChooserResult> => {
        if (t.skip) return { state: "skipped", text: t.skip };
        if (!picked.has(i)) return { state: "skipped", text: "not chosen" };
        try {
          const text = await run(t.row, clientFor(t.ref), t.ref);
          return { state: "ok", text: text || undefined };
        } catch (e) {
          return { state: "failed", text: toProblem(e).detail || toProblem(e).code };
        }
      }),
    );
    setResults(out);
    setRunning(false);
    const ok = out.filter((r) => r.state === "ok").length;
    const failed = out.filter((r) => r.state === "failed").length;
    toast({
      title: failed === 0 ? `${actionLabel}: done on ${ok} ${ok === 1 ? "instance" : "instances"}` : `${actionLabel}: ${failed} of ${ok + failed} failed`,
      description: title,
      tone: failed === 0 ? undefined : "danger",
    });
    onFinished?.(out);
  };

  return (
    <>
      <fieldset disabled={running || results !== null}>
        <legend className="mb-2 text-sm font-medium">Instances</legend>
        <ul className="divide-y divide-line rounded-lg border border-line">
          {targets.map((t, i) => {
            const cid = `${id}-${i}`;
            return (
              <li key={`${t.ref ?? "local"}-${i}`} className="flex flex-col gap-1 px-3 py-2 sm:flex-row sm:items-center sm:justify-between">
                <span className="flex items-center gap-2">
                  <Checkbox
                    id={cid}
                    checked={!t.skip && picked.has(i)}
                    disabled={!!t.skip}
                    onCheckedChange={(c) =>
                      setPicked((p) => {
                        const n = new Set(p);
                        if (c === true) n.add(i);
                        else n.delete(i);
                        return n;
                      })
                    }
                  />
                  <label htmlFor={cid} className="text-sm">
                    {t.name}
                    {t.skip && !results && <span className="block text-xs text-muted">Not possible: {t.skip}</span>}
                  </label>
                </span>
                <ResultLine result={results?.[i]} />
              </li>
            );
          })}
        </ul>
      </fieldset>
      <DialogFooter>
        <DialogClose asChild>
          <Button variant="secondary">{results ? "Close" : "Cancel"}</Button>
        </DialogClose>
        {!results && (
          <Button variant={destructive ? "destructive" : "primary"} pending={running} disabled={!runnable || picked.size === 0} onClick={start}>
            {picked.size > 1 ? `${actionLabel} on ${picked.size} instances` : actionLabel}
          </Button>
        )}
      </DialogFooter>
    </>
  );
}

/** The chooser dialog, controlled (open/onOpenChange). The body is mounted per opening, so it starts fresh. */
export function InstanceChooser<R>({ open, onOpenChange, ...props }: ChooserProps<R> & { open: boolean; onOpenChange: (o: boolean) => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent title={props.title} description={props.description}>
        {open && <ChooserBody {...props} />}
      </DialogContent>
    </Dialog>
  );
}

/** A small secondary button that opens the chooser. label = button text; ariaLabel names the object for screen readers. */
export function InstanceChooserButton<R>({
  label,
  ariaLabel,
  disabled,
  ...props
}: ChooserProps<R> & { label: string; ariaLabel?: string; disabled?: boolean }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button variant="secondary" size="sm" aria-label={ariaLabel} disabled={disabled} onClick={() => setOpen(true)}>
        {label}
      </Button>
      <InstanceChooser open={open} onOpenChange={setOpen} {...props} />
    </>
  );
}
