import { useCallback, useRef, useState } from "react";
import type { Problem } from "../api/client";
import { toast } from "../components/ui/toast";
import { problemCode, toProblem } from "./problem";

/**
 * After a failed confirm: on nginx_reload_failed the change is saved but nginx still runs the previous config. Shows
 * a toast that says so and returns true, so the form closes like after a save (saving again would duplicate a new
 * object). what names the object, e.g. "host".
 */
export function savedButNotLoaded(e: unknown, what: string): boolean {
  if (problemCode(e) !== "nginx_reload_failed") return false;
  toast({
    tone: "danger",
    title: "Saved, but nginx did not load the change",
    description: `The ${what} is saved. nginx still runs the previous configuration; the next successful change applies it again.`,
  });
  return true;
}

export type DryRunSave<B, R> = {
  /** Sends body with dry_run=true. On success diff is set (open ChangePreviewDialog with it); on error problem is set. */
  preview(body: B): Promise<void>;
  /** Sends the previewed body for real. Resolves with the result; on error sets problem, clears diff and rejects. */
  confirm(): Promise<R>;
  /** Unified nginx diff of the last preview; "" means no nginx changes; null = no preview open. */
  diff: string | null;
  problem: Problem | null;
  pending: boolean;
  /** Closes the preview and clears the problem. */
  reset(): void;
};

/**
 * Two-step save for objects that change the nginx config: preview the diff (dry run), then confirm.
 *
 *   const save = useDryRunSave((body: HostInput, dryRun) => saveHost(body, id, dryRun));
 *   <form onSubmit={handleSubmit(save.preview)}> … <ProblemAlert problem={save.problem} />
 *   <ChangePreviewDialog open={save.diff !== null} diff={save.diff ?? ""} pending={save.pending}
 *     onOpenChange={(o) => !o && save.reset()} onConfirm={() => save.confirm().then(done, () => {})} />
 */
export function useDryRunSave<B, R extends { diff: string }>(
  send: (body: B, dryRun: boolean) => Promise<R>,
): DryRunSave<B, R> {
  const [diff, setDiff] = useState<string | null>(null);
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  const body = useRef<{ value: B } | null>(null);

  const preview = useCallback(async (b: B) => {
    setPending(true);
    setProblem(null);
    try {
      const r = await send(b, true);
      body.current = { value: b };
      setDiff(r.diff);
    } catch (e) {
      setDiff(null);
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  }, [send]);

  const confirm = useCallback(async () => {
    if (!body.current) throw new Error("confirm called without a preview");
    setPending(true);
    try {
      const r = await send(body.current.value, false);
      setDiff(null);
      body.current = null;
      return r;
    } catch (e) {
      setDiff(null);
      setProblem(toProblem(e));
      throw e;
    } finally {
      setPending(false);
    }
  }, [send]);

  const reset = useCallback(() => {
    setDiff(null);
    setProblem(null);
    body.current = null;
  }, []);

  return { preview, confirm, diff, problem, pending, reset };
}
