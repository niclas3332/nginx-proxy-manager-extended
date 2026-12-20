import { TriangleAlert } from "lucide-react";
import type { Problem } from "../../api/client";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogFooter } from "../../components/ui/dialog";
import { useInstance } from "../fleet/instance";
import { RemoteOnly } from "../fleet/RunsOn";
import { hostOf } from "./model";

/**
 * Asks the user to confirm the SSH host key of an unknown git server (never trusted automatically).
 * status "mismatch" means the stored key differs from the one the server presents now.
 */
export function HostKeyDialog({
  open,
  onOpenChange,
  repoUrl,
  fingerprint,
  status,
  pending,
  problem,
  onTrust,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  repoUrl: string;
  fingerprint: string;
  status: string;
  pending: boolean;
  problem: Problem | null;
  onTrust: () => void;
}) {
  const inst = useInstance();
  const mismatch = status === "mismatch";
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        title={mismatch ? "The host key changed" : "Trust this git server?"}
        description={mismatch ? "The server presents a different key than the one npme trusts." : "npme has not connected to this server before."}
      >
        <dl className="space-y-2 text-sm">
          <div>
            <dt className="text-[13px] text-muted">Host</dt>
            <dd className="font-mono text-[13px] break-all">{hostOf(repoUrl) || repoUrl}</dd>
          </div>
          <div>
            <dt className="text-[13px] text-muted">Fingerprint (SHA-256)</dt>
            <dd className="font-mono text-[13px] break-all">{fingerprint}</dd>
          </div>
        </dl>
        <p className="mt-3 text-[13px] text-muted">
          Compare the fingerprint with the one your git server or provider publishes, or run <span className="font-mono">ssh-keygen -lf</span> on the server. Trust it only if it is identical.
        </p>
        {mismatch && (
          <p className="mt-3 flex gap-2 rounded-lg border border-danger/30 bg-danger-soft px-3 py-2 text-[13px]">
            <TriangleAlert className="mt-0.5 size-4 shrink-0 text-danger" aria-hidden />
            Someone may be intercepting the connection. Trust the new key only if the server was reinstalled or its key was replaced on purpose.
          </p>
        )}
        <ProblemAlert problem={problem} className="mt-3" />
        {/* Trusting a key is session-only: it cannot go through the fleet proxy. */}
        {inst !== null && <div className="mt-3"><RemoteOnly instance={inst} page="Trusting a git host key" /></div>}
        <DialogFooter>
          <DialogClose asChild>
            <Button variant="secondary">Cancel</Button>
          </DialogClose>
          {inst === null && (
            <Button variant={mismatch ? "destructive" : "primary"} pending={pending} onClick={onTrust}>
              {mismatch ? "Trust the new key" : "Trust this key"}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
