import { TriangleAlert } from "lucide-react";
import { CodeBlock } from "../../components/CodeBlock";
import { Button } from "../../components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogFooter } from "../../components/ui/dialog";
import type { CreatedToken } from "./api";

/**
 * Shows a new token once. The parent keeps the token in state only while this dialog is open and sets it to null in
 * onClose, so the plaintext is gone from memory afterwards (it never enters the query cache).
 * A click outside does not close it: losing the token by a stray click would mean creating a new one.
 */
export function TokenCreatedDialog({ token, onClose }: { token: CreatedToken | null; onClose: () => void }) {
  return (
    <Dialog open={token !== null} onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        title={token ? `Token "${token.name}" created` : "Token created"}
        description="Copy the token now and store it where the program that uses it can read it, for example in a password manager or a secret store."
        onPointerDownOutside={(e) => e.preventDefault()}
        className="min-w-0"
      >
        {token && (
          <div className="space-y-4">
            <div role="alert" className="flex gap-3 rounded-lg border border-warn/30 bg-warn-soft px-3.5 py-3 text-sm">
              <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
              <p>
                <span className="font-medium">You will not see this token again.</span> npme stores only a hash of it. If you lose it, revoke it
                and create a new one.
              </p>
            </div>
            <CodeBlock text={token.token} copy className="[&_pre]:break-all [&_pre]:whitespace-pre-wrap" />
            <p className="text-[13px] text-muted">
              Programs send it in the header <span className="font-mono text-ink">Authorization: Bearer &lt;token&gt;</span>.
            </p>
          </div>
        )}
        <DialogFooter>
          <DialogClose asChild>
            <Button>I have copied the token</Button>
          </DialogClose>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
