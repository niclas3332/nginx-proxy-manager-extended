import { TriangleAlert } from "lucide-react";
import { useRef, useState } from "react";
import { CodeBlock } from "../../components/CodeBlock";
import { CopyButton } from "../../components/CopyButton";
import { Button } from "../../components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogFooter } from "../../components/ui/dialog";
import type { CreatedToken } from "./api";

/** Selects the text of the <pre> inside box, so the user can copy it with the keyboard or the context menu. */
function selectText(box: HTMLElement | null) {
  const pre = box?.querySelector("pre");
  const sel = window.getSelection();
  if (!pre || !sel) return;
  const range = document.createRange();
  range.selectNodeContents(pre);
  sel.removeAllRanges();
  sel.addRange(range);
}

function TokenValue({ token }: { token: string }) {
  const box = useRef<HTMLDivElement>(null);
  const [failed, setFailed] = useState(false);
  return (
    <div className="space-y-2">
      <div ref={box} className="relative">
        <CodeBlock text={token} className="[&_pre]:break-all [&_pre]:whitespace-pre-wrap" />
        <CopyButton
          value={token}
          label="Copy token"
          className="absolute top-1.5 right-1.5"
          onCopied={() => setFailed(false)}
          onFail={() => {
            setFailed(true);
            selectText(box.current);
          }}
        />
      </div>
      {failed && (
        <p role="alert" className="text-[13px] text-danger">
          Could not copy. Select the token and copy it by hand.
        </p>
      )}
    </div>
  );
}

/**
 * Shows a new token once. The parent keeps the token in state only while this dialog is open and sets it to null in
 * onClose, so the plaintext is gone from memory afterwards (it never enters the query cache).
 * A click outside does not close it: losing the token by a stray click would mean creating a new one.
 */
export function TokenCreatedDialog({ token, onClose, deploy = false }: { token: CreatedToken | null; onClose: () => void; deploy?: boolean }) {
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
            <TokenValue token={token.token} />
            {deploy ? (
              <p className="text-[13px] text-muted">
                Add it to the repository as secret <span className="font-mono text-ink">NPME_DEPLOY_TOKEN</span>, or set it as{" "}
                <span className="font-mono text-ink">NPME_TOKEN</span> for <span className="font-mono text-ink">npme deploy</span>.
              </p>
            ) : (
              <>
                <p className="text-[13px] text-muted">
                  Programs send it in the header <span className="font-mono text-ink">Authorization: Bearer &lt;token&gt;</span>.
                </p>
                <p className="text-[13px] text-muted">
                  AI agents (MCP clients) use the same header with the URL{' '}
                  <span className="font-mono text-ink">{window.location.origin}/mcp</span>. The README explains the client setup.
                </p>
              </>
            )}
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
