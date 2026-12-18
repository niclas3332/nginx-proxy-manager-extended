import { CodeBlock } from "../../components/CodeBlock";
import { Button } from "../../components/ui/button";

/** A secret that is shown only once: copy button and an explicit "I copied it" before it disappears. */
export function SecretOnce({ label, secret, onDone }: { label: string; secret: string; onDone: () => void }) {
  return (
    <div className="space-y-2 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-3">
      <p className="text-sm font-medium">{label}</p>
      <p className="text-[13px] text-muted">This secret is shown only once. npme stores it encrypted and cannot show it again. Copy it now.</p>
      <CodeBlock text={secret} copy />
      <Button size="sm" variant="secondary" onClick={onDone}>
        I copied it
      </Button>
    </div>
  );
}
