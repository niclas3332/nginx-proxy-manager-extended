import { RefreshCw } from "lucide-react";
import { useEffect, useState } from "react";
import type { FieldValues, UseFormReturn } from "react-hook-form";
import { Button } from "../../components/ui/button";

/**
 * Protects an edit form from background refetches (the form is keyed on the object's id only).
 * When the stored object changes (updated_at) and the form has no edits, the form takes the new version.
 * With edits, stale is true and the form keeps them until reload() loads the new version.
 * Used by the access list, network and proxy profile forms.
 */
export function useStaleGuard<V extends FieldValues>(form: UseFormReturn<V>, updatedAt: string | undefined, latest: () => V) {
  const [base, setBase] = useState(updatedAt);
  const [adopt, setAdopt] = useState<V | null>(null);
  const dirty = form.formState.isDirty;
  const changed = updatedAt !== base;
  // Adjust state while rendering (React's pattern for reacting to a changed prop); the reset runs in the effect.
  if (changed && !dirty) {
    setBase(updatedAt);
    setAdopt(latest());
  }
  useEffect(() => {
    if (adopt) form.reset(adopt);
  }, [adopt, form]);
  return {
    stale: changed && dirty,
    reload: () => {
      form.reset(latest());
      setBase(updatedAt);
    },
  };
}

/** Note shown while the stored object changed under an edited form. */
export function StaleNote({ what, onReload }: { what: string; onReload: () => void }) {
  return (
    <div role="status" className="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-[13px]">
      <span className="min-w-0 flex-1">Someone else changed this {what} while you were editing. Saving replaces their change.</span>
      <Button type="button" variant="secondary" size="sm" onClick={onReload}>
        <RefreshCw aria-hidden />
        Load their version
      </Button>
    </div>
  );
}
