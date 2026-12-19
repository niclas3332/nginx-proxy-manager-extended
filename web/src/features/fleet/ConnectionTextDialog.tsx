import { useState } from "react";
import type { Problem } from "../../api/client";
import { CopyButton } from "../../components/CopyButton";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogFooter } from "../../components/ui/dialog";
import { Select } from "../../components/ui/select";
import { Textarea } from "../../components/ui/textarea";
import { formatDateTime } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useTokenPresets } from "../tokens/api";
import { createConnectionText, type FleetConnText } from "./api";

/**
 * Creates the one-time connection text of this instance. The text is a secret: it lives in component state only
 * (never in the query cache) and is dropped when the dialog closes.
 */
export function ConnectionTextDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const presets = useTokenPresets();
  const [preset, setPreset] = useState("full-admin");
  const [created, setCreated] = useState<FleetConnText | null>(null);
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);

  // Only presets that need no resource can be the rights of a controller.
  const options = (presets.data ?? [])
    .filter((p) => (p.grants ?? []).every((g) => g.id !== ""))
    .map((p) => ({ value: p.id, label: p.name, description: p.description }));
  const picked = options.find((o) => o.value === preset);

  const close = (o: boolean) => {
    if (!o) {
      setCreated(null);
      setProblem(null);
      setPreset("full-admin");
    }
    onOpenChange(o);
  };

  const create = async () => {
    setProblem(null);
    setPending(true);
    try {
      setCreated(await createConnectionText(preset));
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent
        title="Connection text"
        description="A controller needs this text to manage this instance. Paste it on the controller under Fleet → Add instance."
      >
        {created?.text ? (
          <div className="space-y-3">
            <p className="text-sm">
              Copy the text now. It is shown once, works once and expires
              {created.expires_at ? ` on ${formatDateTime(created.expires_at)}` : " in 1 hour"}.
            </p>
            <div className="flex items-start gap-1">
              <Textarea mono readOnly rows={5} value={created.text} aria-label="Connection text" onFocus={(e) => e.currentTarget.select()} />
              <CopyButton value={created.text} label="Copy connection text" />
            </div>
            <DialogFooter>
              <DialogClose asChild>
                <Button>Done</Button>
              </DialogClose>
            </DialogFooter>
          </div>
        ) : (
          <div className="space-y-4">
            <FormField label="Rights of the controller" help={picked?.description ?? "What the controller may do on this instance. You can change it later."}>
              <Select value={preset} onValueChange={setPreset} options={options.length ? options : [{ value: "full-admin", label: "Full admin" }]} />
            </FormField>
            <ProblemAlert problem={problem} />
            <DialogFooter>
              <DialogClose asChild>
                <Button variant="secondary">Cancel</Button>
              </DialogClose>
              <Button onClick={create} pending={pending}>
                Create connection text
              </Button>
            </DialogFooter>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}
