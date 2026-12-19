import { useState } from "react";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogFooter } from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { Textarea } from "../../components/ui/textarea";
import { toast } from "../../components/ui/toast";
import { toProblem } from "../../lib/problem";
import { useAddInstance } from "./api";

/** Pairs an instance with this controller: paste its connection text, optionally name it. */
export function AddInstanceDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const add = useAddInstance();
  const [text, setText] = useState("");
  const [name, setName] = useState("");

  const close = (o: boolean) => {
    if (!o) {
      setText("");
      setName("");
      add.reset();
    }
    onOpenChange(o);
  };

  const submit = async () => {
    try {
      const res = await add.mutateAsync({ text: text.trim(), name: name.trim() || undefined });
      toast({ title: "Instance added", description: res.instance?.name });
      close(false);
    } catch {
      // Shown through the problem alert.
    }
  };

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent title="Add instance" description="On the other instance open Fleet and create a connection text, then paste it here.">
        <form
          noValidate
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            void submit();
          }}
        >
          <FormField label="Connection text" required>
            <Textarea mono rows={5} value={text} onChange={(e) => setText(e.target.value)} autoComplete="off" />
          </FormField>
          <FormField label="Name" help="Leave empty to use the name the instance reports.">
            <Input value={name} maxLength={100} onChange={(e) => setName(e.target.value)} />
          </FormField>
          <ProblemAlert problem={add.error ? toProblem(add.error) : null} />
          <DialogFooter>
            <DialogClose asChild>
              <Button type="button" variant="secondary">
                Cancel
              </Button>
            </DialogClose>
            <Button type="submit" pending={add.isPending} disabled={text.trim() === ""}>
              Add instance
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
