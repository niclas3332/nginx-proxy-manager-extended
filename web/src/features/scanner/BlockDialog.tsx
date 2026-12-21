import { Controller, useForm } from "react-hook-form";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Dialog, DialogClose, DialogContent, DialogFooter } from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { Select } from "../../components/ui/select";
import { toast } from "../../components/ui/toast";
import { fieldErrors, toProblem } from "../../lib/problem";
import { useFleetInstances } from "../fleet/lists";
import { RunsOnBody } from "../fleet/listUtil";
import { useBlockIP } from "./api";

type Values = { ip: string; duration: string; note: string; all: boolean };

/** Block durations in minutes; "0" = until unblocked. */
const durations = [
  { value: "60", label: "1 hour" },
  { value: "1440", label: "24 hours" },
  { value: "10080", label: "7 days" },
  { value: "43200", label: "30 days" },
  { value: "0", label: "Until unblocked" },
];

function BlockForm({ ip, onDone }: { ip: string; onDone: () => void }) {
  const form = useForm<Values>({ defaultValues: { ip, duration: "1440", note: "", all: false } });
  const block = useBlockIP();
  const controller = useFleetInstances().isController;
  const problem = block.error ? toProblem(block.error) : null;
  const serverErrors = problem ? fieldErrors(problem) : {};
  const errors = form.formState.errors;

  const submit = form.handleSubmit((v) =>
    block.mutate(
      { ip: v.ip.trim(), duration_minutes: Number(v.duration), note: v.note.trim(), ...(controller && v.all ? { fleet: true } : {}) },
      {
        onSuccess: (r) => {
          toast({ title: r.replaced ? "Block updated" : "Address blocked", description: r.block.ip });
          onDone();
        },
      },
    ),
  );

  return (
    <form noValidate onSubmit={submit} className="space-y-5">
      <FormField
        label="IP address or range"
        required
        error={errors.ip?.message ?? serverErrors.ip}
        help="One IPv4 or IPv6 address, or a range in CIDR notation (IPv4 /16 or smaller, IPv6 /48 or smaller, for example 203.0.113.0/24). A range takes effect within about 10 seconds (nginx reload). An address or range that is already blocked gets the new duration and note."
      >
        <Input
          autoFocus={!ip}
          placeholder="203.0.113.9"
          maxLength={64}
          className="font-mono"
          {...form.register("ip", { validate: (v) => v.trim() !== "" || "Enter an IP address or range." })}
        />
      </FormField>
      <Controller
        control={form.control}
        name="duration"
        render={({ field }) => (
          <FormField label="Duration" required error={serverErrors.duration_minutes}>
            <Select value={field.value} onValueChange={field.onChange} options={durations} className="sm:max-w-56" />
          </FormField>
        )}
      />
      <FormField label="Note" error={errors.note?.message ?? serverErrors.note} help="Why the address is blocked (optional, up to 200 characters).">
        <Input maxLength={200} {...form.register("note", { validate: (v) => [...v].length <= 200 || "Use at most 200 characters." })} />
      </FormField>
      {controller && (
        <Controller
          control={form.control}
          name="all"
          render={({ field }) => (
            <label className="flex items-start gap-2.5 text-sm">
              <Checkbox className="mt-0.5" checked={field.value} onCheckedChange={(c) => field.onChange(c === true)} />
              <span>
                All instances
                <span className="block text-[13px] text-muted">A fleet block: every instance of the fleet blocks the address, each with its own never-block list.</span>
              </span>
            </label>
          )}
        />
      )}
      <ProblemAlert problem={problem} fields={["ip", "duration_minutes", "note", "fleet"]} />
      <DialogFooter>
        <DialogClose asChild>
          <Button variant="secondary">Cancel</Button>
        </DialogClose>
        <Button type="submit" pending={block.isPending}>
          Block IP
        </Button>
      </DialogFooter>
    </form>
  );
}

/**
 * Blocks an address by hand. nginx closes its connections on every host except the admin host from the next request
 * on. ip prefills the address ("Block now" in the watch list). fixed: block on the surrounding instance (a row's), without
 * "Runs on".
 */
export function BlockDialog({ open, onOpenChange, ip = "", fixed = false }: { open: boolean; onOpenChange: (o: boolean) => void; ip?: string; fixed?: boolean }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        title="Block IP"
        description="nginx closes every connection of the address without an answer, on all hosts except the admin host. Loopback, trusted proxy addresses, the allow list and (while “Never block private addresses” is on) private addresses are never blocked, nor is a range that contains one of them."
      >
        {/* Mounted per opening, so the form starts empty (or with the picked address) every time. */}
        {open && (
          <RunsOnBody key={ip} create={!fixed}>
            <BlockForm ip={ip} onDone={() => onOpenChange(false)} />
          </RunsOnBody>
        )}
      </DialogContent>
    </Dialog>
  );
}
