import { useCallback, useMemo } from "react";
import { Controller, useForm, useWatch } from "react-hook-form";
import type { Problem } from "../../api/client";
import { ChangePreviewDialog } from "../../components/ChangePreviewDialog";
import { FormField } from "../../components/FormField";
import { ListInput } from "../../components/ListInput";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogFooter } from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { toast } from "../../components/ui/toast";
import { describeCIDR } from "../../lib/cidr";
import { fieldErrors } from "../../lib/problem";
import { savedButNotLoaded, useDryRunSave } from "../../lib/useDryRunSave";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { CopiesScope, saveOnCopies, useCopies } from "../fleet/copies";
import { useFleetInstances } from "../fleet/lists";
import { useInstance } from "../fleet/instance";
import { RunsOnBody } from "../fleet/listUtil";
import { saveNetwork, type Network, type NetworkInput } from "./api";

type Values = { name: string; cidrs: string[] };

/** Field errors of a problem placed at the two inputs; "cidrs.3" becomes an error at the list naming the value. */
function placeErrors(p: Problem, v: Values): { name?: string; cidrs?: string; alert: Problem | null } {
  const out: { name?: string; cidrs?: string } = {};
  if (p.code === "name_taken") return { name: [p.detail, p.hint].filter(Boolean).join(" "), alert: null };
  let other = false;
  for (const [k, msg] of Object.entries(fieldErrors(p))) {
    const m = /^cidrs(?:\.(\d+))?$/.exec(k);
    if (k === "name") out.name ??= msg;
    else if (m) out.cidrs ??= m[1] !== undefined && v.cidrs[Number(m[1])] ? `${v.cidrs[Number(m[1])]}: ${msg}` : msg;
    else other = true;
  }
  const placed = out.name !== undefined || out.cidrs !== undefined;
  if (placed && !other) return { ...out, alert: { status: p.status, code: p.code, detail: "Fix the fields marked in red, then preview again." } };
  return { ...out, alert: p };
}

/** Plain-language reading of each entered range, so "192.0.2.0/24" means something to everyone. */
function RangeHints({ cidrs }: { cidrs: string[] }) {
  if (cidrs.length === 0) return null;
  return (
    <ul className="mt-2 space-y-1 rounded-lg bg-raised/50 px-3 py-2 text-[13px]">
      {cidrs.map((c) => {
        const d = describeCIDR(c);
        return (
          <li key={c} className="flex flex-wrap gap-x-2">
            <span className="font-mono text-[12.5px]">{c}</span>
            <span className={d ? "text-muted" : "text-danger"}>{d ?? "not an address range"}</span>
          </li>
        );
      })}
    </ul>
  );
}

const toValues = (n?: Network): Values => ({ name: n?.name ?? "", cidrs: n?.cidrs ?? [] });

function NetworkForm({ network, readOnly, onDone }: { network?: Network; readOnly: boolean; onDone: (saved?: Network) => void }) {
  const id = network?.id;
  const inst = useInstance();
  const form = useForm<Values>({ defaultValues: toValues(network) });
  const cidrs = useWatch({ control: form.control, name: "cidrs" });
  const copies = useCopies();
  const fleet = useFleetInstances();
  const send = useCallback(
    async (body: NetworkInput, dryRun: boolean) => {
      const r = await saveNetwork(body, id, dryRun, inst);
      // The other identical copies of a grouped row get the same change.
      if (!dryRun && id) await saveOnCopies(copies, (c) => saveNetwork(body, c.id, false, c.ref), fleet.nameOf(inst));
      return r;
    },
    [id, inst, copies, fleet],
  );
  const save = useDryRunSave(send);
  const guard = useStaleGuard(form, network?.updated_at, () => toValues(network), save.pending);
  const placed = useMemo(() => (save.problem ? placeErrors(save.problem, form.getValues()) : null), [save.problem, form]);
  const nameError = form.formState.errors.name?.message ?? placed?.name;
  const cidrsError = form.formState.errors.cidrs?.message ?? placed?.cidrs;

  return (
    <form
      noValidate
      onSubmit={(e) => {
        // React passes events up through portals: from a dialog inside the host form the submit must stop here.
        e.stopPropagation();
        return form.handleSubmit((v) => save.preview({ name: v.name.trim(), cidrs: v.cidrs }))(e);
      }}
      className="space-y-5"
    >
      <CopiesScope />
      {guard.stale && <StaleNote what="network" onReload={guard.reload} />}
      <fieldset disabled={readOnly} className="min-w-0 space-y-5">
        <FormField label="Name" required help='A name you recognise when you pick it on a host, for example "Office" or "Home".' error={nameError}>
          <Input autoFocus={!readOnly} placeholder="Office" {...form.register("name", { validate: (v) => v.trim() !== "" || "Enter a name." })} />
        </FormField>
        <Controller
          control={form.control}
          name="cidrs"
          rules={{ validate: (v) => v.length > 0 || "Add at least one address range." }}
          render={({ field }) => (
            <FormField
              label="Address ranges"
              required
              error={cidrsError}
              help="Type a range and press Enter. 192.0.2.0/24 covers 192.0.2.0 to 192.0.2.255; 192.0.2.7/32 is a single address."
            >
              <ListInput value={field.value} onChange={field.onChange} placeholder="192.0.2.0/24" />
            </FormField>
          )}
        />
        <RangeHints cidrs={cidrs} />
      </fieldset>
      <ProblemAlert problem={placed?.alert ?? null} fields={[]} />
      <DialogFooter>
        <DialogClose asChild>
          <Button variant="secondary">{readOnly ? "Close" : "Cancel"}</Button>
        </DialogClose>
        {!readOnly && (
          <Button type="submit" pending={save.pending && save.diff === null}>
            Preview changes
          </Button>
        )}
      </DialogFooter>
      <ChangePreviewDialog
        open={save.diff !== null}
        diff={save.diff ?? ""}
        pending={save.pending}
        title={id ? `Save network "${network?.name}"` : "Create network"}
        confirmLabel={id ? "Save network" : "Create network"}
        onOpenChange={(o) => !o && save.reset()}
        onConfirm={() =>
          save.confirm().then(
            (r) => {
              toast({ title: id ? "Network saved" : "Network created", description: r.network.name });
              onDone(r.network);
            },
            (e) => {
              if (savedButNotLoaded(e, "network")) onDone();
            },
          )
        }
      />
    </form>
  );
}

/**
 * Create (network undefined) or edit a named network. Save = preview the nginx diff, then confirm.
 * readOnly shows the stored values without save (users without hosts:write).
 */
export function NetworkDialog({
  open,
  onOpenChange,
  network,
  readOnly = false,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  network?: Network;
  readOnly?: boolean;
  /** Inline create (host form): the network is created on the surrounding instance (no "Runs on") and handed over. */
  onCreated?: (n: Network) => void;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        title={network ? (readOnly ? network.name : `Edit "${network.name}"`) : "New network"}
        description="A named list of address ranges, like your office or home network. Hosts set to “Custom” can allow it with one tick."
      >
        {/* Remount per opened object; a background refetch of the same object does not reset the form. */}
        {open && (
          <RunsOnBody create={!network && !onCreated}>
            <NetworkForm
              key={network?.id ?? "new"}
              network={network}
              readOnly={readOnly}
              onDone={(n) => {
                if (n && !network) onCreated?.(n);
                onOpenChange(false);
              }}
            />
          </RunsOnBody>
        )}
      </DialogContent>
    </Dialog>
  );
}
