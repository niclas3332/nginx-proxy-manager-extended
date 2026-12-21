import { ExternalLink, Plus } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link, useNavigate } from "react-router";
import { FormField } from "../../components/FormField";
import { Button } from "../../components/ui/button";
import { Dialog, DialogContent, DialogTrigger } from "../../components/ui/dialog";
import { Select } from "../../components/ui/select";
import { instancePath, useInstance, useIsDetailPage, type InstanceRef } from "./instance";
import { selectionRef, useFleetInstances, useSelection } from "./lists";

/** The instances a new object can be created on: this one and every online instance with a compatible version. */
export function useRunsOnTargets(): { ref: InstanceRef; name: string }[] {
  const fleet = useFleetInstances();
  return [
    { ref: null, name: fleet.localName },
    ...fleet.instances.filter((i) => i.state === "online" && i.compatible).map((i) => ({ ref: i.id, name: i.name })),
  ];
}

/**
 * The instance a create dialog starts on: the instance of the surrounding provider or of the detail page (a detail
 * page of this instance: this one), else the selected instance, else (All) this instance.
 */
export function useDefaultRunsOn(): InstanceRef {
  const inst = useInstance();
  const sel = useSelection();
  const detail = useIsDetailPage();
  if (inst !== null || detail) return inst;
  return selectionRef(sel.value) ?? null;
}

/**
 * "Add …" button of a list page. With All selected on a controller it asks "On which instance?" and opens the create
 * page there (instancePath); with one instance selected (or inside an InstanceProvider) it links to that instance;
 * otherwise it is the plain link it was before.
 */
export function NewOnInstanceButton({ to, label, icon = <Plus aria-hidden /> }: { to: string; label: string; icon?: ReactNode }) {
  const fleet = useFleetInstances();
  const sel = useSelection();
  const inst = useInstance();
  const detail = useIsDetailPage();
  const targets = useRunsOnTargets();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const ref = inst !== null || detail ? inst : fleet.isController ? selectionRef(sel.value) : null;
  if (ref !== undefined) {
    return (
      <Button asChild>
        <Link to={instancePath(ref, to)}>
          {icon}
          {label}
        </Link>
      </Button>
    );
  }
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button>
          {icon}
          {label}
        </Button>
      </DialogTrigger>
      <DialogContent title="On which instance?" description="Instances that are offline or run another npme version are not listed.">
        <ul className="space-y-1.5">
          {targets.map((t) => (
            <li key={t.ref ?? "local"}>
              <Button
                variant="secondary"
                className="w-full justify-start"
                onClick={() => {
                  setOpen(false);
                  navigate(instancePath(t.ref, to));
                }}
              >
                {t.name}
                {t.ref === null && <span className="text-xs font-normal text-muted">This instance</span>}
              </Button>
            </li>
          ))}
        </ul>
      </DialogContent>
    </Dialog>
  );
}

/**
 * "Runs on" select of create dialogs. Shown only on a controller with All selected (otherwise the dialog runs on the
 * selected instance, see useDefaultRunsOn); value null = this instance. label and help replace the texts (an export
 * asks "Export from").
 */
export function RunsOnField({
  value,
  onChange,
  label = "Runs on",
  help = "Instances that are offline or run another npme version are not listed.",
}: {
  value: InstanceRef;
  onChange: (v: InstanceRef) => void;
  label?: string;
  help?: string;
}) {
  const fleet = useFleetInstances();
  const sel = useSelection();
  const targets = useRunsOnTargets();
  if (!fleet.isController || sel.value !== "all") return null;
  return (
    <FormField label={label} help={help}>
      <Select
        value={value ?? "local"}
        onValueChange={(v) => onChange(v === "local" ? null : v)}
        options={targets.map((t) => ({ value: t.ref ?? "local", label: t.name, description: t.ref === null ? "This instance" : undefined }))}
      />
    </FormField>
  );
}

/** The selected other instance (null for All or this instance): pages that only work on this instance say so for it. */
export function useSelectedRemote(): InstanceRef {
  const sel = useSelection();
  return selectionRef(sel.value) ?? null;
}

/**
 * Note for pages that work only on this instance: with another instance (instance non-null), "<page> of <name> is only
 * available in its own UI." and a link to it. Renders nothing for this instance.
 */
export function RemoteOnly({ instance, page }: { instance: InstanceRef | undefined; page: string }) {
  const fleet = useFleetInstances();
  if (instance === null || instance === undefined) return null;
  const inst = fleet.find(instance);
  const name = inst?.name ?? instance;
  return (
    <p role="status" className="mb-4 flex flex-wrap items-center gap-x-2 gap-y-1 rounded-lg border border-line bg-raised px-3.5 py-2.5 text-[13px]">
      <span>
        {page} of {name} is only available in its own UI.
      </span>
      {inst?.ui_url && (
        <a href={inst.ui_url} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 font-medium underline underline-offset-2">
          Open {name}
          <ExternalLink className="size-3.5" aria-hidden />
          <span className="sr-only"> (opens in a new tab)</span>
        </a>
      )}
    </p>
  );
}
