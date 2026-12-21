import { useState } from "react";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogFooter, DialogTrigger } from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { RadioCards } from "../../components/ui/radio-cards";
import { toast } from "../../components/ui/toast";
import { fieldErrors, toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { useFleetShare } from "../fleet/api";
import { useInstance, type InstanceRef } from "../fleet/instance";
import { useFleetInstances, useSelection } from "../fleet/lists";
import { RunsOnField, useDefaultRunsOn } from "../fleet/RunsOn";
import { isHostnameEntry } from "../rules/model";
import { useAddAllowEntry, type AllowAdded } from "./api";

/** Toast of an allow-list add: the resolved addresses of a host name, the CrowdSec result, or its error as a warning. */
function allowedToast(r: AllowAdded) {
  const base = r.added ? "Allowed" : "Already allowed";
  const name = r.entry.hostname || r.entry.cidr;
  if (r.entry.hostname) {
    const addrs = r.resolved ?? [];
    const what = addrs.length > 0 ? `${name} resolves to ${addrs.join(", ")}.` : `${name} did not resolve yet; npme tries again every 5 minutes.`;
    toast({ title: base, description: what, tone: addrs.length > 0 ? undefined : "warn" });
    return;
  }
  if (r.crowdsec?.error) toast({ title: base, description: `${name}. ${r.crowdsec.error}`, tone: "warn" });
  else if (r.crowdsec) toast({ title: `${base}. CrowdSec blocks removed: ${r.crowdsec.deleted}.`, description: name });
  else toast({ title: base, description: name });
}

/** The instances the fleet allow list reaches besides this controller (get-fleet-share allow_list); null = not loaded. */
function useFleetListReach(enabled: boolean): string[] | null {
  const share = useFleetShare("allow_list", "allow_list", enabled);
  if (!share.data) return null;
  return (share.data.status ?? []).filter((s) => s.status !== "not_shared").map((s) => s.name);
}

function fleetText(reach: string[] | null, local: string): string {
  if (reach === null) return `The fleet allow list: ${local} and every instance it is shared with.`;
  if (reach.length === 0) return `The fleet allow list. It is shared with no instance yet, so only ${local} uses it (change that on the Allow list tab).`;
  return `The fleet allow list: ${local}, ${reach.join(", ")}.`;
}

/**
 * Form of the allow dialog. create: the address is typed in and, on a controller with All selected, "Runs on" picks
 * the instance; otherwise it works on the surrounding instance (the row's). A controller also offers the fleet list.
 */
function AllowForm({ cidr, create, onDone }: { cidr: string; create: boolean; onDone: () => void }) {
  const inst = useInstance();
  const fleet = useFleetInstances();
  const initial = useDefaultRunsOn();
  const [target, setTarget] = useState<InstanceRef>(create ? initial : inst);
  const [where, setWhere] = useState<"one" | "fleet">("one");
  const [value, setValue] = useState(cidr);
  const sel = useSelection();
  const can = useCan();
  const canFleet = fleet.isController && can("settings:write", "*");
  // RunsOnField shows itself only on a controller with All selected.
  const asksRunsOn = create && fleet.isController && sel.value === "all";
  const reach = useFleetListReach(canFleet);
  const add = useAddAllowEntry();
  const problem = add.error ? toProblem(add.error) : null;
  const errors = problem ? fieldErrors(problem) : {};
  const [empty, setEmpty] = useState(false);

  return (
    <form
      noValidate
      className="space-y-5"
      onSubmit={(e) => {
        e.preventDefault();
        const v = value.trim();
        setEmpty(v === "");
        if (v === "") return;
        add.mutate(
          { target: isHostnameEntry(v) ? { hostname: v } : { cidr: v }, fleet: where === "fleet", instance: target },
          {
            onSuccess: (r) => {
              allowedToast(r);
              onDone();
            },
          },
        );
      }}
    >
      {create && (
        <FormField
          label="Address, range or host name"
          required
          error={empty ? "Enter an IP address, a range or a host name." : (errors.cidr ?? errors.hostname)}
          help="One IPv4 or IPv6 address, a range in CIDR notation without host bits (for example 198.51.100.0/24), or a host name such as a dynamic-DNS name: npme resolves it every 5 minutes and never blocks its addresses."
        >
          <Input autoFocus mono maxLength={253} placeholder="198.51.100.7 or home.example.org" value={value} onChange={(e) => setValue(e.target.value)} />
        </FormField>
      )}
      {canFleet && (
        <FormField label="Where">
          <RadioCards
            value={where}
            onValueChange={(v) => setWhere(v as "one" | "fleet")}
            columns={1}
            aria-label="Where"
            options={[
              {
                value: "one",
                title: "This instance",
                description: asksRunsOn ? "The allow list of the instance picked below." : `The allow list of ${fleet.nameOf(target)}.`,
              },
              { value: "fleet", title: "All instances", description: fleetText(reach, fleet.localName) },
            ]}
          />
        </FormField>
      )}
      {create && where === "one" && <RunsOnField value={target} onChange={setTarget} />}
      <ProblemAlert problem={problem} fields={create ? ["cidr", "hostname"] : []} />
      <DialogFooter>
        <DialogClose asChild>
          <Button variant="secondary">Cancel</Button>
        </DialogClose>
        <Button type="submit" pending={add.isPending}>
          {create ? "Add" : "Allow"}
        </Button>
      </DialogFooter>
    </form>
  );
}

const description =
  "npme never blocks or limits an address on the allow list: the scanner blocker releases its blocks at once (a range within about 10 seconds), and while CrowdSec is on npme removes the CrowdSec decisions of exactly this address or range.";

/** Adds an address or range to an allow list (Allow list tab "Add"); create mode, see AllowForm. */
export function AllowDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent title="Add to the allow list" description={description}>
        {/* Mounted per opening, so the form starts empty every time. */}
        {open && <AllowForm cidr="" create onDone={() => onOpenChange(false)} />}
      </DialogContent>
    </Dialog>
  );
}

/** "Allow" of a row (block or CrowdSec decision): allows cidr on the row's instance (surrounding provider). */
export function AllowButton({ cidr }: { cidr: string }) {
  const [open, setOpen] = useState(false);
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button variant="secondary" size="sm" aria-label={`Allow ${cidr}`}>
          Allow
        </Button>
      </DialogTrigger>
      <DialogContent title={`Allow ${cidr}?`} description={description}>
        {open && <AllowForm cidr={cidr} create={false} onDone={() => setOpen(false)} />}
      </DialogContent>
    </Dialog>
  );
}

/** "Allow" of an address from another page (analytics row menu), opened by the caller: allows cidr on the surrounding instance. */
export function AllowAddressDialog({ cidr, open, onOpenChange }: { cidr: string; open: boolean; onOpenChange: (o: boolean) => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent title={`Allow ${cidr}?`} description={description}>
        {open && <AllowForm cidr={cidr} create={false} onDone={() => onOpenChange(false)} />}
      </DialogContent>
    </Dialog>
  );
}
