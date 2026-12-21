import { ArrowDown, ArrowUp, MoreHorizontal, Pencil, Plus, RefreshCw, Trash2, Waypoints } from "lucide-react";
import { useState } from "react";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { CopyButton } from "../../components/CopyButton";
import { EmptyState } from "../../components/EmptyState";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Dialog, DialogClose, DialogContent, DialogFooter } from "../../components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "../../components/ui/dropdown-menu";
import { Input } from "../../components/ui/input";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { formatBytes, formatDateTime, formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { AddInstanceDialog } from "./AddInstanceDialog";
import {
  useFleetShares,
  useReconnectInstance,
  useRemoveInstance,
  useSetFleetRole,
  useUpdateInstance,
  type Fleet,
  type FleetInstance,
} from "./api";
import { useFleetInstances, type SelectorInstance } from "./lists";
import { diskUnknown, healthProblems, stateLabel, stateTone } from "./model";
import { groupNotes, instanceSetLabel } from "./notes";
import { SettingsCard } from "./SettingsCard";
import { ShareCard } from "./ShareCard";

function StateCell({ i }: { i: FleetInstance }) {
  return (
    <div className="space-y-0.5">
      <Badge tone={stateTone(i.state)} dot>
        {stateLabel(i.state)}
      </Badge>
      {i.state === "offline" && i.since && <p className="text-xs text-muted">since {formatDateTime(i.since)}</p>}
      {i.state === "version_mismatch" && <p className="text-xs text-muted">Update one of the two instances.</p>}
    </div>
  );
}

function HealthCell({ i }: { i: FleetInstance }) {
  if (!i.health) return <span className="text-xs text-muted">–</span>;
  const problems = healthProblems(i.health);
  return (
    <div className="space-y-0.5 text-xs">
      {problems.length === 0 ? (
        <p className="text-ok">Healthy</p>
      ) : (
        problems.map((p) => (
          <p key={p} className="text-warn">
            {p}
          </p>
        ))
      )}
      <p className="text-muted">
        {i.health.open_incidents > 0 ? `${i.health.open_incidents} open incident${i.health.open_incidents === 1 ? "" : "s"} · ` : ""}
        Disk free: {diskUnknown(i.health.data_free_bytes) ? "unknown" : formatBytes(i.health.data_free_bytes)}
      </p>
    </div>
  );
}

function RenameDialog({ instance, onClose }: { instance: FleetInstance | null; onClose: () => void }) {
  const update = useUpdateInstance();
  const [name, setName] = useState(instance?.name ?? "");
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent title="Rename instance">
        <form
          noValidate
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            if (!instance) return;
            update.mutate({ id: instance.id, name: name.trim() }, { onSuccess: onClose });
          }}
        >
          <FormField label="Name" required>
            <Input value={name} maxLength={100} onChange={(e) => setName(e.target.value)} />
          </FormField>
          <ProblemAlert problem={update.error ? toProblem(update.error) : null} />
          <DialogFooter>
            <DialogClose asChild>
              <Button type="button" variant="secondary">
                Cancel
              </Button>
            </DialogClose>
            <Button type="submit" pending={update.isPending} disabled={name.trim() === ""}>
              Save name
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// SkippedCard lists the shared notification objects each instance could not take at its last sync (name conflict,
// missing hosts, invalid on the instance). A skipped channel can leave the instance's own alerts without a route.
function SkippedCard({ instances }: { instances: FleetInstance[] }) {
  const withSkipped = instances.filter((i) => (i.skipped?.length ?? 0) > 0);
  if (withSkipped.length === 0) return null;
  return (
    <Card>
      <CardHeader
        title="Shared notifications not taken"
        description="These instances could not take some shared channels, rules or browser subscriptions at the last sync, so some of their alerts may not reach you. Fix the cause (for example rename the instance's own channel with the same name); the next sync takes them."
      />
      <CardContent className="space-y-4">
        {withSkipped.map((i) => (
          <div key={i.id}>
            <p className="font-medium">{i.name}</p>
            <ul className="mt-1 list-disc space-y-0.5 pl-5 text-sm text-warn">
              {(i.skipped ?? []).map((s, n) => (
                <li key={n}>{s}</li>
              ))}
            </ul>
          </div>
        ))}
      </CardContent>
    </Card>
  );
}

const sharedKinds: { kind: string; one: string; many: string }[] = [
  { kind: "certificate", one: "certificate", many: "certificates" },
  { kind: "dns_credential", one: "DNS credential", many: "DNS credentials" },
  { kind: "access_list", one: "access list", many: "access lists" },
];

// SharedObjectsCard: one line per instance with the certificates, DNS credentials and access lists it holds as
// read-only copies (state of the last sync). Notification channels are listed in the card above.
function SharedObjectsCard({ instances }: { instances: FleetInstance[] }) {
  const shares = useFleetShares(true);
  const list = (shares.data ?? []).filter((s) => sharedKinds.some((k) => k.kind === s.kind) && s.mode !== "none");
  if (list.length === 0) return null;
  return (
    <Card>
      <CardHeader
        title="Shared objects"
        description="Certificates, DNS credentials and access lists copied to each instance. Change what is shared on the object's own page."
      />
      <CardContent className="space-y-2">
        {groupNotes(
          instances.map((i) => {
            const parts = sharedKinds.flatMap((k) => {
              const n = list.filter((s) => s.kind === k.kind && s.status?.some((st) => st.instance_id === i.id && st.status === "copied")).length;
              return n > 0 ? [`${n} ${n === 1 ? k.one : k.many}`] : [];
            });
            const pending = list.filter((s) => s.status?.some((st) => st.instance_id === i.id && st.status === "pending")).length;
            const skipped = list.flatMap((s) =>
              (s.status ?? []).filter((st) => st.instance_id === i.id && st.status === "skipped").map((st) => `${s.name}: ${st.reason ?? "skipped"}`),
            );
            // Instances with the same line are shown once ("All instances: 2 certificates").
            return { name: i.name, text: JSON.stringify({ parts, pending, skipped }) };
          }),
        ).map((g) => {
          const { parts, pending, skipped } = JSON.parse(g.text) as { parts: string[]; pending: number; skipped: string[] };
          return (
            <div key={g.text} className="text-sm">
              <span className="font-medium" title={g.names.join(", ")}>
                {instanceSetLabel(g.names, instances.length)}
              </span>
              <span className="text-muted">: {parts.length > 0 ? parts.join(", ") : "nothing copied yet"}</span>
              {pending > 0 && <span className="text-muted"> ({pending} waiting for the next sync)</span>}
              {skipped.length > 0 && (
                <ul className="mt-0.5 list-disc pl-5 text-warn">
                  {skipped.map((t, n) => (
                    <li key={n}>{t}</li>
                  ))}
                </ul>
              )}
            </div>
          );
        })}
      </CardContent>
    </Card>
  );
}

/** One address with a copy button. */
function Addr({ value, title }: { value: string; title?: string }) {
  return (
    <span className="inline-flex items-center gap-0.5">
      <span className="font-mono text-xs" title={title}>
        {value}
      </span>
      <CopyButton value={value} label={`Copy ${value}`} className="size-6 [&_svg]:size-3.5" />
    </span>
  );
}

/**
 * The addresses of an instance: the peer address the controller saw, the addresses of its URL host and the LAN
 * addresses it reports (where its hosts only for the private network point).
 */
function InstanceAddrs({ addrs, lan = [] }: { addrs: SelectorInstance["addresses"] | undefined; lan?: string[] | null }) {
  if (!addrs) return null;
  const url = (addrs.url ?? []).filter((a) => a !== addrs.peer);
  const lanList = lan ?? [];
  if (!addrs.peer && url.length === 0 && lanList.length === 0) return null;
  return (
    <div className="mt-1 space-y-0.5 text-xs text-muted">
      {addrs.peer && (
        <div className="flex flex-wrap items-center gap-x-1">
          <Addr value={addrs.peer} title="The address the controller's last connection reached" />
          <span>seen by the controller</span>
        </div>
      )}
      {url.length > 0 && (
        <div className="flex flex-wrap items-center gap-x-2">
          <span>URL:</span>
          {url.map((a) => (
            <Addr key={a} value={a} />
          ))}
        </div>
      )}
      {lanList.length > 0 && (
        <div className="flex flex-wrap items-center gap-x-2">
          <span>LAN:</span>
          {lanList.map((a) => (
            <Addr key={a} value={a} title="A LAN address the instance reports: hosts only for your network point here" />
          ))}
        </div>
      )}
    </div>
  );
}

/** "Controller address as seen by the instances": every address the instances report, with how many see it. */
function ControllerAddrs({ addrs }: { addrs: { addr: string; instances: number }[] }) {
  if (addrs.length === 0) return null;
  return (
    <div className="space-y-1 rounded-lg border border-line bg-raised/40 px-3.5 py-2.5 text-[13px]">
      {addrs.map((a) => (
        <div key={a.addr} className="flex flex-wrap items-center gap-x-1.5">
          <span className="text-muted">Controller address as seen by the instances:</span>
          <Addr value={a.addr} />
          <span className="text-muted">
            ({a.instances} {a.instances === 1 ? "instance" : "instances"})
          </span>
        </div>
      ))}
      <p className="text-xs text-muted">Every instance never blocks the controller address it sees, nor the addresses of the other instances.</p>
    </div>
  );
}

export function ControllerView({ fleet }: { fleet: Fleet }) {
  const selector = useFleetInstances();
  const instances = [...(fleet.controller?.instances ?? [])].sort((a, b) => a.priority - b.priority || a.name.localeCompare(b.name));
  const update = useUpdateInstance();
  const reconnect = useReconnectInstance();
  const remove = useRemoveInstance();
  const stop = useSetFleetRole();
  const [adding, setAdding] = useState(false);
  const [renaming, setRenaming] = useState<FleetInstance | null>(null);
  const [removing, setRemoving] = useState<FleetInstance | null>(null);
  const [stopping, setStopping] = useState(false);

  const fail = (title: string) => (e: unknown) => toast({ title, description: toProblem(e).detail, tone: "danger" });

  // Moving swaps the two places in the list; priorities are renumbered 1…n so equal values cannot block a move.
  const move = async (index: number, by: -1 | 1) => {
    const order = [...instances];
    const other = index + by;
    if (other < 0 || other >= order.length) return;
    [order[index], order[other]] = [order[other], order[index]];
    try {
      for (const [n, inst] of order.entries()) {
        if (inst.priority !== n + 1) await update.mutateAsync({ id: inst.id, priority: n + 1 });
      }
    } catch (e) {
      fail("Priority not changed")(e);
    }
  };

  const addButton = (
    <Button onClick={() => setAdding(true)}>
      <Plus aria-hidden />
      Add instance
    </Button>
  );

  return (
    <div className="space-y-6">
      {instances.length === 0 ? (
        <EmptyState
          icon={<Waypoints />}
          title="No instances yet"
          description="On the other instance open Fleet, choose “Let a controller manage this instance” and create a connection text. Paste it here."
          action={addButton}
        />
      ) : (
        <>
          <div className="flex flex-wrap items-start justify-between gap-3">
            <ControllerAddrs addrs={fleet.controller?.controller_addresses ?? []} />
            <div className="ml-auto">{addButton}</div>
          </div>
          <Table>
            <THead>
              <tr>
                <TH>Name</TH>
                <TH>State</TH>
                <TH className="hidden sm:table-cell">Version</TH>
                <TH className="hidden md:table-cell">Last contact</TH>
                <TH className="hidden md:table-cell">Round trip</TH>
                <TH className="hidden lg:table-cell">Health</TH>
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              </tr>
            </THead>
            <TBody>
              {instances.map((i, index) => (
                <TR key={i.id}>
                  <TD className="max-w-72">
                    <span className="block truncate font-medium">{i.name}</span>
                    <span className="block text-xs text-muted">Priority {i.priority}</span>
                    <InstanceAddrs addrs={selector.find(i.id)?.addresses} lan={selector.find(i.id)?.health?.lan_addrs} />
                    {(i.skipped?.length ?? 0) > 0 && (
                      <span className="block text-xs text-warn">
                        {i.skipped?.length} shared item{i.skipped?.length === 1 ? "" : "s"} not taken
                      </span>
                    )}
                  </TD>
                  <TD>
                    <StateCell i={i} />
                  </TD>
                  <TD className="hidden sm:table-cell">{i.version || "–"}</TD>
                  <TD className="hidden whitespace-nowrap md:table-cell">{i.last_seen_at ? formatRelative(i.last_seen_at) : "–"}</TD>
                  <TD className="hidden whitespace-nowrap md:table-cell">{i.state === "online" ? `${i.rtt_ms} ms` : "–"}</TD>
                  <TD className="hidden lg:table-cell">
                    <HealthCell i={i} />
                  </TD>
                  <TD className="w-10 pr-2 text-right">
                    <DropdownMenu>
                      <DropdownMenuTrigger asChild>
                        <Button variant="ghost" size="icon" className="size-8" aria-label={`Actions for ${i.name}`}>
                          <MoreHorizontal aria-hidden />
                        </Button>
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="end">
                        <DropdownMenuItem onSelect={() => setRenaming(i)}>
                          <Pencil aria-hidden />
                          Rename
                        </DropdownMenuItem>
                        <DropdownMenuItem disabled={index === 0 || update.isPending} onSelect={() => void move(index, -1)}>
                          <ArrowUp aria-hidden />
                          Move up
                        </DropdownMenuItem>
                        <DropdownMenuItem disabled={index === instances.length - 1 || update.isPending} onSelect={() => void move(index, 1)}>
                          <ArrowDown aria-hidden />
                          Move down
                        </DropdownMenuItem>
                        <DropdownMenuItem
                          onSelect={() =>
                            reconnect.mutate(i.id, {
                              onSuccess: () => toast({ title: "Reconnecting", description: i.name }),
                              onError: fail("Reconnect failed"),
                            })
                          }
                        >
                          <RefreshCw aria-hidden />
                          Reconnect now
                        </DropdownMenuItem>
                        <DropdownMenuSeparator />
                        <DropdownMenuItem destructive onSelect={() => setRemoving(i)}>
                          <Trash2 aria-hidden />
                          Remove
                        </DropdownMenuItem>
                      </DropdownMenuContent>
                    </DropdownMenu>
                  </TD>
                </TR>
              ))}
            </TBody>
          </Table>
          <SkippedCard instances={instances} />
          <SharedObjectsCard instances={instances} />
          <ShareCard kind="rules" id="rules" title="Blocking rules" />
          <ShareCard kind="fleet_blocks" id="fleet_blocks" title="Fleet blocks" />
        </>
      )}

      <SettingsCard settings={fleet.settings} delayHelp="Minutes an instance must be unreachable before the offline alert (1 to 60)." />

      {instances.length === 0 && (
        <Card>
          <CardHeader title="Controller role" description="Without instances you can give the role up again." />
          <CardContent>
            <Button variant="secondary" onClick={() => setStopping(true)}>
              Stop being the controller
            </Button>
          </CardContent>
        </Card>
      )}

      <AddInstanceDialog open={adding} onOpenChange={setAdding} />
      {renaming && <RenameDialog key={renaming.id} instance={renaming} onClose={() => setRenaming(null)} />}
      <ConfirmDialog
        open={removing !== null}
        onOpenChange={(o) => {
          if (!o) {
            setRemoving(null);
            remove.reset();
          }
        }}
        title={`Remove instance "${removing?.name ?? ""}"?`}
        description="The instance is asked to drop its membership when it is online, then this controller forgets it. Nothing else on the instance changes."
        confirmLabel="Remove instance"
        destructive
        pending={remove.isPending}
        problem={remove.error ? toProblem(remove.error) : null}
        onConfirm={async () => {
          if (!removing) return;
          await remove.mutateAsync(removing.id);
          toast({ title: "Instance removed", description: removing.name });
        }}
      />
      <ConfirmDialog
        open={stopping}
        onOpenChange={(o) => {
          setStopping(o);
          if (!o) stop.reset();
        }}
        title="Stop being the controller?"
        description="This instance goes back to working on its own."
        confirmLabel="Stop being the controller"
        pending={stop.isPending}
        problem={stop.error ? toProblem(stop.error) : null}
        onConfirm={() => stop.mutateAsync("off")}
      />
    </div>
  );
}
