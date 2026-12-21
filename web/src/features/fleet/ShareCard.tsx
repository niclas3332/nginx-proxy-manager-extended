import { useId, useState } from "react";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge, type BadgeTone } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Checkbox } from "../../components/ui/checkbox";
import { Select } from "../../components/ui/select";
import { toast } from "../../components/ui/toast";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { useFleet, useFleetShare, useUpdateFleetShare, type FleetShare, type ShareKind, type ShareMode } from "./api";
import { useInstance } from "./context";
import { useFleetInstances } from "./lists";
import { groupNotes, instanceSetLabel } from "./notes";

/** The write scope of each kind (the API needs it on all resources, next to settings:write). */
const kindScope: Record<ShareKind, string> = {
  certificate: "certs:write",
  dns_credential: "certs:write",
  access_list: "hosts:write",
  notify_channel: "notifications:write",
  allow_list: "settings:write",
  rules: "settings:write",
  fleet_blocks: "scanner:write",
};

const kindText: Record<ShareKind, string> = {
  certificate: "certificate",
  dns_credential: "DNS credential",
  access_list: "access list",
  notify_channel: "channel",
  allow_list: "allow list",
  rules: "blocking rules",
  fleet_blocks: "fleet blocks",
};

/** Whether the share card shows: local controller object, at least one instance, and the rights the API asks for. */
function useShareAllowed(kind: ShareKind): boolean {
  const inst = useInstance();
  const fleet = useFleetInstances();
  const can = useCan();
  return inst === null && fleet.isController && can("settings:write", "*") && can(kindScope[kind], "*");
}

/**
 * Name of the controller that shared a copy. On a remote instance seen through the controller it is the local
 * instance; on the instance itself it comes from the fleet state (needs settings:write), else "controller".
 */
export function useControllerName(): string {
  const inst = useInstance();
  const fleet = useFleetInstances();
  const can = useCan();
  const state = useFleet(inst === null && can("settings:write", "*"), true);
  if (inst !== null) return fleet.localName || "controller";
  return state.data?.managed?.controller_name || "controller";
}

/** "Shared by <controller>" on a copy. Render it only for objects with fleet_managed. */
export function SharedBadge({ className }: { className?: string }) {
  const name = useControllerName();
  return (
    <Badge tone="accent" className={className} title="A copy shared by the fleet controller. Change it on the controller.">
      Shared by {name}
    </Badge>
  );
}

/** Note under a copy whose controls are off. */
export function SharedNote({ className }: { className?: string }) {
  return <p className={className ?? "text-[13px] text-muted"}>Change it on the controller.</p>;
}

const modeOptions: Record<ShareKind, { value: ShareMode; label: string }[]> = {
  certificate: [
    { value: "none", label: "None" },
    { value: "all", label: "All instances" },
    { value: "selected", label: "Selected instances" },
  ],
  dns_credential: [
    { value: "none", label: "None" },
    { value: "all", label: "All instances" },
    { value: "selected", label: "Selected instances" },
  ],
  access_list: [
    { value: "none", label: "None" },
    { value: "all", label: "All instances" },
    { value: "selected", label: "Selected instances" },
  ],
  notify_channel: [
    { value: "all", label: "All instances" },
    { value: "selected", label: "Selected instances" },
    { value: "none", label: "None" },
  ],
  allow_list: [
    { value: "all", label: "All instances" },
    { value: "selected", label: "Selected instances" },
    { value: "none", label: "None" },
  ],
  rules: [
    { value: "all", label: "All instances" },
    { value: "selected", label: "Selected instances" },
    { value: "none", label: "None" },
  ],
  fleet_blocks: [
    { value: "all", label: "All instances" },
    { value: "selected", label: "Selected instances" },
    { value: "none", label: "None" },
  ],
};

type ShareState = NonNullable<FleetShare["status"]>[number]["status"];

const statusLabel: Record<ShareState, { text: string; tone: BadgeTone }> = {
  copied: { text: "Copied", tone: "ok" },
  pending: { text: "Waiting for the next sync", tone: "neutral" },
  skipped: { text: "Skipped", tone: "warn" },
  not_shared: { text: "Not shared", tone: "neutral" },
  offline: { text: "Offline", tone: "neutral" },
};

const sameSet = (a: string[], b: string[]) => a.length === b.length && a.every((x) => b.includes(x));

function ShareForm({ share, title }: { share: FleetShare; title?: string }) {
  const update = useUpdateFleetShare(share.kind, share.id);
  const saved = { mode: share.mode, instances: share.instances ?? [] };
  const [draft, setDraft] = useState<{ mode: ShareMode; instances: string[] } | null>(null);
  const value = draft ?? saved;
  const dirty = draft !== null && (draft.mode !== saved.mode || (draft.mode === "selected" && !sameSet(draft.instances, saved.instances)));
  const label = kindText[share.kind];
  const selectId = useId();
  const status = share.status ?? [];

  const toggle = (instanceId: string, on: boolean) =>
    setDraft({ mode: value.mode, instances: on ? [...value.instances, instanceId] : value.instances.filter((x) => x !== instanceId) });

  const save = (mode: ShareMode = value.mode) => {
    update.mutate(
      { mode, ...(mode === "selected" ? { instances: value.instances } : {}) },
      {
        onSuccess: () => {
          setDraft(null);
          toast({ title: "Sharing saved", description: share.name });
        },
      },
    );
  };

  return (
    <Card>
      <CardHeader
        title={title ?? "Share with instances"}
        description={`Instances get a read-only copy of this ${label}. They cannot change or delete it; you change it here and the copy follows at the next sync.`}
      />
      <CardContent className="space-y-4">
        {!share.shareable ? (
          <p className="text-sm text-muted">
            Only DNS-01 or uploaded certificates can be shared: HTTP-01 renewal on the controller fails for domains that point to another instance.
          </p>
        ) : (
          <>
            <div className="max-w-xs">
              <label htmlFor={selectId} className="mb-1.5 block text-sm font-medium">
                Share with
              </label>
              <Select
                id={selectId}
                value={value.mode}
                options={modeOptions[share.kind]}
                onValueChange={(m) => setDraft({ mode: m as ShareMode, instances: m === "selected" ? value.instances : [] })}
              />
            </div>
            {value.mode === "selected" && (
              <fieldset className="space-y-2">
                <legend className="mb-1 text-sm font-medium">Instances</legend>
                {status.map((s) => {
                  const cid = `${selectId}-${s.instance_id}`;
                  return (
                    <div key={s.instance_id} className="flex items-center gap-2">
                      <Checkbox id={cid} checked={value.instances.includes(s.instance_id)} onCheckedChange={(c) => toggle(s.instance_id, c === true)} />
                      <label htmlFor={cid} className="text-sm">
                        {s.name}
                      </label>
                    </div>
                  );
                })}
                {status.length === 0 && <p className="text-sm text-muted">No instances yet.</p>}
              </fieldset>
            )}
          </>
        )}

        {status.some((s) => s.status !== "not_shared") && (
          <ul className="divide-y divide-line rounded-lg border border-line text-sm">
            {/* Instances with the same state, reason and users are one line ("All instances  Copied"). */}
            {groupNotes(
              status
                .filter((s) => s.status !== "not_shared" || value.instances.includes(s.instance_id))
                .map((s) => ({ name: s.name, text: JSON.stringify([s.status, s.reason ?? "", s.used_by ?? []]) })),
            ).map((g) => {
              const [state, reason, used] = JSON.parse(g.text) as [ShareState, string, string[]];
              const st = statusLabel[state];
              return (
                <li key={g.text} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2">
                  <span className="min-w-0 truncate font-medium" title={g.names.join(", ")}>
                    {instanceSetLabel(g.names, status.length)}
                  </span>
                  <Badge tone={st.tone}>{st.text}</Badge>
                  {reason && <span className="text-[13px] text-muted">{reason}</span>}
                  {used.length > 0 && <span className="text-[13px] text-muted">Used by {used.join(", ")}</span>}
                </li>
              );
            })}
          </ul>
        )}
        {status.length > 0 && <p className="text-[13px] text-muted">The state is from the last sync with each instance.</p>}

        <ProblemAlert problem={update.error ? toProblem(update.error) : null} />
        {!share.shareable && saved.mode !== "none" && (
          <div className="flex justify-end">
            <Button variant="secondary" onClick={() => save("none")} pending={update.isPending}>
              Stop sharing
            </Button>
          </div>
        )}
        {share.shareable && (
          <div className="flex justify-end gap-2">
            {dirty && (
              <Button variant="secondary" onClick={() => setDraft(null)} disabled={update.isPending}>
                Reset
              </Button>
            )}
            <Button onClick={() => save()} disabled={!dirty} pending={update.isPending}>
              Save sharing
            </Button>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

/**
 * "Share with instances" (or title) of a local controller object. Shows nothing unless this is a controller with at least one
 * instance, the object is local (not under /i/:instance) and the caller has settings:write plus the kind's write
 * scope on all resources; then it also makes no request.
 */
export function ShareCard({ kind, id, title }: { kind: ShareKind; id: string; title?: string }) {
  const allowed = useShareAllowed(kind);
  const share = useFleetShare(kind, id, allowed);
  if (!allowed) return null;
  if (share.isError) return <ProblemAlert problem={toProblem(share.error)} />;
  if (!share.data) return null;
  return <ShareForm key={share.data.id} share={share.data} title={title} />;
}
