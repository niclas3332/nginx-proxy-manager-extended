import { useState } from "react";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { CopyButton } from "../../components/CopyButton";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Select } from "../../components/ui/select";
import { toast } from "../../components/ui/toast";
import { formatDateTime, formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useTokenPresets } from "../tokens/api";
import { useRemoveController, useUpdateController, type Fleet } from "./api";
import { SettingsCard } from "./SettingsCard";

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-wrap gap-x-4 gap-y-0.5 py-1.5 text-sm">
      <dt className="w-40 shrink-0 text-muted">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  );
}

function ControllerRights({ preset }: { preset: string }) {
  const presets = useTokenPresets();
  const update = useUpdateController();
  const [value, setValue] = useState(preset);
  const options = (presets.data ?? [])
    .filter((p) => (p.grants ?? []).every((g) => g.id !== ""))
    .map((p) => ({ value: p.id, label: p.name, description: p.description }));
  // A preset that is no longer known stays selectable, so the current value is never hidden.
  if (!options.some((o) => o.value === preset)) options.push({ value: preset, label: preset, description: "" });
  return (
    <div className="space-y-2">
      <FormField label="Rights of the controller" help={options.find((o) => o.value === value)?.description || undefined}>
        <Select value={value} onValueChange={setValue} options={options} className="sm:max-w-80" />
      </FormField>
      <ProblemAlert problem={update.error ? toProblem(update.error) : null} />
      <Button
        variant="secondary"
        size="sm"
        disabled={value === preset}
        pending={update.isPending}
        onClick={() => update.mutate(value, { onSuccess: () => toast({ title: "Rights changed" }) })}
      >
        Save rights
      </Button>
    </div>
  );
}

export function ManagedView({ fleet }: { fleet: Fleet }) {
  const m = fleet.managed;
  const remove = useRemoveController();
  const [removing, setRemoving] = useState(false);
  if (!m) return null;
  const peers = m.peers ?? [];
  return (
    <div className="space-y-6">
      <Card>
        <CardHeader
          title={m.controller_name}
          description="The controller of this instance."
          actions={
            <Badge tone={m.connected ? "ok" : "danger"} dot>
              {m.connected ? "Connected" : "Not connected"}
            </Badge>
          }
        />
        <CardContent className="space-y-4">
          <dl>
            <Row label="Fingerprint">
              <span className="font-mono text-[13px]">{m.controller_fp}</span>
            </Row>
            <Row label="Paired since">{formatDateTime(m.since)}</Row>
            <Row label="Last contact">{m.last_seen ? formatRelative(m.last_seen) : "–"}</Row>
            <Row label="Controller address">
              {m.controller_addr ? (
                <span className="inline-flex items-center gap-1">
                  <span className="font-mono text-[13px]" title="The address the controller connected from, as this instance saw it. It is never blocked here.">
                    {m.controller_addr}
                  </span>
                  <CopyButton value={m.controller_addr} label="Copy the address" className="size-7" />
                </span>
              ) : (
                "unknown"
              )}
            </Row>
          </dl>
          {m.controller_offline && <p className="text-sm text-warn">The controller is offline.</p>}
          {!m.controller_offline && m.only_self_cut && (
            <p className="text-sm text-warn">Only this instance lost the connection to the controller; other instances still see it.</p>
          )}
          <ControllerRights key={m.preset} preset={m.preset} />
          <div className="border-t border-line pt-4">
            <Button variant="destructive" onClick={() => setRemoving(true)}>
              Remove controller
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader title="Other instances" description="Instances of the same controller that this instance sees. They watch the controller together." />
        <CardContent className="space-y-2">
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <span className="font-medium">{fleet.name || "This instance"}</span>
            <Badge tone="accent">This instance</Badge>
            {m.duty && <Badge tone="warn">alert duty</Badge>}
          </div>
          {peers.length === 0 ? (
            <p className="text-sm text-muted">No other instances.</p>
          ) : (
            <ul className="divide-y divide-line">
              {[...peers]
                .sort((a, b) => a.priority - b.priority)
                .map((p) => (
                  <li key={p.name} className="flex flex-wrap items-center gap-2 py-2 text-sm">
                    <span className="font-medium">{p.name}</span>
                    <Badge tone={p.alive ? "ok" : "danger"} dot>
                      {p.alive ? "Alive" : "Not reachable"}
                    </Badge>
                    <span className="text-xs text-muted">Priority {p.priority}</span>
                  </li>
                ))}
            </ul>
          )}
        </CardContent>
      </Card>

      <SettingsCard
        settings={fleet.settings}
        delayHelp="Minutes the controller must be unreachable before this fleet sends the offline alert (1 to 60)."
      />

      <ConfirmDialog
        open={removing}
        onOpenChange={(o) => {
          setRemoving(o);
          if (!o) remove.reset();
        }}
        title={`Remove controller "${m.controller_name}"?`}
        description="The controller loses access to this instance. To connect a new controller afterwards, remove this one first, then create a new connection text."
        confirmLabel="Remove controller"
        destructive
        pending={remove.isPending}
        problem={remove.error ? toProblem(remove.error) : null}
        onConfirm={async () => {
          await remove.mutateAsync();
          toast({ title: "Controller removed" });
        }}
      />
    </div>
  );
}
