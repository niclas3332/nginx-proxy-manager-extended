import { useState, type ReactNode } from "react";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge, type BadgeTone } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Checkbox } from "../../components/ui/checkbox";
import { Select } from "../../components/ui/select";
import { SkeletonRows } from "../../components/ui/skeleton";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { formatNumber } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { useFleetShare, useUpdateFleetShare, type FleetShare, type ShareKind, type ShareMode } from "../fleet/api";
import { useFleetInstances, type Tagged } from "../fleet/lists";
import type { RulesView } from "./api";
import { LastContact } from "./Instances";
import { ruleTitle } from "./model";

type RuleSet = { kind: Extract<ShareKind, "rules" | "allow_list" | "fleet_blocks">; title: string; what: string; scope: string };

/** The rule sets a controller shares with its instances; each instance keeps a read-only copy. */
const ruleSets: RuleSet[] = [
  {
    kind: "rules",
    title: "Blocking rules",
    what: "Thresholds, every rule, the blocked user agents, the DoS limits and the honeypot rule of this controller. An instance can still turn single rules off for itself; never-block-private stays its own.",
    scope: "settings:write",
  },
  {
    kind: "allow_list",
    title: "Fleet allow list",
    what: "Addresses, ranges and host names that no instance blocks or limits (Blocked IPs → Allow list, “All instances”). Each instance keeps its own allow list too.",
    scope: "settings:write",
  },
  {
    kind: "fleet_blocks",
    title: "Fleet blocks",
    what: "Blocks made for all instances, and the automatic blocks an instance reports to the others. Each instance applies them with its own never-block list.",
    scope: "scanner:write",
  },
];

const modeOptions: { value: ShareMode; label: string }[] = [
  { value: "all", label: "All instances" },
  { value: "selected", label: "Selected instances" },
  { value: "none", label: "No instance" },
];

type ShareState = NonNullable<FleetShare["status"]>[number];

const stateLabel: Record<ShareState["status"], { text: string; tone: BadgeTone }> = {
  copied: { text: "Received", tone: "ok" },
  pending: { text: "Waiting for the next sync", tone: "neutral" },
  skipped: { text: "Not taken", tone: "warn" },
  not_shared: { text: "Not shared", tone: "neutral" },
  offline: { text: "Offline, not synced", tone: "neutral" },
};

const sameSet = (a: string[], b: string[]) => a.length === b.length && a.every((x) => b.includes(x));

/** What conflicts with the shared rule set on one instance (skipped, own rules, rules turned off there). */
function conflicts(kind: RuleSet["kind"], st: ShareState, view: RulesView | undefined): ReactNode[] {
  const out: ReactNode[] = [];
  if (st.status === "skipped") out.push(<span className="text-warn">{st.reason || "The instance could not take it."}</span>);
  else if (st.reason) out.push(st.reason);
  if (kind === "rules" && view && st.status === "copied") {
    if (view.source !== "fleet") out.push(<span className="text-warn">Uses its own rules</span>);
    const off = view.overrides ?? [];
    if (off.length > 0) out.push(`Turned off there: ${off.map(ruleTitle).join(", ")}`);
  }
  return out;
}

function RuleSetCard({ set, share, views }: { set: RuleSet; share: FleetShare; views: Map<string, RulesView> }) {
  const fleet = useFleetInstances();
  const update = useUpdateFleetShare(share.kind, share.id);
  const saved = { mode: share.mode, instances: share.instances ?? [] };
  const [draft, setDraft] = useState<{ mode: ShareMode; instances: string[] } | null>(null);
  const value = draft ?? saved;
  const dirty = draft !== null && (draft.mode !== saved.mode || (draft.mode === "selected" && !sameSet(draft.instances, saved.instances)));
  const status = share.status ?? [];
  const receiving = status.filter((s) => s.status !== "not_shared");
  const issues = status.filter((s) => conflicts(set.kind, s, views.get(s.instance_id)).length > 0 && s.status !== "not_shared").length;
  const receives = (id: string) => (value.mode === "all" ? true : value.mode === "none" ? false : value.instances.includes(id));
  const toggle = (id: string, on: boolean) => setDraft({ mode: value.mode, instances: on ? [...value.instances, id] : value.instances.filter((x) => x !== id) });

  return (
    <Card>
      <CardHeader title={set.title} description={set.what} />
      <CardContent className="space-y-4">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
          <div className="flex items-center gap-2">
            <span id={`share-${set.kind}`} className="text-sm font-medium">
              Share with
            </span>
            <Select
              aria-labelledby={`share-${set.kind}`}
              value={value.mode}
              options={modeOptions}
              onValueChange={(m) => setDraft({ mode: m as ShareMode, instances: m === "selected" ? value.instances : [] })}
              className="w-48"
            />
          </div>
          <Badge tone={receiving.length === status.length && status.length > 0 ? "ok" : "neutral"}>
            Received by {formatNumber(status.filter((s) => s.status === "copied").length)} of {formatNumber(status.length)} instances
          </Badge>
          {issues > 0 && (
            <Badge tone="warn" dot>
              {formatNumber(issues)} {issues === 1 ? "conflict" : "conflicts"}
            </Badge>
          )}
          <span className="ml-auto flex gap-2">
            {dirty && (
              <Button variant="secondary" size="sm" onClick={() => setDraft(null)} disabled={update.isPending}>
                Reset
              </Button>
            )}
            <Button
              size="sm"
              disabled={!dirty}
              pending={update.isPending}
              onClick={() =>
                update.mutate(
                  { mode: value.mode, ...(value.mode === "selected" ? { instances: value.instances } : {}) },
                  {
                    onSuccess: () => {
                      setDraft(null);
                      toast({ title: "Sharing saved", description: set.title });
                    },
                  },
                )
              }
            >
              Save sharing
            </Button>
          </span>
        </div>
        <Table>
          <THead>
            <tr>
              <TH>Instance</TH>
              <TH>Receives it</TH>
              <TH>State</TH>
              <TH className="hidden md:table-cell">Last contact</TH>
              <TH>Conflicts and notes</TH>
            </tr>
          </THead>
          <TBody>
            <TR>
              <TD className="max-w-40 truncate text-[13px] font-medium">{fleet.localName}</TD>
              <TD className="text-[13px] text-muted">Source</TD>
              <TD className="text-[13px]">
                <Badge tone="accent">Controller</Badge>
              </TD>
              <TD className="hidden text-[13px] md:table-cell">
                <LastContact instance={null} />
              </TD>
              <TD className="text-[13px] text-muted">You change it here.</TD>
            </TR>
            {status.map((s) => {
              const st = stateLabel[s.status];
              const notes = conflicts(set.kind, s, views.get(s.instance_id));
              return (
                <TR key={s.instance_id}>
                  <TD className="max-w-40 truncate text-[13px] font-medium">{s.name}</TD>
                  <TD className="text-[13px]">
                    {value.mode === "selected" ? (
                      <Checkbox aria-label={`Share ${set.title.toLowerCase()} with ${s.name}`} checked={receives(s.instance_id)} onCheckedChange={(c) => toggle(s.instance_id, c === true)} />
                    ) : receives(s.instance_id) ? (
                      "Yes"
                    ) : (
                      <span className="text-muted">No</span>
                    )}
                  </TD>
                  <TD className="text-[13px]">
                    <Badge tone={st.tone}>{st.text}</Badge>
                  </TD>
                  <TD className="hidden text-[13px] md:table-cell">
                    <LastContact instance={s.instance_id} />
                  </TD>
                  <TD className="text-[13px]">
                    {notes.length > 0 ? (
                      <ul className="space-y-0.5">
                        {notes.map((n, i) => (
                          <li key={i}>{n}</li>
                        ))}
                      </ul>
                    ) : (
                      <span className="text-muted">–</span>
                    )}
                  </TD>
                </TR>
              );
            })}
          </TBody>
        </Table>
        {dirty && <p className="text-[13px] text-muted">Not saved yet: “Receives it” shows the new choice, “State” the last sync.</p>}
        <ProblemAlert problem={update.error ? toProblem(update.error) : null} />
      </CardContent>
    </Card>
  );
}

function RuleSetShare({ set, views }: { set: RuleSet; views: Map<string, RulesView> }) {
  const can = useCan();
  const allowed = can("settings:write", "*") && can(set.scope, "*");
  const share = useFleetShare(set.kind, set.kind, allowed);
  if (!allowed) return null;
  if (share.isError) return <ProblemAlert problem={toProblem(share.error)} />;
  if (!share.data) return <SkeletonRows rows={3} />;
  return <RuleSetCard key={share.data.id} set={set} share={share.data} views={views} />;
}

/**
 * Rules → Sharing (under All on a controller): per rule set (blocking rules, fleet allow list, fleet blocks) which
 * instances receive it, the state of the last sync, the last contact and the conflicts (not taken, own rules, rules
 * turned off there).
 */
export function RuleSharing({ views }: { views: Tagged<RulesView>[] }) {
  const can = useCan();
  const byId = new Map(views.filter((v) => v._instance !== null).map((v) => [v._instance as string, v]));
  if (!can("settings:write", "*")) return <p className="text-sm text-muted">Sharing needs the settings:write permission on all resources.</p>;
  return (
    <div className="space-y-5">
      {ruleSets.map((s) => (
        <RuleSetShare key={s.kind} set={s} views={byId} />
      ))}
    </div>
  );
}
