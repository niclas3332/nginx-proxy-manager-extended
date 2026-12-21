import { useState, type ReactNode } from "react";
import { Link } from "react-router";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { SkeletonRows } from "../../components/ui/skeleton";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { formatDateTime, formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { FleetSettings } from "../fleet/FleetSettings";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { listPath, type InstanceRef } from "../fleet/instance";
import { useFleetInstances, type ListInstance, type Tagged } from "../fleet/lists";
import { useReadOnlyInstances } from "../fleet/listUtil";
import { applyRules, rulesKey, setRuleOverridesOn, type RulesView } from "./api";
import { rulesCompareFields } from "./compare";
import { ruleTitle } from "./model";

/** "Last contact" of an instance of the selector (the controller itself: "This controller"). */
export function LastContact({ instance }: { instance: InstanceRef }) {
  const fleet = useFleetInstances();
  if (instance === null) return <span className="text-muted">This controller</span>;
  const i = fleet.find(instance);
  if (!i) return <span className="text-muted">–</span>;
  const seen = i.last_seen_at ? <span title={formatDateTime(i.last_seen_at)}>{formatRelative(i.last_seen_at)}</span> : <span className="text-muted">never</span>;
  if (i.state === "online") return seen;
  return (
    <span className="flex flex-wrap items-center gap-1.5">
      <Badge tone={i.state === "offline" ? "danger" : "warn"}>{i.state === "version_mismatch" ? "Other version" : i.state === "offline" ? "Offline" : "Connecting"}</Badge>
      {seen}
    </span>
  );
}

/** "Turn all on again" of an instance that turned shared rules off: clears its overrides. */
function ClearOverrides({ v, disabled }: { v: Tagged<RulesView>; disabled: boolean }) {
  const [pending, setPending] = useState(false);
  return (
    <Button
      variant="secondary"
      size="sm"
      pending={pending}
      disabled={disabled}
      onClick={() => {
        setPending(true);
        setRuleOverridesOn(v._instance, [])
          .then(() => toast({ title: "Shared rules on again", description: v._instanceName }))
          .catch((e) => toast({ title: "Could not change the rules", description: toProblem(e).detail, tone: "danger" }))
          .finally(() => setPending(false));
      }}
    >
      Turn all on again
    </Button>
  );
}

/**
 * Rules → Instances (under All on a controller): which rules each instance uses, the rules it turned off, and every
 * setting side by side (the same value once, "all instances"), with the form of one instance (children, "Edit the
 * settings of") and "Apply to all instances".
 */
export function RulesInstances({ views, instances, pending, children }: { views: Tagged<RulesView>[]; instances: ListInstance[] | null; pending: boolean; children: ReactNode }) {
  const can = useCan();
  const controller = views.find((v) => v._instance === null);
  const canWrite = can("settings:write", "*");
  const readOnly = useReadOnlyInstances(instances);
  if (pending) return <SkeletonRows rows={4} />;
  return (
    <div className="space-y-5">
      <InstanceBanners instances={instances} what="the rules" />
      <Card>
        <CardHeader title="Rules per instance" description="Which rules each instance uses and the shared rules it turned off for itself." />
        <CardContent>
          <Table>
            <THead>
              <tr>
                <TH>Instance</TH>
                <TH>Rules in use</TH>
                <TH>Turned off there</TH>
                <TH className="hidden md:table-cell">Last contact</TH>
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              </tr>
            </THead>
            <TBody>
              {views.map((v) => {
                const off = v.overrides ?? [];
                const ro = readOnly.has(v._instance ?? "local");
                return (
                  <TR key={v._instance ?? "local"}>
                    <TD className="max-w-40 truncate text-[13px] font-medium">{v._instanceName}</TD>
                    <TD className="text-[13px]">
                      {v._instance === null ? (
                        <Badge tone="accent">Controller (source of the shared rules)</Badge>
                      ) : v.source === "fleet" ? (
                        <Badge tone="ok">Shared by {v.controller || "the controller"}</Badge>
                      ) : (
                        <Badge>Own rules</Badge>
                      )}
                    </TD>
                    <TD className="text-[13px]">{off.length > 0 ? off.map(ruleTitle).join(", ") : <span className="text-muted">–</span>}</TD>
                    <TD className="hidden text-[13px] md:table-cell">
                      <LastContact instance={v._instance} />
                    </TD>
                    <TD className="text-right whitespace-nowrap">
                      <span className="inline-flex items-center gap-2">
                        {canWrite && off.length > 0 && v.source === "fleet" && <ClearOverrides v={v} disabled={ro} />}
                        <Link to={listPath(v._instance, "/rules")} className="text-[13px] font-medium text-accent hover:underline">
                          Open its rules
                        </Link>
                      </span>
                    </TD>
                  </TR>
                );
              })}
            </TBody>
          </Table>
        </CardContent>
      </Card>
      <Card>
        <CardHeader
          title="Settings side by side"
          description="The settings each instance uses; a value every instance shares is shown once. “Edit the settings of” opens the rules of one instance here. “Apply to all instances” copies the rules of one instance to the others; never-block-private stays each instance's own, and instances that take the shared rules follow the controller."
        />
        <CardContent>
          <FleetSettings
            op="get-scanner-rules"
            queryKey={rulesKey}
            what="rules"
            fields={rulesCompareFields}
            apply={{ scope: "settings:write", put: (ref, target, source) => applyRules(ref, target, source, controller) }}
          >
            {children}
          </FleetSettings>
        </CardContent>
      </Card>
    </div>
  );
}
