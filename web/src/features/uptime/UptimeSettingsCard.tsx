import { CircleCheck, TriangleAlert } from "lucide-react";
import { CodeBlock } from "../../components/CodeBlock";
import { QueryState } from "../../components/QueryState";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Skeleton } from "../../components/ui/skeleton";
import { qk } from "../../api/keys";
import { useCan } from "../auth/useMe";
import { FfNumber, FfSwitchRow, FleetInfo, FleetSaveBar, FleetScope, FleetStale, useFleetForm } from "../fleet/FleetForm";
import { saveUptimeSettings, type UptimeSettings } from "./api";
import { icmpSysctl } from "./model";

type Values = { default_checks: boolean; default_passive: boolean; results_days: number };

const toValues = (s: UptimeSettings): Values => ({
  default_checks: s.default_checks,
  default_passive: s.default_passive,
  results_days: s.results_days,
});

/** Ruling 9: whether ping monitors can run, and the docker option that allows it. */
function IcmpState({ available }: { available: boolean }) {
  if (available) {
    return (
      <p className="flex items-center gap-2 text-sm">
        <CircleCheck className="size-4 text-ok" aria-hidden />
        Ping works
      </p>
    );
  }
  return (
    <div className="space-y-2 text-sm">
      <p className="flex items-start gap-2">
        <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
        Ping is not available in this container: start it with
      </p>
      <CodeBlock text={icmpSysctl} copy />
    </div>
  );
}

/** The settings form (of every instance under All) and whether ping works there. */
export function UptimeSettingsBody() {
  const can = useCan();
  const readOnly = !can("uptime:write", "*");
  const form = useFleetForm<UptimeSettings, Values>({
    op: "get-uptime-settings",
    queryKey: qk.uptimeSettings,
    what: "Uptime settings",
    toValues,
    write: (ref, v) => saveUptimeSettings(v, ref),
    validate: { results_days: (v) => (Number.isInteger(v) && v >= 1 && v <= 90 ? undefined : "Enter a number between 1 and 90 days.") },
  });
  return (
    <QueryState query={form.query} loading={<Skeleton className="h-40" />} isEmpty={() => false}>
      {() => (
        <form noValidate onSubmit={(e) => e.preventDefault()} className="space-y-5">
          <FleetScope form={form} />
          <FleetStale form={form} what="configuration" />
          <fieldset disabled={readOnly} className="min-w-0 space-y-5">
            <FfSwitchRow
              field={form.field("default_checks")}
              label="Default check for every host"
              help="Every proxy host gets an HTTP check of its upstream and every TCP stream host a TCP check. Off: no new checks are added; existing ones stay (pause them on the host)."
            />
            <FfSwitchRow field={form.field("default_passive")} label="Traffic check for every proxy host" help="Watches the upstream errors in the real traffic of each proxy host." />
            <FfNumber field={form.field("results_days")} label="Keep check results for" required min={1} max={90} unit="days" help="Days (1 to 90). Hourly summaries are kept 400 days." />
          </fieldset>
          <FleetSaveBar
            form={form}
            label="Save uptime settings"
            readOnly={readOnly}
            readOnlyText="You can see these settings, but changing them needs the uptime:write permission."
            fields={["results_days"]}
          />
          <div className="border-t border-line pt-4">
            <FleetInfo form={form} label="Ping monitors" text={(s) => (s.icmp_available ? "works" : "not available in the container")}>
              {(s) => <IcmpState available={s.icmp_available} />}
            </FleetInfo>
          </div>
        </form>
      )}
    </QueryState>
  );
}

/**
 * Uptime settings (Settings page and the Settings tab of the Uptime page): default checks, how long results are
 * kept, and whether ping works. description replaces the line under the title.
 */
export function UptimeSettingsCard({ description = "Monitors and status pages are on the Uptime page. Saved changes are recorded in the audit log." }: { description?: string }) {
  return (
    <Card>
      <CardHeader title="Uptime" description={description} />
      <CardContent className="space-y-5">
        <UptimeSettingsBody />
      </CardContent>
    </Card>
  );
}
