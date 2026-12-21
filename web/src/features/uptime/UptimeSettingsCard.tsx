import { CircleCheck, TriangleAlert } from "lucide-react";
import { useId, useState } from "react";
import { Controller, useForm, type Control } from "react-hook-form";
import type { Problem } from "../../api/client";
import { CodeBlock } from "../../components/CodeBlock";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { Skeleton } from "../../components/ui/skeleton";
import { Switch } from "../../components/ui/switch";
import { toast } from "../../components/ui/toast";
import { fieldErrors, toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useCan } from "../auth/useMe";
import { qk } from "../../api/keys";
import { FleetSettings, type ApplySpec, type SettingField } from "../fleet/FleetSettings";
import { useInstance } from "../fleet/instance";
import { onOff } from "../fleet/settingsOverview";
import { saveUptimeSettings, useUptimeSettings, type UptimeSettings } from "./api";
import { icmpSysctl } from "./model";

type Values = { default_checks: boolean; default_passive: boolean; results_days: number };

const toValues = (s: UptimeSettings): Values => ({
  default_checks: s.default_checks,
  default_passive: s.default_passive,
  results_days: s.results_days,
});

function SwitchRow({ control, name, label, help }: { control: Control<Values>; name: "default_checks" | "default_passive"; label: string; help: string }) {
  const id = useId();
  return (
    <div className="flex items-start justify-between gap-4">
      <div className="min-w-0">
        <label htmlFor={id} className="text-sm font-medium">
          {label}
        </label>
        <p id={`${id}-help`} className="mt-0.5 text-[13px] text-muted">
          {help}
        </p>
      </div>
      <Controller
        control={control}
        name={name}
        render={({ field }) => (
          <Switch id={id} checked={field.value} onCheckedChange={field.onChange} aria-describedby={`${id}-help`} className="mt-0.5" />
        )}
      />
    </div>
  );
}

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

function SettingsForm({ saved, readOnly }: { saved: UptimeSettings; readOnly: boolean }) {
  const form = useForm<Values>({ defaultValues: toValues(saved) });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  // The settings have no updated_at; their values are the version.
  const inst = useInstance();
  const guard = useStaleGuard(form, JSON.stringify(toValues(saved)), () => toValues(saved), pending);
  const serverErrors = problem ? fieldErrors(problem) : {};

  const submit = form.handleSubmit(async (v) => {
    setProblem(null);
    setPending(true);
    try {
      await saveUptimeSettings(v, inst);
      form.reset(v);
      toast({ title: "Uptime settings saved" });
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  });

  return (
    <form noValidate onSubmit={submit} className="space-y-5">
      {guard.stale && <StaleNote what="configuration" onReload={guard.reload} />}
      <fieldset disabled={readOnly} className="min-w-0 space-y-5">
        <SwitchRow
          control={form.control}
          name="default_checks"
          label="Default check for every host"
          help="Every proxy host gets an HTTP check of its upstream and every TCP stream host a TCP check. Off: no new checks are added; existing ones stay (pause them on the host)."
        />
        <SwitchRow
          control={form.control}
          name="default_passive"
          label="Traffic check for every proxy host"
          help="Watches the upstream errors in the real traffic of each proxy host."
        />
        <FormField
          label="Keep check results for"
          required
          error={form.formState.errors.results_days?.message ?? serverErrors.results_days}
          help="Days (1 to 90). Hourly summaries are kept 400 days."
        >
          <Input
            type="number"
            inputMode="numeric"
            min={1}
            max={90}
            className="sm:max-w-40"
            {...form.register("results_days", {
              valueAsNumber: true,
              validate: (v) => (Number.isInteger(v) && v >= 1 && v <= 90) || "Enter a number between 1 and 90 days.",
            })}
          />
        </FormField>
      </fieldset>
      <ProblemAlert problem={problem} fields={["results_days"]} />
      {readOnly ? (
        <p className="text-[13px] text-muted">You can see these settings, but changing them needs the uptime:write permission.</p>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" pending={pending} disabled={!form.formState.isDirty}>
            Save uptime settings
          </Button>
          {form.formState.isDirty && (
            <Button
              variant="ghost"
              onClick={() => {
                form.reset();
                setProblem(null);
              }}
              disabled={pending}
            >
              Discard changes
            </Button>
          )}
        </div>
      )}
    </form>
  );
}

/** The values of every instance under All; all of them but ping are the same kind of choice on every instance. */
const fleetFields: SettingField<UptimeSettings>[] = [
  { label: "Default check for every host", text: (s) => onOff(s.default_checks), shared: true },
  { label: "Traffic check for every proxy host", text: (s) => onOff(s.default_passive), shared: true },
  { label: "Keep check results for", text: (s) => `${s.results_days} days`, shared: true },
  { label: "Ping monitors", text: (s) => (s.icmp_available ? "work" : "not available in the container") },
];

const fleetApply: ApplySpec<UptimeSettings> = {
  scope: "uptime:write",
  put: (inst, _target, s) => saveUptimeSettings(toValues(s), inst),
};

/** The settings form of one instance and whether ping works there. */
export function UptimeSettingsBody() {
  const can = useCan();
  const settings = useUptimeSettings();
  return (
    <QueryState query={settings} loading={<Skeleton className="h-40" />}>
      {(s) => (
        <>
          <SettingsForm saved={s} readOnly={!can("uptime:write", "*")} />
          <div className="border-t border-line pt-4">
            <h3 className="mb-2 text-sm font-medium">Ping monitors</h3>
            <IcmpState available={s.icmp_available} />
          </div>
        </>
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
        <FleetSettings op="get-uptime-settings" queryKey={qk.uptimeSettings} what="uptime settings" fields={fleetFields} apply={fleetApply}>
          <UptimeSettingsBody />
        </FleetSettings>
      </CardContent>
    </Card>
  );
}
