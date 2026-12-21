import { useId, useState } from "react";
import { Controller, useForm } from "react-hook-form";
import { Link } from "react-router";
import type { Problem } from "../../api/client";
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
import { FleetSettings, useFleetAll, type ApplySpec, type SettingField } from "../fleet/FleetSettings";
import { useInstance, useListPath } from "../fleet/instance";
import { onOff } from "../fleet/settingsOverview";
import { saveAppsSettings, useAppsSettings, useAppsSystem, type AppsSettings, type AppsSystem } from "./api";
import { ContainerMemory } from "./AppsCard";

type Values = { guard_enabled: boolean; guard_percent: number; build_timeout_minutes: number };

const toValues = (s: AppsSettings): Values => ({
  guard_enabled: s.guard_enabled,
  guard_percent: s.guard_percent,
  build_timeout_minutes: s.build_timeout_minutes,
});

const intRule = (min: number, max: number, what: string) => ({
  valueAsNumber: true as const,
  validate: (v: number) => (Number.isInteger(v) && v >= min && v <= max) || `Enter a number from ${min} to ${max} ${what}.`,
});

function SettingsForm({ saved, system, readOnly }: { saved: AppsSettings; system: AppsSystem; readOnly: boolean }) {
  const id = useId();
  const form = useForm<Values>({ defaultValues: toValues(saved) });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  // The settings have no updated_at; their values are the version.
  const inst = useInstance();
  const listPath = useListPath();
  const guard = useStaleGuard(form, JSON.stringify(toValues(saved)), () => toValues(saved), pending);
  const serverErrors = problem ? fieldErrors(problem) : {};
  const errors = form.formState.errors;

  const submit = form.handleSubmit(async (v) => {
    setProblem(null);
    setPending(true);
    try {
      await saveAppsSettings(v, inst);
      form.reset(v);
      toast({ title: "Apps settings saved" });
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
        <div className="flex items-start justify-between gap-4">
          <div className="min-w-0">
            <label htmlFor={id} className="text-sm font-medium">
              Container memory guard
            </label>
            <p id={`${id}-help`} className="mt-0.5 text-[13px] text-muted">
              Stops the app with the most memory when the container comes near its memory limit, so the kernel does not stop npme or nginx. The stopped
              app stays stopped until you start it.
            </p>
          </div>
          <Controller
            control={form.control}
            name="guard_enabled"
            render={({ field }) => <Switch id={id} checked={field.value} onCheckedChange={field.onChange} aria-describedby={`${id}-help`} className="mt-0.5" />}
          />
        </div>
        <div className="grid gap-5 sm:grid-cols-2">
          <FormField
            label="Guard acts at (percent of the limit)"
            required
            error={errors.guard_percent?.message ?? serverErrors.guard_percent}
            help="50 to 99."
          >
            <Input type="number" inputMode="numeric" min={50} max={99} className="sm:max-w-40" {...form.register("guard_percent", intRule(50, 99, "percent"))} />
          </FormField>
          <FormField
            label="Build timeout (minutes)"
            required
            error={errors.build_timeout_minutes?.message ?? serverErrors.build_timeout_minutes}
            help="A build command that runs longer fails. 1 to 240."
          >
            <Input type="number" inputMode="numeric" min={1} max={240} className="sm:max-w-40" {...form.register("build_timeout_minutes", intRule(1, 240, "minutes"))} />
          </FormField>
        </div>
      </fieldset>
      <ContainerMemory c={system.container} />
      <ProblemAlert problem={problem} fields={["guard_percent", "build_timeout_minutes"]} />
      {readOnly ? (
        <p className="text-[13px] text-muted">
          {system.available ? (
            "You can see these settings, but changing them needs the settings:write permission."
          ) : (
            <>
              Apps cannot run on this instance, so these settings cannot be changed.{" "}
              <Link to={listPath("/apps")} className="text-accent underline-offset-2 hover:underline">
                Why
              </Link>
            </>
          )}
        </p>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" pending={pending} disabled={!form.formState.isDirty}>
            Save apps settings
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

/** The values of every instance under All (an instance with apps off answers apps_disabled). */
const fleetFields: SettingField<AppsSettings>[] = [
  { label: "Container memory guard", text: (s) => onOff(s.guard_enabled), shared: true },
  { label: "Guard acts at", text: (s) => `${s.guard_percent} % of the limit`, shared: true },
  { label: "Build timeout", text: (s) => `${s.build_timeout_minutes} minutes`, shared: true },
];

const fleetApply: ApplySpec<AppsSettings> = {
  scope: "settings:write",
  put: (inst, _target, s) => saveAppsSettings(toValues(s), inst),
};

/** The apps settings of one instance, or how to turn apps on there. */
function AppsSettingsBody() {
  const can = useCan();
  const apps = useListPath()("/apps");
  const system = useAppsSystem();
  const enabled = system.data?.enabled ?? false;
  const settings = useAppsSettings(enabled);
  if (!system.data) return <Skeleton className="h-40" />;
  if (!enabled) {
    return (
      <div className="space-y-2 text-sm">
        <p>Apps are off.</p>
        <p>
          Set <span className="font-mono">NPME_APPS=on</span> (and the four container capabilities) to run Node.js and PHP apps. The{" "}
          <Link to={apps} className="font-medium text-accent hover:underline">
            Apps page
          </Link>{" "}
          shows the exact steps.
        </p>
      </div>
    );
  }
  return (
    <QueryState query={settings} loading={<Skeleton className="h-40" />}>
      {(s) => <SettingsForm saved={s} system={system.data} readOnly={!can("settings:write") || !system.data.available} />}
    </QueryState>
  );
}

/** Apps settings on the Settings page: the container memory guard and the build timeout; under All every instance. */
export function AppsSettingsCard() {
  const all = useFleetAll();
  const system = useAppsSystem(!all);
  // One instance: hidden until its state is known; the body says when apps are off.
  if (!all && !system.data) return null;
  return (
    <Card>
      <CardHeader title="Apps" description="Apps themselves are on the Apps page. Saved changes are recorded in the audit log." />
      <CardContent>
        <FleetSettings op="get-apps-settings" queryKey={qk.appsSettings} what="apps settings" fields={fleetFields} apply={fleetApply}>
          <AppsSettingsBody />
        </FleetSettings>
      </CardContent>
    </Card>
  );
}
