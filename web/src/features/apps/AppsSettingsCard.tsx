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
import { listPath, useInstance, useListPath } from "../fleet/instance";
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
              <Link to={listPath(inst, "/apps")} className="text-accent underline-offset-2 hover:underline">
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

/** Apps settings on the Settings page: the container memory guard and the build timeout; hidden while apps are off. */
export function AppsSettingsCard() {
  const can = useCan();
  // The Apps page of the instance these settings belong to (Settings with another instance selected).
  const apps = useListPath()("/apps");
  const system = useAppsSystem();
  const enabled = system.data?.enabled ?? false;
  const settings = useAppsSettings(enabled);
  if (!system.data) return null;
  if (!enabled) {
    return (
      <Card>
        <CardHeader title="Apps" description="Apps are off." />
        <CardContent className="space-y-2 text-sm">
          <p>
            Set <span className="font-mono">NPME_APPS=on</span> (and the four container capabilities) to run Node.js and PHP apps. The{" "}
            <Link to={apps} className="font-medium text-accent hover:underline">
              Apps page
            </Link>{" "}
            shows the exact steps.
          </p>
        </CardContent>
      </Card>
    );
  }
  return (
    <Card>
      <CardHeader title="Apps" description="Apps themselves are on the Apps page. Saved changes are recorded in the audit log." />
      <CardContent>
        <QueryState query={settings} loading={<Skeleton className="h-40" />}>
          {(s) => <SettingsForm saved={s} system={system.data} readOnly={!can("settings:write") || !system.data.available} />}
        </QueryState>
      </CardContent>
    </Card>
  );
}
