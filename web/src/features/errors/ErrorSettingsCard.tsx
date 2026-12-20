import { TriangleAlert } from "lucide-react";
import { useId, useState } from "react";
import { Controller, useForm } from "react-hook-form";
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
import { useInstance } from "../fleet/instance";
import { saveErrorSettings, useErrorSettings } from "./api";
import type { ErrorSettings, ErrorSettingsInput } from "./model";

const toValues = (s: ErrorSettings): ErrorSettingsInput => ({
  spike_detection: s.spike_detection,
  min_errors: s.min_errors,
  min_rate_percent: s.min_rate_percent,
  factor: s.factor,
  window_minutes: s.window_minutes,
});

const fields = ["min_errors", "min_rate_percent", "factor", "window_minutes"];

function intIn(min: number, max: number, what: string) {
  return (v: number) => (Number.isInteger(v) && v >= min && v <= max) || `Enter a whole number from ${min} to ${max}${what}.`;
}

function SettingsForm({ saved, readOnly }: { saved: ErrorSettings; readOnly: boolean }) {
  const form = useForm<ErrorSettingsInput>({ defaultValues: toValues(saved) });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  // The settings have no updated_at; their values are the version.
  const inst = useInstance();
  const guard = useStaleGuard(form, JSON.stringify(toValues(saved)), () => toValues(saved), pending);
  const serverErrors = problem ? fieldErrors(problem) : {};
  const errors = form.formState.errors;
  const switchId = useId();

  const submit = form.handleSubmit(async (v) => {
    setProblem(null);
    setPending(true);
    try {
      await saveErrorSettings(v, inst);
      form.reset(v);
      toast({ title: "Error settings saved" });
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  });

  const num = { valueAsNumber: true } as const;
  return (
    <form noValidate onSubmit={submit} className="space-y-5">
      {saved.stored_invalid && (
        <div role="alert" className="flex gap-3 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-3 text-sm">
          <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
          <div>
            <p className="font-medium">Stored settings were unreadable. The defaults are used until you save.</p>
            <p className="mt-0.5 text-[13px] text-muted">The form shows the defaults. Check them and save.</p>
          </div>
        </div>
      )}
      {guard.stale && <StaleNote what="configuration" onReload={guard.reload} />}
      <fieldset disabled={readOnly} className="min-w-0 space-y-5">
        <div className="flex items-start justify-between gap-4">
          <div className="min-w-0">
            <label htmlFor={switchId} className="text-sm font-medium">
              Spike detection
            </label>
            <p id={`${switchId}-help`} className="mt-0.5 text-[13px] text-muted">
              A spike opens when the error rate of a host in the window is at least the factor times its usual rate and above both minimums.
            </p>
          </div>
          <Controller
            control={form.control}
            name="spike_detection"
            render={({ field }) => (
              <Switch id={switchId} checked={field.value} onCheckedChange={field.onChange} aria-describedby={`${switchId}-help`} className="mt-0.5" />
            )}
          />
        </div>
        <div className="grid gap-5 sm:grid-cols-2">
          <FormField label="Minimum errors" required error={errors.min_errors?.message ?? serverErrors.min_errors} help="5xx responses in the window (1 to 100,000).">
            <Input type="number" inputMode="numeric" min={1} max={100000} className="sm:max-w-40" {...form.register("min_errors", { ...num, validate: intIn(1, 100000, "") })} />
          </FormField>
          <FormField
            label="Minimum error rate (%)"
            required
            error={errors.min_rate_percent?.message ?? serverErrors.min_rate_percent}
            help="Share of the requests in the window (1 to 100)."
          >
            <Input type="number" inputMode="numeric" min={1} max={100} className="sm:max-w-40" {...form.register("min_rate_percent", { ...num, validate: intIn(1, 100, " %") })} />
          </FormField>
          <FormField label="Factor" required error={errors.factor?.message ?? serverErrors.factor} help="Times the usual rate of the last 24 hours (1.5 to 100).">
            <Input
              type="number"
              inputMode="decimal"
              step="0.1"
              min={1.5}
              max={100}
              className="sm:max-w-40"
              {...form.register("factor", { ...num, validate: (v) => (Number.isFinite(v) && v >= 1.5 && v <= 100) || "Enter a number from 1.5 to 100." })}
            />
          </FormField>
          <FormField label="Window" required error={errors.window_minutes?.message ?? serverErrors.window_minutes} help="Minutes (1 to 60).">
            <Input type="number" inputMode="numeric" min={1} max={60} className="sm:max-w-40" {...form.register("window_minutes", { ...num, validate: intIn(1, 60, " minutes") })} />
          </FormField>
        </div>
      </fieldset>
      <ProblemAlert problem={problem} fields={fields} />
      {readOnly ? (
        <p className="text-[13px] text-muted">You can see these settings, but changing them needs the settings:write permission.</p>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" pending={pending} disabled={!form.formState.isDirty && !saved.stored_invalid}>
            Save error settings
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

/** Error reporting on the Settings page: when a jump of a host's error rate opens an incident. */
export function ErrorSettingsCard() {
  const can = useCan();
  const settings = useErrorSettings();
  return (
    <Card>
      <CardHeader
        title="Error reporting"
        description="Errors and spike incidents are on the Errors page. Notification rules can tell you when a spike starts or ends. Saved changes are recorded in the audit log."
      />
      <CardContent>
        <QueryState query={settings} loading={<Skeleton className="h-48" />}>
          {(s) => <SettingsForm saved={s} readOnly={!can("settings:write", "*")} />}
        </QueryState>
      </CardContent>
    </Card>
  );
}
