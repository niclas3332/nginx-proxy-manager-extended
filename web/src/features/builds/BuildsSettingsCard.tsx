import { useId, useState } from "react";
import { useForm } from "react-hook-form";
import type { Problem } from "../../api/client";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { Skeleton } from "../../components/ui/skeleton";
import { toast } from "../../components/ui/toast";
import { fieldErrors, toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useCan } from "../auth/useMe";
import { qk } from "../../api/keys";
import { FleetSettings, type ApplySpec, type SettingField } from "../fleet/FleetSettings";
import { useInstance } from "../fleet/instance";
import {
  saveBuildSettings,
  useBuildSettings,
  type BuildSettings,
} from "./api";

type Values = {
  cache_max_mb: number;
  repo_max_mb: number;
  timeout_minutes: number;
  workspace_max_mb: number;
};

const toValues = (s: BuildSettings): Values => ({
  cache_max_mb: s.cache_max_mb,
  repo_max_mb: s.repo_max_mb,
  timeout_minutes: s.timeout_minutes,
  workspace_max_mb: s.workspace_max_mb,
});

const intRule = (min: number, max: number, unit: string) => ({
  valueAsNumber: true as const,
  validate: (v: number | string | undefined) =>
    (typeof v === "number" && Number.isInteger(v) && v >= min && v <= max) ||
    `Enter a number from ${min} to ${max} ${unit}.`,
});

function SettingsForm({
  saved,
  readOnly,
}: {
  saved: BuildSettings;
  readOnly: boolean;
}) {
  const id = useId();
  const form = useForm<Values>({ defaultValues: toValues(saved) });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  const inst = useInstance();
  const guard = useStaleGuard(
    form,
    JSON.stringify(toValues(saved)),
    () => toValues(saved),
    pending,
  );
  const server = problem ? fieldErrors(problem) : {};
  const errors = form.formState.errors;
  const submit = form.handleSubmit(async (v) => {
    setProblem(null);
    setPending(true);
    try {
      await saveBuildSettings(v, inst);
      form.reset(v);
      toast({ title: "Build settings saved" });
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  });
  const num = (
    name: keyof Values,
    label: string,
    help: string,
    min: number,
    max: number,
    unit: string,
  ) => (
    <FormField
      label={label}
      required
      error={errors[name]?.message ?? server[name]}
      help={help}
    >
      <Input
        id={`${id}-${name}`}
        type="number"
        inputMode="numeric"
        min={min}
        max={max}
        className="sm:max-w-40"
        {...form.register(name, intRule(min, max, unit))}
      />
    </FormField>
  );
  return (
    <form noValidate onSubmit={submit} className="space-y-5">
      {guard.stale && (
        <StaleNote what="configuration" onReload={guard.reload} />
      )}
      {!saved.sandbox_available && (
        <p className="rounded-lg border border-line bg-raised/50 px-3.5 py-2.5 text-[13px] text-muted">
          Builds that run install or build commands cannot run on this instance.{" "}
          {saved.reason}
        </p>
      )}
      <fieldset
        disabled={readOnly}
        className="grid min-w-0 gap-5 sm:grid-cols-2"
      >
        {num(
          "timeout_minutes",
          "Build timeout (minutes)",
          "A build that runs longer is cancelled. 1 to 180.",
          1,
          180,
          "minutes",
        )}
        {num(
          "workspace_max_mb",
          "Workspace per build (MiB)",
          "Disk for the checkout, dependencies and output. 512 to 65536.",
          512,
          65536,
          "MiB",
        )}
        {num(
          "repo_max_mb",
          "Largest repository (MiB)",
          "A bigger clone is refused. 64 to 16384.",
          64,
          16384,
          "MiB",
        )}
        {num(
          "cache_max_mb",
          "Dependency cache per source (MiB)",
          "Above this size the cache is emptied after a build. 0 turns the cache off.",
          0,
          65536,
          "MiB",
        )}
      </fieldset>
      <ProblemAlert
        problem={problem}
        fields={[
          "timeout_minutes",
          "workspace_max_mb",
          "repo_max_mb",
          "cache_max_mb",
        ]}
      />
      {readOnly ? (
        <p className="text-[13px] text-muted">
          You can see these settings, but changing them needs the settings:write
          permission.
        </p>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="submit"
            pending={pending}
            disabled={!form.formState.isDirty}
          >
            Save build settings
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

/** The values of every instance under All; the limits are the same kind of choice on every instance. */
const fleetFields: SettingField<BuildSettings>[] = [
  { label: "Build timeout", text: (s) => `${s.timeout_minutes} minutes`, shared: true },
  { label: "Workspace per build", text: (s) => `${s.workspace_max_mb} MiB`, shared: true },
  { label: "Largest repository", text: (s) => `${s.repo_max_mb} MiB`, shared: true },
  { label: "Dependency cache per source", text: (s) => (s.cache_max_mb === 0 ? "off" : `${s.cache_max_mb} MiB`), shared: true },
  { label: "Install and build commands", text: (s) => (s.sandbox_available ? "can run" : `cannot run${s.reason ? `: ${s.reason}` : ""}`) },
];

const fleetApply: ApplySpec<BuildSettings> = {
  scope: "settings:write",
  put: (inst, _target, s) => saveBuildSettings(toValues(s), inst),
};

function BuildsSettingsBody() {
  const can = useCan();
  const settings = useBuildSettings();
  return (
    <QueryState query={settings} loading={<Skeleton className="h-40" />}>
      {(s) => <SettingsForm saved={s} readOnly={!can("settings:write")} />}
    </QueryState>
  );
}

/** Build limits for Git deploys on the Settings page. */
export function BuildsSettingsCard() {
  const can = useCan();
  const allowed =
    can("sites:read", "site", "*") || can("apps:read", "app", "*");
  if (!allowed) return null;
  return (
    <Card>
      <CardHeader
        title="Git builds"
        description="Limits for builds of sites and apps that are connected to a Git repository. Saved changes are recorded in the audit log."
      />
      <CardContent>
        <FleetSettings op="get-build-settings" queryKey={qk.buildsSettings} what="build settings" fields={fleetFields} apply={fleetApply}>
          <BuildsSettingsBody />
        </FleetSettings>
      </CardContent>
    </Card>
  );
}
