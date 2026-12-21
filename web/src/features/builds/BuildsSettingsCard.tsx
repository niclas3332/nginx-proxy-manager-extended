import { QueryState } from "../../components/QueryState";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Skeleton } from "../../components/ui/skeleton";
import { useCan } from "../auth/useMe";
import { qk } from "../../api/keys";
import { FfNumber, FleetSaveBar, FleetScope, FleetStale, useFleetForm } from "../fleet/FleetForm";
import { InstanceNotes } from "../fleet/InstanceNotes";
import { instanceSetText } from "../fleet/notes";
import { saveBuildSettings, type BuildSettings } from "./api";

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

const intIn = (min: number, max: number, unit: string) => (v: number) =>
  Number.isInteger(v) && v >= min && v <= max ? undefined : `Enter a number from ${min} to ${max} ${unit}.`;

/** The build limits form (of every instance under All). */
function BuildsSettingsBody() {
  const can = useCan();
  const readOnly = !can("settings:write");
  const form = useFleetForm<BuildSettings, Values>({
    op: "get-build-settings",
    queryKey: qk.buildsSettings,
    what: "Build settings",
    toValues,
    write: (ref, v) => saveBuildSettings(v, ref),
    validate: {
      timeout_minutes: intIn(1, 180, "minutes"),
      workspace_max_mb: intIn(512, 65536, "MiB"),
      repo_max_mb: intIn(64, 16384, "MiB"),
      cache_max_mb: intIn(0, 65536, "MiB"),
    },
  });
  const noSandbox = form.rows.filter((r) => !r.body.sandbox_available);
  const total = form.scope.total;
  return (
    <QueryState query={form.query} loading={<Skeleton className="h-40" />} isEmpty={() => false}>
      {() => (
        <form noValidate onSubmit={(e) => e.preventDefault()} className="space-y-5">
          <FleetScope form={form} />
          <FleetStale form={form} what="configuration" />
          {noSandbox.length > 0 && (
            <div className="space-y-1.5 rounded-lg border border-line bg-raised/50 px-3.5 py-2.5 text-[13px] text-muted">
              <p className="font-medium text-ink">
                Builds that run install or build commands cannot run on{" "}
                {form.scope.multi ? instanceSetText(noSandbox.map((r) => r.name), total) : "this instance"}.
              </p>
              <InstanceNotes notes={noSandbox.map((r) => ({ name: r.name, text: r.body.reason }))} total={total} single />
            </div>
          )}
          <fieldset disabled={readOnly} className="grid min-w-0 gap-5 sm:grid-cols-2">
            <FfNumber field={form.field("timeout_minutes")} label="Build timeout (minutes)" required min={1} max={180} unit="min" help="A build that runs longer is cancelled. 1 to 180." />
            <FfNumber
              field={form.field("workspace_max_mb")}
              label="Workspace per build (MiB)"
              required
              min={512}
              max={65536}
              unit="MiB"
              help="Disk for the checkout, dependencies and output. 512 to 65536."
            />
            <FfNumber field={form.field("repo_max_mb")} label="Largest repository (MiB)" required min={64} max={16384} unit="MiB" help="A bigger clone is refused. 64 to 16384." />
            <FfNumber
              field={form.field("cache_max_mb")}
              label="Dependency cache per source (MiB)"
              required
              min={0}
              max={65536}
              format={(v) => (v === 0 ? "off" : `${v} MiB`)}
              help="Above this size the cache is emptied after a build. 0 turns the cache off."
            />
          </fieldset>
          <FleetSaveBar
            form={form}
            label="Save build settings"
            readOnly={readOnly}
            readOnlyText="You can see these settings, but changing them needs the settings:write permission."
            fields={["timeout_minutes", "workspace_max_mb", "repo_max_mb", "cache_max_mb"]}
          />
        </form>
      )}
    </QueryState>
  );
}

/** Build limits for Git deploys on the Settings page. */
export function BuildsSettingsCard() {
  const can = useCan();
  const allowed = can("sites:read", "site", "*") || can("apps:read", "app", "*");
  if (!allowed) return null;
  return (
    <Card>
      <CardHeader
        title="Git builds"
        description="Limits for builds of sites and apps that are connected to a Git repository. Saved changes are recorded in the audit log."
      />
      <CardContent>
        <BuildsSettingsBody />
      </CardContent>
    </Card>
  );
}
