import { Link } from "react-router";
import { QueryState } from "../../components/QueryState";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Skeleton } from "../../components/ui/skeleton";
import { useCan } from "../auth/useMe";
import { qk } from "../../api/keys";
import { FfNumber, FfSwitchRow, FleetSaveBar, FleetScope, FleetStale, useFleetAll, useFleetForm } from "../fleet/FleetForm";
import { useListPath } from "../fleet/instance";
import { saveAppsSettings, useAppsSystem, type AppsSettings, type AppsSystem } from "./api";
import { ContainerMemory } from "./AppsCard";

type Values = { guard_enabled: boolean; guard_percent: number; build_timeout_minutes: number };

const toValues = (s: AppsSettings): Values => ({
  guard_enabled: s.guard_enabled,
  guard_percent: s.guard_percent,
  build_timeout_minutes: s.build_timeout_minutes,
});

const intIn = (min: number, max: number, what: string) => (v: number) =>
  Number.isInteger(v) && v >= min && v <= max ? undefined : `Enter a number from ${min} to ${max} ${what}.`;

/** The settings form (of every instance with apps under All). system: the apps state of the one instance (else undefined). */
function SettingsForm({ system }: { system?: AppsSystem }) {
  const can = useCan();
  const listPath = useListPath();
  const unavailable = system !== undefined && !system.available;
  const readOnly = !can("settings:write") || unavailable;
  const form = useFleetForm<AppsSettings, Values>({
    op: "get-apps-settings",
    queryKey: qk.appsSettings,
    what: "Apps settings",
    toValues,
    write: (ref, v) => saveAppsSettings(v, ref),
    validate: { guard_percent: intIn(50, 99, "percent"), build_timeout_minutes: intIn(1, 240, "minutes") },
  });
  return (
    <QueryState query={form.query} loading={<Skeleton className="h-40" />} isEmpty={() => false}>
      {() => (
        <form noValidate onSubmit={(e) => e.preventDefault()} className="space-y-5">
          <FleetScope form={form} />
          <FleetStale form={form} what="configuration" />
          <fieldset disabled={readOnly} className="min-w-0 space-y-5">
            <FfSwitchRow
              field={form.field("guard_enabled")}
              label="Container memory guard"
              help="Stops the app with the most memory when the container comes near its memory limit, so the kernel does not stop npme or nginx. The stopped app stays stopped until you start it."
            />
            <div className="grid gap-5 sm:grid-cols-2">
              <FfNumber field={form.field("guard_percent")} label="Guard acts at (percent of the limit)" required min={50} max={99} unit="%" help="50 to 99." />
              <FfNumber
                field={form.field("build_timeout_minutes")}
                label="Build timeout (minutes)"
                required
                min={1}
                max={240}
                unit="min"
                help="A build command that runs longer fails. 1 to 240."
              />
            </div>
          </fieldset>
          {system && <ContainerMemory c={system.container} />}
          {unavailable ? (
            <p className="text-[13px] text-muted">
              Apps cannot run on this instance, so these settings cannot be changed.{" "}
              <Link to={listPath("/apps")} className="text-accent underline-offset-2 hover:underline">
                Why
              </Link>
            </p>
          ) : (
            <FleetSaveBar
              form={form}
              label="Save apps settings"
              readOnly={readOnly}
              readOnlyText="You can see these settings, but changing them needs the settings:write permission."
              fields={["guard_percent", "build_timeout_minutes"]}
            />
          )}
        </form>
      )}
    </QueryState>
  );
}

/** The apps settings of one instance, or how to turn apps on there; under All the form of every instance with apps. */
function AppsSettingsBody() {
  const all = useFleetAll();
  const apps = useListPath()("/apps");
  const system = useAppsSystem(!all);
  if (all) return <SettingsForm />;
  if (!system.data) return <Skeleton className="h-40" />;
  if (!system.data.enabled) {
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
  return <SettingsForm system={system.data} />;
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
        <AppsSettingsBody />
      </CardContent>
    </Card>
  );
}
