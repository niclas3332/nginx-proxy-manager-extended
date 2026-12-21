import { QueryState } from "../../components/QueryState";
import { Skeleton } from "../../components/ui/skeleton";
import { qk } from "../../api/keys";
import { formatBytes, formatDateTime } from "../../lib/format";
import { useCan } from "../auth/useMe";
import { FfCheckbox, FfNumber, FfSelect, FfText, FleetSaveBar, FleetScope, FleetStale, useFleetForm } from "../fleet/FleetForm";
import { saveBackupSettings, type BackupSettingsOutput } from "./api";

type Schedule = "off" | "daily" | "weekly";

type Values = { schedule: Schedule; time: string; weekday: string; keep: number; include_analytics: boolean; include_apps: boolean };

const toValues = (s: BackupSettingsOutput): Values => ({
  schedule: s.settings.schedule as Schedule,
  time: s.settings.time,
  weekday: String(s.settings.weekday),
  keep: s.settings.keep,
  include_analytics: s.settings.include_analytics,
  include_apps: s.settings.include_apps,
});

const schedules = [
  { value: "off", label: "Off" },
  { value: "daily", label: "Daily" },
  { value: "weekly", label: "Weekly" },
];
const weekdays = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"].map((label, i) => ({ value: String(i), label }));

/** Zero time of Go ("0001-01-01…") means "never". */
const real = (iso: string) => (iso && !iso.startsWith("0001") ? formatDateTime(iso) : null);

/** The state of the last backup, upload and restore of one instance. */
function StateList({ saved }: { saved: BackupSettingsOutput }) {
  const st = saved.state;
  const lr = saved.last_restore;
  const nextRun = saved.settings.schedule !== "off" ? real(saved.next_run_at) : null;
  return (
    <dl className="grid gap-x-6 gap-y-1 text-[13px] sm:grid-cols-[auto_1fr]">
      <dt className="text-muted">Next backup</dt>
      <dd>{nextRun ?? "none scheduled"}</dd>
      <dt className="text-muted">Last successful backup</dt>
      <dd>{real(st.last_success_at) ? `${real(st.last_success_at)} (${formatBytes(st.last_size_bytes)})` : "none yet"}</dd>
      {st.last_error && (
        <>
          <dt className="text-muted">Last error</dt>
          <dd className="break-words text-danger">{st.last_error}</dd>
        </>
      )}
      {saved.settings.remote.type !== "off" && (
        <>
          <dt className="text-muted">Last upload</dt>
          <dd className="break-words">
            {real(st.last_upload_at) ?? "none yet"}
            {st.last_upload_error && <span className="text-danger"> (last attempt failed: {st.last_upload_error})</span>}
          </dd>
        </>
      )}
      {lr && (
        <>
          <dt className="text-muted">Last restore</dt>
          <dd className="break-words">
            {formatDateTime(lr.at)}: {lr.status === "ok" ? "restored" : lr.status === "partial" ? "configuration restored, analytics not" : "failed"}
            {lr.error && <span className="text-danger"> ({lr.error})</span>}
          </dd>
        </>
      )}
    </dl>
  );
}

/**
 * Schedule, retention and what scheduled backups include (of every instance under All, one form); on one instance
 * also the state of its last backup and restore. The remote copy is not part of it (RemoteCard, per instance).
 */
export function BackupSettingsForm() {
  const can = useCan();
  const readOnly = !can("settings:write", "*");
  const form = useFleetForm<BackupSettingsOutput, Values>({
    op: "get-backup-settings",
    queryKey: qk.backupSettings,
    what: "Backup settings",
    toValues,
    validate: {
      time: (v) => (v === "" ? "Enter a time." : undefined),
      keep: (v) => (Number.isInteger(v) && v >= 1 && v <= 365 ? undefined : "Enter a number from 1 to 365."),
    },
    write: (ref, v) =>
      saveBackupSettings(
        { schedule: v.schedule, time: v.time, weekday: Number(v.weekday), keep: v.keep, include_analytics: v.include_analytics, include_apps: v.include_apps },
        ref,
      ),
  });
  const allOff = !form.some("schedule", (s) => s !== "off");
  const appsOff = form.rows.filter((r) => !r.body.apps_mode).map((r) => r.name);
  const one = !form.scope.multi && form.rows.length === 1 ? form.rows[0] : undefined;
  return (
    <QueryState query={form.query} loading={<Skeleton className="h-40" />} isEmpty={() => false}>
      {() => (
        <form noValidate onSubmit={(e) => e.preventDefault()} className="space-y-5">
          <FleetScope form={form} />
          <FleetStale form={form} what="configuration" />
          <fieldset disabled={readOnly} className="min-w-0 space-y-5">
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <FfSelect field={form.field("schedule")} label="Schedule" options={schedules} format={(v) => schedules.find((s) => s.value === v)?.label ?? v} />
              {!allOff && <FfText field={form.field("time")} label="Time" type="time" help="In the server's time zone." />}
              {form.some("schedule", (s) => s === "weekly") && (
                <FfSelect field={form.field("weekday")} label="Weekday" options={weekdays} format={(v) => weekdays[Number(v)]?.label ?? v} />
              )}
              <FfNumber field={form.field("keep")} label="Keep" min={1} max={365} help="Scheduled backups to keep (1–365)." />
            </div>
            <FfCheckbox field={form.field("include_analytics")} label="Scheduled backups include the analytics database (can be large)" />
            <FfCheckbox
              field={form.field("include_apps")}
              label={
                <>
                  Scheduled backups include the app files (active and previous version, data folder; can be large)
                  {appsOff.length > 0 && (
                    <span className="block text-[13px] text-muted">
                      {form.scope.multi
                        ? `Apps mode is off on ${appsOff.join(", ")}, so there are no app files to include there.`
                        : "Apps mode is off, so there are no app files to include."}
                    </span>
                  )}
                </>
              }
            />
          </fieldset>
          {one && <StateList saved={one.body} />}
          <FleetSaveBar
            form={form}
            label="Save backup settings"
            readOnly={readOnly}
            readOnlyText="You can see these settings, but changing them needs the settings:write permission."
            fields={["time", "keep"]}
          />
        </form>
      )}
    </QueryState>
  );
}
