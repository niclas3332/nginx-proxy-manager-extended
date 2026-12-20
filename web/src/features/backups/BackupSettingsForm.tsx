import { useState } from "react";
import { Controller, useForm, useWatch } from "react-hook-form";
import type { Problem } from "../../api/client";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Input } from "../../components/ui/input";
import { Select } from "../../components/ui/select";
import { toast } from "../../components/ui/toast";
import { formatBytes, formatDateTime } from "../../lib/format";
import { fieldErrors, toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useInstance } from "../fleet/instance";
import { saveBackupSettings, type BackupSettingsOutput } from "./api";

type Values = { schedule: string; time: string; weekday: string; keep: string; include_analytics: boolean; include_apps: boolean };

const toValues = (s: BackupSettingsOutput["settings"]): Values => ({
  schedule: s.schedule,
  time: s.time,
  weekday: String(s.weekday),
  keep: String(s.keep),
  include_analytics: s.include_analytics,
  include_apps: s.include_apps,
});

const schedules = [
  { value: "off", label: "Off" },
  { value: "daily", label: "Daily" },
  { value: "weekly", label: "Weekly" },
];
const weekdays = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"].map((label, i) => ({ value: String(i), label }));

/** Zero time of Go ("0001-01-01…") means "never". */
const real = (iso: string) => (iso && !iso.startsWith("0001") ? formatDateTime(iso) : null);

/** Schedule, retention and what scheduled backups include; plus the state of the last backup and restore. */
export function BackupSettingsForm({ saved }: { saved: BackupSettingsOutput }) {
  const inst = useInstance();
  const form = useForm<Values>({ defaultValues: toValues(saved.settings) });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  const guard = useStaleGuard(form, JSON.stringify(toValues(saved.settings)), () => toValues(saved.settings), pending);
  const errors = problem ? fieldErrors(problem) : {};
  const schedule = useWatch({ control: form.control, name: "schedule" });

  const submit = form.handleSubmit(async (v) => {
    setProblem(null);
    setPending(true);
    try {
      await saveBackupSettings({
        schedule: v.schedule,
        time: v.time,
        weekday: Number(v.weekday),
        keep: Number(v.keep),
        include_analytics: v.include_analytics,
        include_apps: v.include_apps,
      }, inst);
      form.reset(v);
      toast({ title: "Backup settings saved" });
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  });

  const st = saved.state;
  const lr = saved.last_restore;
  const nextRun = schedule !== "off" || saved.settings.schedule !== "off" ? real(saved.next_run_at) : null;
  return (
    <form noValidate onSubmit={submit} className="space-y-5">
      {guard.stale && <StaleNote what="configuration" onReload={guard.reload} />}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <FormField label="Schedule">
          <Controller control={form.control} name="schedule" render={({ field }) => <Select value={field.value} onValueChange={field.onChange} options={schedules} />} />
        </FormField>
        <FormField label="Time" help="In the server's time zone." error={errors["settings.time"] ?? errors.time}>
          <Input type="time" disabled={schedule === "off"} {...form.register("time", { required: "Enter a time." })} />
        </FormField>
        {schedule === "weekly" && (
          <FormField label="Weekday">
            <Controller control={form.control} name="weekday" render={({ field }) => <Select value={field.value} onValueChange={field.onChange} options={weekdays} />} />
          </FormField>
        )}
        <FormField label="Keep" help="Scheduled backups to keep (1–365)." error={errors["settings.keep"] ?? errors.keep ?? form.formState.errors.keep?.message}>
          <Input
            type="number"
            min={1}
            max={365}
            {...form.register("keep", { validate: (v) => (Number.isInteger(Number(v)) && Number(v) >= 1 && Number(v) <= 365) || "Enter a number from 1 to 365." })}
          />
        </FormField>
      </div>
      <Controller
        control={form.control}
        name="include_analytics"
        render={({ field }) => (
          <div className="flex items-center gap-2">
            <Checkbox id="sched-analytics" checked={field.value} onCheckedChange={(c) => field.onChange(c === true)} />
            <label htmlFor="sched-analytics" className="text-sm">
              Scheduled backups include the analytics database (can be large)
            </label>
          </div>
        )}
      />
      <Controller
        control={form.control}
        name="include_apps"
        render={({ field }) => (
          <div className="flex items-start gap-2">
            <Checkbox id="sched-apps" className="mt-0.5" checked={field.value} onCheckedChange={(c) => field.onChange(c === true)} />
            <label htmlFor="sched-apps" className="text-sm">
              Scheduled backups include the app files (active and previous version, data folder; can be large)
              {!saved.apps_mode && <span className="block text-[13px] text-muted">Apps mode is off, so there are no app files to include.</span>}
            </label>
          </div>
        )}
      />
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
      <ProblemAlert problem={problem} fields={["settings.time", "time", "settings.keep", "keep"]} />
      <div className="flex flex-wrap items-center gap-2">
        <Button type="submit" pending={pending} disabled={!form.formState.isDirty}>
          Save backup settings
        </Button>
        {form.formState.isDirty && (
          <Button
            variant="ghost"
            disabled={pending}
            onClick={() => {
              form.reset();
              setProblem(null);
            }}
          >
            Discard changes
          </Button>
        )}
      </div>
    </form>
  );
}
