import { TriangleAlert } from "lucide-react";
import { useId, useState } from "react";
import { Controller, useForm } from "react-hook-form";
import type { Problem } from "../../api/client";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Select } from "../../components/ui/select";
import { Skeleton } from "../../components/ui/skeleton";
import { Switch } from "../../components/ui/switch";
import { Textarea } from "../../components/ui/textarea";
import { toast } from "../../components/ui/toast";
import { fieldErrors, toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useCan } from "../auth/useMe";
import { qk } from "../../api/keys";
import { FleetSettings, type ApplySpec, type SettingField } from "../fleet/FleetSettings";
import { useInstance } from "../fleet/instance";
import { listText, onOff } from "../fleet/settingsOverview";
import { saveSecuritySettings, useSecuritySettings, type SecuritySettings, type SecuritySettingsInput } from "./api";

type Values = {
  enabled: boolean;
  event_min_severity: SecuritySettingsInput["event_min_severity"];
  event_dev: boolean;
  /** One pattern per line. */
  exclude: string;
};

const toValues = (s: SecuritySettings): Values => ({
  enabled: s.enabled,
  event_min_severity: s.event_min_severity,
  event_dev: s.event_dev,
  exclude: (s.exclude_packages ?? []).join("\n"),
});

const lines = (text: string) =>
  text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== "");

const severityOptions = [
  { value: "low", label: "Low" },
  { value: "medium", label: "Medium" },
  { value: "high", label: "High" },
  { value: "critical", label: "Critical" },
];

function SwitchRow({ label, help, checked, onChange, disabled }: { label: string; help: string; checked: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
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
      <Switch id={id} checked={checked} onCheckedChange={onChange} disabled={disabled} aria-describedby={`${id}-help`} className="mt-0.5" />
    </div>
  );
}

function SettingsForm({ saved, readOnly }: { saved: SecuritySettings; readOnly: boolean }) {
  const form = useForm<Values>({ defaultValues: toValues(saved) });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [sent, setSent] = useState<string[]>([]);
  const [pending, setPending] = useState(false);
  // The settings have no updated_at; their values are the version.
  const inst = useInstance();
  const guard = useStaleGuard(form, JSON.stringify(toValues(saved)), () => toValues(saved), pending);
  const serverErrors = problem ? fieldErrors(problem) : {};
  const excludeKey = Object.keys(serverErrors).find((k) => k === "exclude_packages" || k.startsWith("exclude_packages."));
  const excludeIndex = excludeKey ? /\.(\d+)$/.exec(excludeKey)?.[1] : undefined;
  const excludeError = excludeKey ? (excludeIndex !== undefined && sent[Number(excludeIndex)] !== undefined ? `${sent[Number(excludeIndex)]}: ${serverErrors[excludeKey]}` : serverErrors[excludeKey]) : undefined;
  const placed = Object.keys(serverErrors).length > 0 && Object.keys(serverErrors).every((k) => k.startsWith("exclude_packages"));
  const alert = problem && placed ? { status: problem.status, code: problem.code, detail: "Fix the patterns marked in red, then save again." } : problem;

  const submit = form.handleSubmit(async (v) => {
    setProblem(null);
    setPending(true);
    const patterns = lines(v.exclude);
    setSent(patterns);
    try {
      await saveSecuritySettings({ enabled: v.enabled, event_min_severity: v.event_min_severity, event_dev: v.event_dev, exclude_packages: patterns }, inst);
      form.reset({ ...v, exclude: patterns.join("\n") });
      toast({ title: "Security settings saved" });
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  });

  return (
    <form noValidate onSubmit={submit} className="space-y-5">
      {saved.stored_invalid && (
        <div role="alert" className="flex gap-3 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-3 text-sm">
          <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
          <div>
            <p className="font-medium">Stored settings were unreadable. Scanning is off.</p>
            <p className="mt-0.5 text-[13px] text-muted">The form shows the defaults. Check them and save.</p>
          </div>
        </div>
      )}
      {guard.stale && <StaleNote what="configuration" onReload={guard.reload} />}
      <fieldset disabled={readOnly} className="min-w-0 space-y-5">
        <Controller
          control={form.control}
          name="enabled"
          render={({ field }) => (
            <SwitchRow
              label="Scan sites and apps for known vulnerabilities"
              help={saved.forced_off ? "Turned off by NPME_SECURITY_SCAN=off" : "Once a day and after each deploy. Only package names and versions are sent to OSV.dev."}
              checked={field.value}
              onChange={field.onChange}
              disabled={saved.forced_off}
            />
          )}
        />
        <FormField label="Notify from severity" help="New findings of this severity or higher create a notification. Choose which channels get it under Notifications.">
          <Controller
            control={form.control}
            name="event_min_severity"
            render={({ field }) => <Select value={field.value} onValueChange={field.onChange} options={severityOptions} className="sm:max-w-48" />}
          />
        </FormField>
        <Controller
          control={form.control}
          name="event_dev"
          render={({ field }) => (
            <SwitchRow
              label="Also notify about development dependencies"
              help="Findings in packages that are only used for building are always listed, but notify only when this is on."
              checked={field.value}
              onChange={field.onChange}
            />
          )}
        />
        <FormField
          label="Never check these packages"
          error={form.formState.errors.exclude?.message ?? excludeError}
          help="For private packages, e.g. @your-company/*. These names are never sent to OSV.dev."
        >
          <Textarea
            mono
            rows={3}
            placeholder="@your-company/*"
            {...form.register("exclude", {
              validate: (v) => {
                const l = lines(v);
                if (l.length > 50) return "Use at most 50 patterns.";
                return l.every((p) => p.length <= 200) || "A pattern has at most 200 characters.";
              },
            })}
          />
        </FormField>
        <p className="text-[13px] text-muted">Only package names and versions are sent to OSV.dev.</p>
      </fieldset>
      <ProblemAlert problem={alert} fields={Object.keys(serverErrors).filter((k) => k.startsWith("exclude_packages"))} />
      {readOnly ? (
        <p className="text-[13px] text-muted">You can see these settings, but changing them needs the settings:write permission.</p>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" pending={pending} disabled={!form.formState.isDirty && !saved.stored_invalid}>
            Save security settings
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

/** The values of every instance under All; every one is the same kind of choice on every instance. */
const fleetFields: SettingField<SecuritySettings>[] = [
  { label: "Scanning", text: (s) => (s.forced_off ? "off (NPME_SECURITY_SCAN=off)" : onOff(s.enabled)), shared: true },
  { label: "Notify from severity", text: (s) => s.event_min_severity, shared: true },
  { label: "Notify about development dependencies", text: (s) => onOff(s.event_dev), shared: true },
  { label: "Never check these packages", text: (s) => listText(s.exclude_packages), shared: true },
];

const fleetApply: ApplySpec<SecuritySettings> = {
  scope: "settings:write",
  put: (inst, _target, s) =>
    saveSecuritySettings({ enabled: s.enabled, event_min_severity: s.event_min_severity, event_dev: s.event_dev, exclude_packages: s.exclude_packages ?? [] }, inst),
};

export function SecuritySettingsBody() {
  const can = useCan();
  const settings = useSecuritySettings();
  return (
    <QueryState query={settings} loading={<Skeleton className="h-56" />}>
      {(s) => <SettingsForm saved={s} readOnly={!can("settings:write", "*")} />}
    </QueryState>
  );
}

/** Security scanning on the Settings page: whether to scan, when to notify and which packages to skip. */
export function SecuritySettingsCard() {
  return (
    <Card>
      <CardHeader
        title="Security scanning"
        description="Checks the packages of your live sites and apps against OSV.dev. Findings are on the Security page. Saved changes are recorded in the audit log."
      />
      <CardContent>
        <FleetSettings op="get-security-settings" queryKey={qk.securitySettings} what="security settings" fields={fleetFields} apply={fleetApply}>
          <SecuritySettingsBody />
        </FleetSettings>
      </CardContent>
    </Card>
  );
}
