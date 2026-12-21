import { TriangleAlert } from "lucide-react";
import { QueryState } from "../../components/QueryState";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Skeleton } from "../../components/ui/skeleton";
import { useCan } from "../auth/useMe";
import { qk } from "../../api/keys";
import { FfSelect, FfSwitch, FfSwitchRow, FfTextarea, FieldNote, FleetSaveBar, FleetScope, FleetStale, useFleetForm } from "../fleet/FleetForm";
import { instanceSetText } from "../fleet/notes";
import { saveSecuritySettings, type SecuritySettings, type SecuritySettingsInput } from "./api";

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

/** The settings form (of every instance under All). */
export function SecuritySettingsBody() {
  const can = useCan();
  const readOnly = !can("settings:write", "*");
  const form = useFleetForm<SecuritySettings, Values>({
    op: "get-security-settings",
    queryKey: qk.securitySettings,
    what: "Security settings",
    toValues,
    write: (ref, v) =>
      saveSecuritySettings({ enabled: v.enabled, event_min_severity: v.event_min_severity, event_dev: v.event_dev, exclude_packages: lines(v.exclude) }, ref),
    validate: {
      exclude: (v) => {
        const l = lines(v);
        if (l.length > 50) return "Use at most 50 patterns.";
        return l.every((p) => p.length <= 200) ? undefined : "A pattern has at most 200 characters.";
      },
    },
  });
  const invalid = form.rows.filter((r) => r.body.stored_invalid);
  const forced = form.rows.filter((r) => r.body.forced_off);
  const allForced = form.rows.length > 0 && forced.length === form.rows.length;
  const enabled = form.field("enabled");
  // The server names a bad pattern by its index (exclude_packages.3).
  const excludeError = Object.entries(form.serverErrors).find(([k]) => k === "exclude_packages" || k.startsWith("exclude_packages."))?.[1];
  const exclude = form.field("exclude");
  return (
    <QueryState query={form.query} loading={<Skeleton className="h-56" />} isEmpty={() => false}>
      {() => (
        <form noValidate onSubmit={(e) => e.preventDefault()} className="space-y-5">
          <FleetScope form={form} />
          {invalid.length > 0 && (
            <div role="alert" className="flex gap-3 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-3 text-sm">
              <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
              <div>
                <p className="font-medium">Stored settings were unreadable{form.scope.multi ? ` on ${instanceSetText(invalid.map((r) => r.name), form.scope.total)}` : ""}. Scanning is off.</p>
                <p className="mt-0.5 text-[13px] text-muted">The form shows the defaults. Check them and save.</p>
              </div>
            </div>
          )}
          <FleetStale form={form} what="configuration" />
          <fieldset disabled={readOnly} className="min-w-0 space-y-5">
            <div>
              <div className="flex items-start justify-between gap-4">
                <div className="min-w-0">
                  <label htmlFor="security-enabled" className="text-sm font-medium">
                    Scan sites and apps for known vulnerabilities
                  </label>
                  <p className="mt-0.5 text-[13px] text-muted">
                    {allForced ? "Turned off by NPME_SECURITY_SCAN=off" : "Once a day and after each deploy. Only package names and versions are sent to OSV.dev."}
                    {!allForced && forced.length > 0 && ` Turned off by NPME_SECURITY_SCAN=off on ${instanceSetText(forced.map((r) => r.name), form.scope.total)}.`}
                  </p>
                </div>
                <FfSwitch field={enabled} label="Scan sites and apps" id="security-enabled" disabled={allForced} className="mt-0.5" />
              </div>
              <FieldNote field={enabled} />
            </div>
            <FfSelect
              field={form.field("event_min_severity")}
              label="Notify from severity"
              help="New findings of this severity or higher create a notification. Choose which channels get it under Notifications."
              options={severityOptions}
              selectClassName="sm:max-w-48"
            />
            <FfSwitchRow
              field={form.field("event_dev")}
              label="Also notify about development dependencies"
              help="Findings in packages that are only used for building are always listed, but notify only when this is on."
            />
            <FfTextarea
              field={{ ...exclude, error: exclude.error ?? excludeError }}
              label="Never check these packages"
              mono
              rows={3}
              placeholder="@your-company/*"
              help="For private packages, e.g. @your-company/*. These names are never sent to OSV.dev."
            />
            <p className="text-[13px] text-muted">Only package names and versions are sent to OSV.dev.</p>
          </fieldset>
          <FleetSaveBar
            form={form}
            label="Save security settings"
            readOnly={readOnly}
            readOnlyText="You can see these settings, but changing them needs the settings:write permission."
            fields={Object.keys(form.serverErrors).filter((k) => k.startsWith("exclude_packages"))}
            canSaveClean={invalid.length > 0}
          />
        </form>
      )}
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
        <SecuritySettingsBody />
      </CardContent>
    </Card>
  );
}
