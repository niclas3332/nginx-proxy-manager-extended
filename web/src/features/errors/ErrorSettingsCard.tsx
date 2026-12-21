import { TriangleAlert } from "lucide-react";
import { QueryState } from "../../components/QueryState";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Skeleton } from "../../components/ui/skeleton";
import { useCan } from "../auth/useMe";
import { qk } from "../../api/keys";
import { FfNumber, FfSwitchRow, FleetSaveBar, FleetScope, FleetStale, useFleetForm } from "../fleet/FleetForm";
import { InstanceNotes } from "../fleet/InstanceNotes";
import { instanceSetText } from "../fleet/notes";
import { saveErrorSettings } from "./api";
import type { ErrorSettings, ErrorSettingsInput } from "./model";

type Broken = NonNullable<ErrorSettingsInput["broken"]>;

/** The form values: the broken endpoint fields flat, named like the API's field errors ("broken.min_failures"). */
type Values = Omit<ErrorSettingsInput, "broken"> & {
  "broken.enabled": boolean;
  "broken.include_5xx": boolean;
  "broken.min_failures": number;
  "broken.min_visitors": number;
  "broken.min_success": number;
  "broken.window_days": number;
};

/** The server's defaults of broken endpoint detection (used when an older server sends none). */
const DEFAULT_BROKEN: Broken = { enabled: true, include_5xx: true, min_failures: 5, min_visitors: 3, min_success: 20, window_days: 7 };

const toValues = (s: ErrorSettings): Values => {
  const b = { ...DEFAULT_BROKEN, ...s.broken };
  return {
    spike_detection: s.spike_detection,
    min_errors: s.min_errors,
    min_rate_percent: s.min_rate_percent,
    factor: s.factor,
    window_minutes: s.window_minutes,
    "broken.enabled": b.enabled,
    "broken.include_5xx": b.include_5xx,
    "broken.min_failures": b.min_failures,
    "broken.min_visitors": b.min_visitors,
    "broken.min_success": b.min_success,
    "broken.window_days": b.window_days,
  };
};

const toInput = (v: Values): ErrorSettingsInput => ({
  spike_detection: v.spike_detection,
  min_errors: v.min_errors,
  min_rate_percent: v.min_rate_percent,
  factor: v.factor,
  window_minutes: v.window_minutes,
  broken: {
    enabled: v["broken.enabled"],
    include_5xx: v["broken.include_5xx"],
    min_failures: v["broken.min_failures"],
    min_visitors: v["broken.min_visitors"],
    min_success: v["broken.min_success"],
    window_days: v["broken.window_days"],
  },
});

const fields = [
  "min_errors",
  "min_rate_percent",
  "factor",
  "window_minutes",
  "broken.min_failures",
  "broken.min_visitors",
  "broken.min_success",
  "broken.window_days",
];

function intIn(min: number, max: number, what: string) {
  return (v: number) => (Number.isInteger(v) && v >= min && v <= max ? undefined : `Enter a whole number from ${min} to ${max}${what}.`);
}

/** The settings form (of every instance under All). */
export function ErrorSettingsBody() {
  const can = useCan();
  const readOnly = !can("settings:write", "*");
  const form = useFleetForm<ErrorSettings, Values>({
    op: "get-error-settings",
    queryKey: qk.errorSettings,
    what: "Error settings",
    toValues,
    write: (ref, v) => saveErrorSettings(toInput(v), ref),
    validate: {
      min_errors: intIn(1, 100000, ""),
      min_rate_percent: intIn(1, 100, " %"),
      factor: (v) => (Number.isFinite(v) && v >= 1.5 && v <= 100 ? undefined : "Enter a number from 1.5 to 100."),
      window_minutes: intIn(1, 60, " minutes"),
      "broken.min_failures": intIn(2, 1000, ""),
      "broken.min_visitors": intIn(1, 100, ""),
      "broken.min_success": intIn(5, 10000, ""),
      "broken.window_days": intIn(1, 30, " days"),
    },
  });
  const invalid = form.rows.filter((r) => r.body.stored_invalid);
  const unavailable = form.rows.filter((r) => r.body.broken_unavailable);
  const total = form.scope.total;
  return (
    <QueryState query={form.query} loading={<Skeleton className="h-48" />} isEmpty={() => false}>
      {() => (
        <form noValidate onSubmit={(e) => e.preventDefault()} className="space-y-5">
          <FleetScope form={form} />
          {invalid.length > 0 && (
            <div role="alert" className="flex gap-3 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-3 text-sm">
              <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
              <div>
                <p className="font-medium">
                  Stored settings were unreadable{form.scope.multi ? ` on ${instanceSetText(invalid.map((r) => r.name), form.scope.total)}` : ""}. The defaults are used until you save.
                </p>
                <p className="mt-0.5 text-[13px] text-muted">The form shows the defaults. Check them and save.</p>
              </div>
            </div>
          )}
          <FleetStale form={form} what="configuration" />
          <fieldset disabled={readOnly} className="min-w-0 space-y-5">
            <FfSwitchRow
              field={form.field("spike_detection")}
              label="Spike detection"
              help="A spike opens when the error rate of a host in the window is at least the factor times its usual rate and above both minimums."
            />
            <div className="grid gap-5 sm:grid-cols-2">
              <FfNumber field={form.field("min_errors")} label="Minimum errors" required min={1} max={100000} help="5xx responses in the window (1 to 100,000)." />
              <FfNumber field={form.field("min_rate_percent")} label="Minimum error rate (%)" required min={1} max={100} unit="%" help="Share of the requests in the window (1 to 100)." />
              <FfNumber field={form.field("factor")} label="Factor" required min={1.5} max={100} step={0.1} help="Times the usual rate of the last 24 hours (1.5 to 100)." />
              <FfNumber field={form.field("window_minutes")} label="Window" required min={1} max={60} unit="min" help="Minutes (1 to 60)." />
            </div>
          </fieldset>
          <fieldset disabled={readOnly} className="min-w-0 space-y-5 border-t border-line pt-5">
            <FfSwitchRow
              field={form.field("broken.enabled")}
              label="Broken endpoints"
              help="Finds paths that answered successfully for real visitors and now fail for several of them, for example a page that was removed. Needs analytics storage."
            />
            {unavailable.length > 0 && (
              <div role="status" className="space-y-1.5 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-[13px]">
                {form.scope.multi ? (
                  <>
                    <p>Broken endpoint detection cannot run on {instanceSetText(unavailable.map((r) => r.name), total)}:</p>
                    <InstanceNotes notes={unavailable.map((r) => ({ name: r.name, text: r.body.broken_unavailable ?? "" }))} total={total} single />
                  </>
                ) : (
                  <p>Broken endpoint detection cannot run: {unavailable[0].body.broken_unavailable}</p>
                )}
              </div>
            )}
            <div className="grid gap-5 sm:grid-cols-2">
              <FfNumber
                field={form.field("broken.min_failures")}
                label="Minimum failures"
                required
                min={2}
                max={1000}
                help="Failed answers (404, 410, and 5xx when counted) in the last hour (2 to 1,000)."
              />
              <FfNumber field={form.field("broken.min_visitors")} label="Minimum visitors" required min={1} max={100} help="Different visitors with a failed answer in the last hour (1 to 100)." />
              <FfNumber
                field={form.field("broken.min_success")}
                label="Known good after"
                required
                min={5}
                max={10000}
                help="Successful answers to real visitors in the known-good range (5 to 10,000)."
              />
              <FfNumber field={form.field("broken.window_days")} label="Known-good range" required min={1} max={30} unit="days" help="Days, ending one hour ago (1 to 30)." />
            </div>
            <FfSwitchRow
              field={form.field("broken.include_5xx")}
              label="Count 5xx answers as failures"
              help="Off: only 404 and 410 count. Error spikes already cover 5xx answers."
            />
          </fieldset>
          <FleetSaveBar
            form={form}
            label="Save error settings"
            readOnly={readOnly}
            readOnlyText="You can see these settings, but changing them needs the settings:write permission."
            fields={fields}
            canSaveClean={invalid.length > 0}
          />
        </form>
      )}
    </QueryState>
  );
}

/** Error reporting on the Settings page: when a jump of a host's error rate opens an incident. */
export function ErrorSettingsCard() {
  return (
    <Card>
      <CardHeader
        title="Error reporting"
        description="Errors, spike incidents and broken endpoints are on the Errors page. Notification rules can tell you when a spike starts or ends and when an endpoint breaks. Saved changes are recorded in the audit log."
      />
      <CardContent>
        <ErrorSettingsBody />
      </CardContent>
    </Card>
  );
}
