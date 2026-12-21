import { useId } from "react";
import { Controller, useWatch, type UseFormReturn } from "react-hook-form";
import { FormField } from "../../../components/FormField";
import { Input } from "../../../components/ui/input";
import { Select } from "../../../components/ui/select";
import { Switch } from "../../../components/ui/switch";
import { ALERT_METRICS, ALERT_MIN_REQUESTS, ALERT_WINDOW, alertMetricNames, isShare, type SegmentAlert, type SegmentFormValues } from "./model";

const metricOptions = ALERT_METRICS.map((m) => ({ value: m, label: alertMetricNames[m] }));
const opOptions = [
  { value: "above", label: "Above" },
  { value: "below", label: "Below" },
];

/**
 * The alert of a saved filter: a switch, what to watch (requests or a status share), above or below, the threshold and
 * the window. serverErrors are the field errors of the last save ("alert.threshold", …).
 */
export function AlertFields({ form, serverErrors }: { form: UseFormReturn<SegmentFormValues>; serverErrors: Record<string, string> }) {
  const c = form.control;
  const reg = form.register;
  const errs = form.formState.errors.alert;
  const enabled = useWatch({ control: c, name: "alert.enabled" });
  const metric = useWatch({ control: c, name: "alert.metric" });
  const share = isShare(metric);
  const id = useId();
  const num = { valueAsNumber: true } as const;
  const err = (k: keyof SegmentAlert) => errs?.[k]?.message ?? serverErrors[`alert.${k}`];

  return (
    <div className="space-y-4 rounded-lg border border-line p-3.5">
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0">
          <label htmlFor={`${id}-on`} className="text-sm font-medium">
            Alert
          </label>
          <p id={`${id}-help`} className="mt-0.5 text-[13px] text-muted">
            Notifications go through your notification rules (event: Saved filter alert).
          </p>
        </div>
        <Controller
          control={c}
          name="alert.enabled"
          render={({ field }) => <Switch id={`${id}-on`} checked={field.value} onCheckedChange={field.onChange} aria-describedby={`${id}-help`} className="mt-0.5" />}
        />
      </div>
      {enabled && (
        <div className="grid gap-4 sm:grid-cols-2">
          <FormField label="Watch" error={err("metric")} className="sm:col-span-2">
            <Controller control={c} name="alert.metric" render={({ field }) => <Select value={field.value} onValueChange={field.onChange} options={metricOptions} />} />
          </FormField>
          <FormField label="When it is" error={err("op")}>
            <Controller control={c} name="alert.op" render={({ field }) => <Select value={field.value} onValueChange={field.onChange} options={opOptions} />} />
          </FormField>
          <FormField label={share ? "Threshold (%)" : "Threshold (requests)"} error={err("threshold")} help={share ? "Percent of the requests, 0 to 100." : "Requests in the window, 0 or more."}>
            <Input type="number" inputMode="decimal" min={0} max={share ? 100 : undefined} step={share ? "0.1" : "1"} {...reg("alert.threshold", num)} />
          </FormField>
          <FormField label="Window (minutes)" error={err("window_minutes")} help={`The last ${ALERT_WINDOW.min} to ${ALERT_WINDOW.max} minutes; checked every 5 minutes.`}>
            <Input type="number" inputMode="numeric" min={ALERT_WINDOW.min} max={ALERT_WINDOW.max} {...reg("alert.window_minutes", num)} />
          </FormField>
          {share && (
            <FormField label="Minimum requests" error={err("min_requests")} help="A window with fewer requests is not checked.">
              <Input type="number" inputMode="numeric" min={ALERT_MIN_REQUESTS.min} max={ALERT_MIN_REQUESTS.max} {...reg("alert.min_requests", num)} />
            </FormField>
          )}
        </div>
      )}
    </div>
  );
}
