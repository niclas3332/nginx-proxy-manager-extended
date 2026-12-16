import { Controller } from "react-hook-form";
import { FormField } from "../../../components/FormField";
import { Select } from "../../../components/ui/select";
import { errorOf, Section, type HostFormApi } from "./fields";

const global = "global";

/** Privacy levels of the analytics request log, strictest last. */
export const privacyLevels: Record<string, { label: string; description: string }> = {
  full: { label: "Full", description: "Keeps complete IP addresses." },
  anonymize_after: { label: "Anonymize later", description: "Keeps complete IP addresses for some days, then shortens them." },
  anonymous: { label: "Anonymous", description: "Keeps only shortened IP addresses." },
  no_ip: { label: "No IP addresses", description: "Logs requests without any IP address." },
  off: { label: "Off", description: "Nothing is stored; only the /metrics counters count these requests." },
};

/** Analytics privacy of the host. "" follows the global setting, whose level is shown when the user may read it. */
export function PrivacySection({ form, globalLevel }: { form: HostFormApi; globalLevel: string | undefined }) {
  const globalLabel = globalLevel && privacyLevels[globalLevel] ? `Use global setting (${privacyLevels[globalLevel].label})` : "Use global setting";
  const options = [
    { value: global, label: globalLabel, description: "Changes when the global setting changes." },
    ...Object.entries(privacyLevels).map(([value, l]) => ({ value, label: l.label, description: l.description })),
  ];
  return (
    <Section title="Analytics privacy" description="How much npme stores about each visitor of this host in the request log.">
      <Controller
        control={form.control}
        name="privacy"
        render={({ field }) => (
          <FormField label="Privacy level" help="Stricter levels also apply to requests already stored." error={errorOf(form, "privacy")}>
            <Select value={field.value || global} onValueChange={(v) => field.onChange(v === global ? "" : v)} options={options} className="sm:max-w-96" />
          </FormField>
        )}
      />
    </Section>
  );
}
