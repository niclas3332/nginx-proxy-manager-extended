import { Controller } from "react-hook-form";
import { FormField } from "../../../components/FormField";
import { Select } from "../../../components/ui/select";
import { privacyLevels, privacyLevelTitle } from "../../../lib/privacy";
import { errorOf, Section, type HostFormApi } from "./fields";

const global = "global";

/** Analytics privacy of the host. "" follows the global setting, whose level is shown when the user may read it. */
export function PrivacySection({
  form,
  globalLevel,
}: {
  form: HostFormApi;
  globalLevel: string | undefined;
}) {
  const globalLabel = globalLevel
    ? `Use global setting (${privacyLevelTitle(globalLevel)})`
    : "Use global setting";
  const options = [
    {
      value: global,
      label: globalLabel,
      description: "Changes when the global setting changes.",
    },
    ...privacyLevels.map((l) => ({
      value: l.value,
      label: l.title,
      description: l.description,
    })),
  ];
  return (
    <Section
      title="Analytics privacy"
      description="How much npme stores about each visitor of this host in the request log."
    >
      <Controller
        control={form.control}
        name="privacy"
        render={({ field }) => (
          <FormField
            label="Privacy level"
            help="Stricter levels also apply to requests already stored."
            error={errorOf(form, "privacy")}
          >
            <Select
              value={field.value || global}
              onValueChange={(v) => field.onChange(v === global ? "" : v)}
              options={options}
              className="sm:max-w-96"
            />
          </FormField>
        )}
      />
    </Section>
  );
}
