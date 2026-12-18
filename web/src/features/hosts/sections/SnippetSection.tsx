import { FormField } from "../../../components/FormField";
import { Textarea } from "../../../components/ui/textarea";
import { errorOf, Section, type HostFormApi } from "./fields";

/** Raw nginx text for the server block. Only rendered for users with hosts:snippets. */
export function SnippetSection({ form }: { form: HostFormApi }) {
  return (
    <Section
      title="Custom nginx configuration"
      description="For settings the form does not offer. Wrong directives stop the change: npme tests the configuration with nginx before saving."
    >
      <FormField
        label="nginx snippet"
        help="Directives inside this host's server block, for example client_max_body_size 100m;"
        error={errorOf(form, "snippet")}
      >
        <Textarea
          mono
          rows={6}
          placeholder="client_max_body_size 100m;"
          {...form.register("snippet")}
        />
      </FormField>
    </Section>
  );
}
