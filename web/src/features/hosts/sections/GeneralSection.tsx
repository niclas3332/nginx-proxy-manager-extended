import { Controller } from "react-hook-form";
import { FormField } from "../../../components/FormField";
import { ListInput } from "../../../components/ListInput";
import { Input } from "../../../components/ui/input";
import { DomainTargetHint } from "../DomainTargetHint";
import { HostDNSRecords } from "../HostDNSRecords";
import { hasDeployEndpoint } from "../model";
import { DeployEndpointField } from "./DeployEndpointField";
import { errorOf, Section, type HostFormApi } from "./fields";

export function GeneralSection({ form, hostId }: { form: HostFormApi; hostId?: string }) {
  const kind = form.watch("kind");
  return (
    <Section title="General">
      <FormField
        label="Name"
        required
        help="Only shown in npme, to find the host again. Not visible to visitors."
        error={errorOf(form, "name")}
      >
        <Input
          placeholder={kind === "stream" ? "SSH server" : "Shop"}
          {...form.register("name", {
            validate: (v) => v.trim() !== "" || "Enter a name.",
          })}
        />
      </FormField>
      {kind !== "stream" && (
        <Controller
          control={form.control}
          name="domains"
          rules={{
            validate: (v) => v.length > 0 || "Enter at least one domain.",
          }}
          render={({ field }) => (
            <FormField
              label="Domains"
              required
              error={errorOf(form, "domains")}
              help={
                kind === "admin"
                  ? "The address you will open this admin UI at, for example npme.example.com."
                  : "The names this host answers to. Press Enter after each one. *.example.com matches every subdomain."
              }
            >
              <ListInput
                value={field.value}
                onChange={field.onChange}
                placeholder="shop.example.com"
              />
            </FormField>
          )}
        />
      )}
      {kind !== "stream" && <DomainTargetHint domains={form.watch("domains")} network={form.watch("network")} />}
      {kind !== "stream" && <HostDNSRecords form={form} hostId={hostId} />}
      {hasDeployEndpoint(kind) && <DeployEndpointField form={form} />}
    </Section>
  );
}
