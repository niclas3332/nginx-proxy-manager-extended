import { Controller } from "react-hook-form";
import { FormField } from "../../../components/FormField";
import { Input } from "../../../components/ui/input";
import { Select } from "../../../components/ui/select";
import { errorOf, Section, SwitchField, type HostFormApi } from "./fields";

export const schemeOptions = [
  { value: "http", label: "http" },
  { value: "https", label: "https" },
];

/** Client check of a port input; the API checks again. */
export function portRule(required: boolean) {
  return (v: string) => {
    if (v.trim() === "") return required ? "Enter a port." : true;
    const n = Number(v);
    return (
      (Number.isInteger(n) && n >= 1 && n <= 65535) ||
      "Use a port between 1 and 65535."
    );
  };
}

export function ProxySection({ form }: { form: HostFormApi }) {
  return (
    <Section
      title="Upstream"
      description="The service that answers the requests. npme passes every request for the domains on to it."
    >
      <div className="grid gap-4 sm:grid-cols-[7rem_1fr_7rem]">
        <Controller
          control={form.control}
          name="proxy.scheme"
          render={({ field }) => (
            <FormField
              label="Scheme"
              help="How npme talks to it."
              error={errorOf(form, "proxy.scheme")}
            >
              <Select
                value={field.value}
                onValueChange={field.onChange}
                options={schemeOptions}
              />
            </FormField>
          )}
        />
        <FormField
          label="Host"
          required
          help="Container name, host name or IP address."
          error={errorOf(form, "proxy.forward_host")}
        >
          <Input
            mono
            placeholder="shop"
            {...form.register("proxy.forward_host", {
              validate: (v) => v.trim() !== "" || "Enter the host.",
            })}
          />
        </FormField>
        <FormField
          label="Port"
          required
          help="Port of the service."
          error={errorOf(form, "proxy.forward_port")}
        >
          <Input
            mono
            inputMode="numeric"
            placeholder="8080"
            {...form.register("proxy.forward_port", {
              validate: portRule(true),
            })}
          />
        </FormField>
      </div>
      <div className="space-y-4 border-t border-line pt-4">
        <SwitchField
          form={form}
          name="proxy.websockets"
          label="WebSockets"
          help="Keeps live connections open. Turn on for chat, dashboards or apps that update by themselves."
        />
        <SwitchField
          form={form}
          name="proxy.block_exploits"
          label="Block common exploits"
          help="Rejects requests that look like known attacks, for example SQL injection in the address."
        />
        <SwitchField
          form={form}
          name="proxy.caching"
          label="Cache static files"
          help="nginx keeps copies of images, scripts and styles, so the service gets fewer requests."
        />
      </div>
    </Section>
  );
}
