import { Controller } from "react-hook-form";
import { FormField } from "../../../components/FormField";
import { Input } from "../../../components/ui/input";
import { Select } from "../../../components/ui/select";
import { errorOf, Section, type HostFormApi } from "./fields";
import { portRule } from "./ProxySection";

const protocols = [
  { value: "tcp", label: "TCP", description: "SSH, databases, most services" },
  { value: "udp", label: "UDP", description: "DNS, game servers, WireGuard" },
  { value: "both", label: "TCP and UDP" },
];

export function StreamSection({ form }: { form: HostFormApi }) {
  return (
    <Section
      title="Stream"
      description="npme listens on a port of this machine and passes the raw traffic on. No domains, no HTTPS: the service handles that itself."
    >
      <div className="grid gap-4 sm:grid-cols-[7rem_1fr]">
        <FormField
          label="Port"
          required
          help="Port npme listens on."
          error={errorOf(form, "stream.port")}
        >
          <Input
            mono
            inputMode="numeric"
            placeholder="2222"
            {...form.register("stream.port", { validate: portRule(true) })}
          />
        </FormField>
        <Controller
          control={form.control}
          name="stream.protocol"
          render={({ field }) => (
            <FormField
              label="Protocol"
              help="Which kind of traffic to accept."
              error={errorOf(form, "stream.protocol")}
            >
              <Select
                value={field.value}
                onValueChange={field.onChange}
                options={protocols}
                className="sm:max-w-56"
              />
            </FormField>
          )}
        />
      </div>
      <div className="grid gap-4 sm:grid-cols-[1fr_7rem]">
        <FormField
          label="Forward to host"
          required
          help="Container name, host name or IP address of the service."
          error={errorOf(form, "stream.forward_host")}
        >
          <Input
            mono
            placeholder="192.0.2.20"
            {...form.register("stream.forward_host", {
              validate: (v) => v.trim() !== "" || "Enter the host.",
            })}
          />
        </FormField>
        <FormField
          label="Port"
          required
          help="Port of the service."
          error={errorOf(form, "stream.forward_port")}
        >
          <Input
            mono
            inputMode="numeric"
            placeholder="22"
            {...form.register("stream.forward_port", {
              validate: portRule(true),
            })}
          />
        </FormField>
      </div>
    </Section>
  );
}
