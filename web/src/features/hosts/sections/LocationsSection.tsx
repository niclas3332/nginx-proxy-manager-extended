import { Plus, Trash2 } from "lucide-react";
import { Controller, useFieldArray } from "react-hook-form";
import { FormField } from "../../../components/FormField";
import { Button } from "../../../components/ui/button";
import { Input } from "../../../components/ui/input";
import { Select } from "../../../components/ui/select";
import { Textarea } from "../../../components/ui/textarea";
import { errorOf, Section, SwitchField, type HostFormApi } from "./fields";
import { portRule, schemeOptions } from "./ProxySection";

/** Custom locations: paths with their own upstream and/or nginx snippet. Snippet inputs need hosts:snippets. */
export function LocationsSection({
  form,
  canSnippets,
}: {
  form: HostFormApi;
  canSnippets: boolean;
}) {
  const { fields, append, remove } = useFieldArray({
    control: form.control,
    name: "proxy.locations",
  });
  const locations = form.watch("proxy.locations");
  return (
    <Section
      title="Custom locations"
      description="Send some paths somewhere else, for example /api to a separate backend. All other paths go to the upstream above."
    >
      {fields.length === 0 && (
        <p className="text-sm text-muted">
          No custom locations. Every path goes to the upstream.
        </p>
      )}
      {fields.length > 0 && !canSnippets && (
        <p className="text-[13px] text-muted">
          nginx snippets of locations are hidden from you. A location that has
          one cannot be renamed or removed.
        </p>
      )}
      <ol className="space-y-4">
        {fields.map((f, i) => {
          const own = locations[i]?.own_upstream;
          return (
            <li
              key={f.id}
              className="rounded-lg border border-line bg-canvas/50 p-4"
            >
              <div className="flex items-start gap-3">
                <FormField
                  label="Path"
                  required
                  className="flex-1"
                  help="Starts with /. Matches this path and everything below it."
                  error={errorOf(form, `proxy.locations.${i}.path`)}
                >
                  <Input
                    mono
                    placeholder="/api"
                    {...form.register(`proxy.locations.${i}.path`, {
                      validate: (v) =>
                        v.trim().startsWith("/") || "Start the path with /.",
                    })}
                  />
                </FormField>
                <Button
                  variant="ghost"
                  size="icon"
                  className="mt-6 text-muted"
                  aria-label={`Remove location ${locations[i]?.path || i + 1}`}
                  onClick={() => remove(i)}
                >
                  <Trash2 aria-hidden />
                </Button>
              </div>
              <div className="mt-4 space-y-4">
                <SwitchField
                  form={form}
                  name={`proxy.locations.${i}.own_upstream`}
                  label="Own upstream"
                  help="Off: this path goes to the host's upstream (useful with a snippet)."
                />
                {own && (
                  <div className="grid gap-4 sm:grid-cols-[7rem_1fr_7rem]">
                    <Controller
                      control={form.control}
                      name={`proxy.locations.${i}.scheme`}
                      render={({ field }) => (
                        <FormField
                          label="Scheme"
                          help="How npme talks to it."
                          error={errorOf(form, `proxy.locations.${i}.scheme`)}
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
                      help="Container, host name or IP."
                      error={errorOf(form, `proxy.locations.${i}.forward_host`)}
                    >
                      <Input
                        mono
                        placeholder="api"
                        {...form.register(`proxy.locations.${i}.forward_host`, {
                          validate: (v, all) =>
                            !all.proxy.locations[i]?.own_upstream ||
                            v.trim() !== "" ||
                            "Enter the host.",
                        })}
                      />
                    </FormField>
                    <FormField
                      label="Port"
                      required
                      help="Port of the service."
                      error={errorOf(form, `proxy.locations.${i}.forward_port`)}
                    >
                      <Input
                        mono
                        inputMode="numeric"
                        placeholder="3000"
                        {...form.register(`proxy.locations.${i}.forward_port`, {
                          validate: (v, all) =>
                            !all.proxy.locations[i]?.own_upstream ||
                            portRule(true)(v),
                        })}
                      />
                    </FormField>
                  </div>
                )}
                {canSnippets && (
                  <FormField
                    label="nginx snippet"
                    help="Extra nginx directives inside this location block. npme tests them with nginx before saving."
                    error={errorOf(form, `proxy.locations.${i}.snippet`)}
                  >
                    <Textarea
                      mono
                      rows={3}
                      placeholder="proxy_read_timeout 300s;"
                      {...form.register(`proxy.locations.${i}.snippet`)}
                    />
                  </FormField>
                )}
              </div>
            </li>
          );
        })}
      </ol>
      <Button
        variant="secondary"
        size="sm"
        onClick={() =>
          append({
            path: "",
            own_upstream: true,
            scheme: "http",
            forward_host: "",
            forward_port: "",
            snippet: "",
          })
        }
      >
        <Plus aria-hidden />
        Add location
      </Button>
    </Section>
  );
}
