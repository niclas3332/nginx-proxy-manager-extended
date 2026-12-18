import { Controller } from "react-hook-form";
import { FormField } from "../../../components/FormField";
import { Input } from "../../../components/ui/input";
import { Select } from "../../../components/ui/select";
import { errorOf, Section, SwitchField, type HostFormApi } from "./fields";

const schemes = [
  {
    value: "auto",
    label: "Same as the request",
    description: "http stays http, https stays https",
  },
  { value: "https", label: "https" },
  { value: "http", label: "http" },
];

const codes = [
  {
    value: "301",
    label: "301 Moved permanently",
    description: "Browsers and search engines remember the new address.",
  },
  {
    value: "302",
    label: "302 Found",
    description: "Temporary; nothing is remembered.",
  },
  {
    value: "307",
    label: "307 Temporary redirect",
    description: "Like 302, keeps POST requests as POST.",
  },
  {
    value: "308",
    label: "308 Permanent redirect",
    description: "Like 301, keeps POST requests as POST.",
  },
];

export function RedirectSection({ form }: { form: HostFormApi }) {
  return (
    <Section
      title="Redirect target"
      description="Where visitors are sent instead."
    >
      <div className="grid gap-4 sm:grid-cols-[13rem_1fr]">
        <Controller
          control={form.control}
          name="redirect.scheme"
          render={({ field }) => (
            <FormField
              label="Scheme"
              help="http or https of the new address."
              error={errorOf(form, "redirect.scheme")}
            >
              <Select
                value={field.value}
                onValueChange={field.onChange}
                options={schemes}
              />
            </FormField>
          )}
        />
        <FormField
          label="Domain"
          required
          help="Only the domain, without http:// or a path."
          error={errorOf(form, "redirect.domain")}
        >
          <Input
            mono
            placeholder="new.example.com"
            {...form.register("redirect.domain", {
              validate: (v) => v.trim() !== "" || "Enter the domain.",
            })}
          />
        </FormField>
      </div>
      <Controller
        control={form.control}
        name="redirect.code"
        render={({ field }) => (
          <FormField
            label="Status code"
            help="Use 301 when the move is final, 302 while you are testing."
            error={errorOf(form, "redirect.code")}
          >
            <Select
              value={field.value}
              onValueChange={field.onChange}
              options={codes}
              className="sm:max-w-80"
            />
          </FormField>
        )}
      />
      <SwitchField
        form={form}
        name="redirect.preserve_path"
        label="Keep the path"
        help="On: old.example.com/shop/cart goes to new.example.com/shop/cart. Off: every request goes to the start page."
      />
    </Section>
  );
}
