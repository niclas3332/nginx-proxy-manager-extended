import { Controller, useWatch } from "react-hook-form";
import { FormField } from "../../../components/FormField";
import { Input } from "../../../components/ui/input";
import { Select } from "../../../components/ui/select";
import { formatNumber } from "../../../lib/format";
import { useCan } from "../../auth/useMe";
import { useScannerRules } from "../../rules/api";
import { inheritText, type RateDefaults } from "../../rules/model";
import { hasUpstreamLimit, type Kind } from "../model";
import { errorOf, Section, type HostFormApi } from "./fields";

type Name = "rate" | "upstream_concurrency" | "conn_per_address";

const wholeIn = (min: number, max: number) => (v: string) =>
  (/^\d+$/.test(v.trim()) && Number(v) >= min && Number(v) <= max) || `Enter a whole number from ${min} to ${max.toLocaleString("en-GB")}.`;

/** One limit: Inherit (with the inherited value) / Off / Own, and the own value(s). */
function LimitRow({
  form,
  name,
  label,
  help,
  defaults,
  unit,
}: {
  form: HostFormApi;
  name: Name;
  label: string;
  help: string;
  defaults: RateDefaults | undefined;
  unit: string;
}) {
  const mode = useWatch({ control: form.control, name: `limits.${name}.mode` });
  const options = [
    { value: "inherit", label: inheritText(name, defaults) },
    { value: "off", label: "Off" },
    { value: "own", label: "Own value" },
  ];
  return (
    <div className="space-y-3">
      <Controller
        control={form.control}
        name={`limits.${name}.mode`}
        render={({ field }) => (
          <FormField label={label} help={help} error={errorOf(form, `limits.${name}.mode`)}>
            <Select value={field.value} onValueChange={field.onChange} options={options} className="sm:max-w-80" />
          </FormField>
        )}
      />
      {mode === "own" && (
        <div className="grid gap-4 sm:grid-cols-2">
          <FormField label={unit} required error={errorOf(form, `limits.${name}.value`)} help="1 to 10,000.">
            <Input
              type="number"
              inputMode="numeric"
              min={1}
              max={10000}
              className="sm:max-w-40"
              {...form.register(`limits.${name}.value`, { validate: (v) => mode !== "own" || wholeIn(1, 10000)(v) })}
            />
          </FormField>
          {name === "rate" && (
            <FormField label="Burst" required error={errorOf(form, "limits.rate.burst")} help="Requests above the rate at once (0 to 100,000).">
              <Input
                type="number"
                inputMode="numeric"
                min={0}
                max={100000}
                className="sm:max-w-40"
                {...form.register("limits.rate.burst", { validate: (v) => mode !== "own" || wholeIn(0, 100000)(v) })}
              />
            </FormField>
          )}
        </div>
      )}
    </div>
  );
}

/**
 * "DoS protection" of a proxy, site or app host: request rate, upstream concurrency (proxy and app) and connections per
 * address, each inherited from the rule request_rate (Rules page), off or own.
 */
export function LimitsSection({ form, kind }: { form: HostFormApi; kind: Kind }) {
  const can = useCan();
  // The inherited values need logs:read on all resources; without it the choice says only "Inherit".
  const rules = useScannerRules(can("logs:read", "*"));
  const rr = rules.data?.settings.request_rate;
  const defaults: RateDefaults | undefined = rr && {
    enabled: rr.enabled,
    rate: rr.rate,
    burst: rr.burst,
    upstream_concurrency: rr.upstream_concurrency,
    conn_per_address: rr.conn_per_address,
  };
  return (
    <Section
      title="DoS protection"
      description="Limits per address on this host. Addresses that are never blocked (allow list, fleet, trusted proxies, private networks) are never limited."
    >
      <LimitRow
        form={form}
        name="rate"
        label="Request rate"
        help="Requests per second per address; above the rate plus the burst nginx answers 429 Too Many Requests."
        defaults={defaults}
        unit="Requests per second"
      />
      {hasUpstreamLimit(kind) && (
        <LimitRow
          form={form}
          name="upstream_concurrency"
          label="Protect the upstream"
          help="At most this many requests at the same time to the upstream; above it nginx answers 503. For example 20 for a PHP host."
          defaults={defaults}
          unit="Requests at the same time"
        />
      )}
      <LimitRow
        form={form}
        name="conn_per_address"
        label="Concurrent connections per address"
        help="Open connections of one address on this host; above it nginx answers 503."
        defaults={defaults}
        unit="Connections"
      />
      {rr?.enabled && rr.total.enabled && (
        <p role="note" className="text-[13px] text-muted">
          A total of {formatNumber(rr.total.rate)} r/s per address across all hosts also applies.
        </p>
      )}
    </Section>
  );
}
