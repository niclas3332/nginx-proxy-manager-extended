import { Plus, Trash2 } from "lucide-react";
import { useCallback, useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import { Controller, useFieldArray, useForm, useWatch, type FieldPath } from "react-hook-form";
import { Link } from "react-router";
import type { Problem } from "../../api/client";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { RadioCards } from "../../components/ui/radio-cards";
import { Select } from "../../components/ui/select";
import { Switch } from "../../components/ui/switch";
import { cn } from "../../lib/cn";
import { fieldErrors, toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useInstance } from "../fleet/instance";
import { useFleetInstances } from "../fleet/lists";
import type { Host } from "../hosts/api";
import { saveMonitor } from "./api";
import { CheckFromField, DownRuleField } from "./CheckFromField";
import {
  canCheckFrom,
  defaultValues,
  expectedStatusError,
  headersError,
  icmpNote,
  maxLocations,
  monitorInput,
  toForm,
  typeDefaults,
  typeLabels,
  type Monitor,
  type MonitorFormValues,
  type MonitorType,
} from "./model";

type V = MonitorFormValues;

const noHost = "none";

/** API field names (problem details) → form fields. */
const apiFields: Record<string, FieldPath<V>> = {
  name: "name",
  host_id: "hostId",
  interval_seconds: "interval",
  timeout_seconds: "timeout",
  failure_threshold: "threshold",
  severity: "severity",
  "http.url": "http.url",
  "http.method": "http.method",
  "http.expected_status": "http.expectedStatus",
  "http.keyword": "http.keyword",
  "http.keyword_mode": "http.keywordMode",
  "http.host_header": "http.hostHeader",
  "http.max_response_ms": "http.maxResponseMs",
  "http.headers": "http.headers",
  "http.basic_auth_user": "http.basicUser",
  "http.basic_auth_password": "http.basicPassword",
  "traffic.min_percent": "traffic.minPercent",
  "traffic.min_baseline": "traffic.minBaseline",
  "tcp.host": "tcp.host",
  "tcp.port": "tcp.port",
  "ping.host": "ping.host",
  "cert.host": "cert.host",
  "cert.port": "cert.port",
  "cert.server_name": "cert.serverName",
  "cert.days": "cert.days",
  "passive.error_rate_percent": "passive.errorRatePercent",
  "passive.min_requests": "passive.minRequests",
  "passive.window_minutes": "passive.windowMinutes",
  down_rule: "downRule",
};

function mapProblem(p: Problem): { fields: { name: FieldPath<V>; message: string }[]; alert: Problem | null } {
  if (p.code === "name_taken") return { fields: [{ name: "name", message: [p.detail, p.hint].filter(Boolean).join(" ") }], alert: null };
  const fields: { name: FieldPath<V>; message: string }[] = [];
  let other = false;
  for (const [k, message] of Object.entries(fieldErrors(p))) {
    // http.headers.2.value (fieldErrors turns [2] into .2) → the header list; check_from.instances.1 → Check from
    const name = k.startsWith("check_from") ? "checkFrom" : apiFields[k.startsWith("http.headers.") ? "http.headers" : k];
    if (name) fields.push({ name, message });
    else other = true;
  }
  if (fields.length > 0 && !other) return { fields, alert: { status: p.status, code: p.code, detail: "Fix the fields marked in red, then save again." } };
  return { fields, alert: p };
}

/** Validation of whole-number inputs (registered with valueAsNumber). */
const whole = (min: number, max: number, what = "a number") => (v: number | null) =>
  (typeof v === "number" && Number.isInteger(v) && v >= min && v <= max) || `Enter ${what} from ${min} to ${max}.`;

const required = (what: string) => (v: string) => v.trim() !== "" || `Enter ${what}.`;

function Section({ title, description, children }: { title: string; description?: ReactNode; children: ReactNode }) {
  return (
    <Card>
      <CardHeader title={title} description={description} />
      <CardContent className="space-y-4">{children}</CardContent>
    </Card>
  );
}

function SwitchRow({
  label,
  help,
  checked,
  onChange,
  disabled,
}: {
  label: string;
  help: ReactNode;
  checked: boolean;
  onChange: (v: boolean) => void;
  disabled?: boolean;
}) {
  const id = useId();
  return (
    <div className="flex items-start justify-between gap-4">
      <div className="min-w-0">
        <label htmlFor={id} className="text-sm font-medium">
          {label}
        </label>
        <p id={`${id}-help`} className="mt-0.5 text-[13px] text-muted">
          {help}
        </p>
      </div>
      <Switch id={id} checked={checked} onCheckedChange={onChange} disabled={disabled} aria-describedby={`${id}-help`} className="mt-0.5" />
    </div>
  );
}

const readOnlyClass = "bg-raised/50 text-muted";

const typeDescriptions: Record<MonitorType, string> = {
  http: "Requests a URL and checks the status code, an optional keyword and the response time.",
  tcp: "Opens a TCP connection to a host and port, for example a database.",
  ping: "Sends ICMP echo requests to a host.",
  cert: "Connects with TLS and fails when the certificate is invalid or expires soon.",
  passive: "Watches the upstream errors in the real traffic of a proxy host. Needs a host.",
  traffic: "Alerts when a host gets far fewer requests than in the same hour on the previous 7 days. Needs a host and analytics.",
};

/** Monitor types that check the traffic of a host and need one. */
const needsHost = (t: MonitorType) => t === "passive" || t === "traffic";

const methodOptions = [
  { value: "GET", label: "GET" },
  { value: "HEAD", label: "HEAD" },
];
const keywordModeOptions = [
  { value: "present", label: "Must be in the answer" },
  { value: "absent", label: "Must not be in the answer" },
];
const severityOptions = [
  { value: "warning", label: "Warning" },
  { value: "critical", label: "Critical" },
];

/**
 * Create (monitor undefined) or edit a monitor. For a default check of a host (managed) the fields that follow the
 * host are read-only. onSaved gets the saved monitor.
 */
export function MonitorForm({
  monitor,
  hosts,
  hostName,
  icmpAvailable,
  cancelTo,
  onSaved,
}: {
  monitor?: Monitor;
  /** Hosts for the host select; null without hosts:read. */
  hosts: Host[] | null;
  /** Name of the monitor's host (managed monitors), or null when unknown. */
  hostName: string | null;
  icmpAvailable: boolean | undefined;
  cancelTo: string;
  onSaved: (m: Monitor) => void;
}) {
  const inst = useInstance();
  const fleet = useFleetInstances();
  const form = useForm<V>({ defaultValues: monitor ? toForm(monitor) : defaultValues(), shouldFocusError: false });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  const guard = useStaleGuard(form, monitor?.updated_at, () => (monitor ? toForm(monitor) : defaultValues()), pending);
  const formRef = useRef<HTMLFormElement>(null);
  const alertRef = useRef<HTMLDivElement>(null);
  const focusFirstError = useCallback(() => formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus(), []);
  const mapped = useMemo(() => (problem ? mapProblem(problem) : null), [problem]);
  const err = (name: FieldPath<V>) => form.getFieldState(name, form.formState).error?.message;
  const managed = Boolean(monitor?.managed);
  const follows = `Follows the host ${hostName ?? ""}`.trim() + ".";
  const [type, method, keyword, basicUser, basicStored, checkFromMode] = useWatch({
    control: form.control,
    name: ["type", "http.method", "http.keyword", "http.basicUser", "http.basicStored", "checkFrom.mode"],
  });
  // Checks from several instances: monitors of this controller (also one that already has them while the fleet list
  // is not loaded), never of another instance, never default checks, passive or traffic checks.
  const showLocations =
    inst === null && !managed && canCheckFrom(type) && (fleet.isController || (monitor?.check_from?.mode ?? "local") !== "local");
  const headers = useFieldArray({ control: form.control, name: "http.headers" });
  const headerRows = useWatch({ control: form.control, name: "http.headers" });

  useEffect(() => {
    if (!mapped) return;
    for (const f of mapped.fields) form.setError(f.name, { type: "server", message: f.message });
    if (mapped.fields.length === 0) {
      alertRef.current?.scrollIntoView({ block: "center", behavior: "smooth" });
      return;
    }
    const t = requestAnimationFrame(focusFirstError);
    return () => cancelAnimationFrame(t);
  }, [mapped, form, focusFirstError]);

  const hostOptions = useMemo(() => {
    const list = (hosts ?? []).filter((h) => (type !== "passive" || h.kind === "proxy") && (type !== "traffic" || h.kind !== "stream"));
    const opts = [
      ...(needsHost(type) ? [] : [{ value: noHost, label: "Not bound to a host" }]),
      ...list.map((h) => ({ value: h.id, label: h.name })),
    ];
    const stored = monitor?.host_id;
    if (stored && !opts.some((o) => o.value === stored)) opts.push({ value: stored, label: hostName ?? stored });
    return opts;
  }, [hosts, type, monitor?.host_id, hostName]);

  /** A new type takes its own default interval, timeout and threshold unless the user changed them. */
  const changeType = (next: MonitorType) => {
    const prev = typeDefaults(form.getValues("type"));
    const d = typeDefaults(next);
    form.setValue("type", next, { shouldDirty: true });
    if (form.getValues("interval") === prev.interval) form.setValue("interval", d.interval, { shouldDirty: true });
    if (form.getValues("timeout") === prev.timeout) form.setValue("timeout", d.timeout, { shouldDirty: true });
    if (form.getValues("threshold") === prev.threshold) form.setValue("threshold", d.threshold, { shouldDirty: true });
    // A traffic check needs a proxy host: a chosen host of another kind is not in its host list.
    const hostId = form.getValues("hostId");
    if (next === "passive" && hostId && hosts && !hosts.some((h) => h.id === hostId && h.kind === "proxy")) {
      form.setValue("hostId", "", { shouldDirty: true });
    }
    if (next === "traffic" && hostId && hosts && hosts.some((h) => h.id === hostId && h.kind === "stream")) {
      form.setValue("hostId", "", { shouldDirty: true });
    }
  };

  const save = async (v: V) => {
    setProblem(null);
    const headerErr = v.type === "http" ? headersError(v.http.headers, v.http.basicUser) : null;
    if (headerErr) {
      form.setError("http.headers", { type: "validate", message: headerErr });
      return;
    }
    setPending(true);
    try {
      const saved = await saveMonitor(monitorInput(v), monitor?.id, inst);
      form.reset(toForm(saved));
      onSaved(saved);
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  };

  const typeOptions = (Object.keys(typeLabels) as MonitorType[]).map((t) => ({
    value: t,
    title: typeLabels[t],
    description: t === "ping" && icmpAvailable === false ? `${typeDescriptions[t]} ${icmpNote}` : typeDescriptions[t],
  }));

  return (
    <form
      ref={formRef}
      noValidate
      onSubmit={(e) => {
        form.clearErrors();
        return form.handleSubmit(save, () => requestAnimationFrame(focusFirstError))(e);
      }}
      className="space-y-5"
    >
      {guard.stale && <StaleNote what="monitor" onReload={guard.reload} />}

      <Section title="Type" description={managed ? follows : "What the monitor checks."}>
        <Controller
          control={form.control}
          name="type"
          render={({ field }) => (
            <RadioCards
              value={field.value}
              onValueChange={(v) => changeType(v as MonitorType)}
              options={managed ? typeOptions.map((o) => ({ ...o, disabled: o.value !== field.value })) : typeOptions}
              columns={3}
              aria-label="Monitor type"
            />
          )}
        />
        {type === "ping" && icmpAvailable === false && <p className="text-[13px] text-warn">{icmpNote}</p>}
      </Section>

      <Section title="General">
        <FormField
          label="Name"
          required
          help={managed ? follows : 'Shown in lists, notifications and status pages, for example "Shop health".'}
          error={err("name")}
        >
          <Input
            placeholder="Shop health"
            readOnly={managed}
            className={cn(managed && readOnlyClass)}
            {...form.register("name", { validate: required("a name") })}
          />
        </FormField>
        <Controller
          control={form.control}
          name="hostId"
          rules={{
            validate: (v, all) =>
              !needsHost(all.type) || v !== "" || (all.type === "passive" ? "A traffic check needs a proxy host." : "A traffic drop check needs a host."),
          }}
          render={({ field }) => (
            <FormField
              label="Host"
              required={needsHost(type)}
              error={err("hostId")}
              help={
                managed
                  ? follows
                  : needsHost(type)
                    ? "The host whose traffic is checked."
                    : "Optional. A monitor of a host pauses while the host is disabled, and API tokens see it through the grants of the host."
              }
            >
              <Select
                // "" (not undefined) keeps the select controlled while it shows the placeholder.
                value={field.value || (needsHost(type) ? "" : noHost)}
                onValueChange={(v) => field.onChange(v === noHost ? "" : v)}
                options={hostOptions}
                placeholder="Choose a host"
                disabled={managed}
              />
            </FormField>
          )}
        />
        <Controller
          control={form.control}
          name="enabled"
          render={({ field }) => (
            <SwitchRow label="Active" help="Off keeps the monitor paused: it runs no checks." checked={field.value} onChange={field.onChange} />
          )}
        />
      </Section>

      {type === "http" && (
        <Section title="HTTP request">
          <FormField label="URL" required help={managed ? follows : "http or https URL without username or password."} error={err("http.url")}>
            <Input
              mono
              placeholder="https://shop.example.com/health"
              readOnly={managed}
              className={cn(managed && readOnlyClass)}
              {...form.register("http.url", { validate: required("a URL") })}
            />
          </FormField>
          <div className="grid gap-4 sm:grid-cols-2">
            <Controller
              control={form.control}
              name="http.method"
              render={({ field }) => (
                <FormField label="Method" help="HEAD loads no body, so it cannot check a keyword.">
                  <Select value={field.value} onValueChange={field.onChange} options={methodOptions} />
                </FormField>
              )}
            />
            <FormField
              label="Expected status"
              help="Status codes and ranges, comma separated, for example 200-399,418."
              error={err("http.expectedStatus")}
            >
              <Input
                mono
                placeholder="200-399"
                {...form.register("http.expectedStatus", { validate: (v) => expectedStatusError(v) ?? true })}
              />
            </FormField>
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <FormField
              label="Keyword"
              help={method === "HEAD" ? "Not with HEAD." : "Optional text searched in the first 1 MiB of the answer (case-sensitive)."}
              error={err("http.keyword")}
            >
              <Input
                disabled={method === "HEAD"}
                {...form.register("http.keyword", {
                  validate: (v) => new TextEncoder().encode(v).length <= 200 || "Use at most 200 bytes.",
                })}
              />
            </FormField>
            <Controller
              control={form.control}
              name="http.keywordMode"
              render={({ field }) => (
                <FormField label="Keyword rule">
                  <Select
                    value={field.value}
                    onValueChange={field.onChange}
                    options={keywordModeOptions}
                    disabled={method === "HEAD" || keyword === ""}
                  />
                </FormField>
              )}
            />
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <FormField label="Slowest allowed answer (ms)" help="A slower answer fails the check. 0: off." error={err("http.maxResponseMs")}>
              <Input
                type="number"
                inputMode="numeric"
                min={0}
                max={60000}
                {...form.register("http.maxResponseMs", { valueAsNumber: true, validate: whole(0, 60000) })}
              />
            </FormField>
            <FormField
              label="Host header"
              help={managed ? follows : "Optional Host header to send instead of the host of the URL."}
              error={err("http.hostHeader")}
            >
              <Input
                mono
                placeholder="shop.example.com"
                readOnly={managed}
                className={cn(managed && readOnlyClass)}
                {...form.register("http.hostHeader")}
              />
            </FormField>
          </div>
          <Controller
            control={form.control}
            name="http.followRedirects"
            render={({ field }) => (
              <SwitchRow
                label="Follow redirects"
                help={managed ? follows : "Follows up to 5 redirects and checks the last answer."}
                checked={field.value}
                onChange={field.onChange}
                disabled={managed}
              />
            )}
          />
          <Controller
            control={form.control}
            name="http.verifyTls"
            render={({ field }) => (
              <SwitchRow
                label="Verify the certificate"
                help={managed ? follows : "Checks the certificate of an https URL. Turn off for self-signed certificates."}
                checked={field.value}
                onChange={field.onChange}
                disabled={managed}
              />
            )}
          />
        </Section>
      )}

      {type === "http" && (
        <Section
          title="Headers and login"
          description="Sent with every check. Secret values are stored encrypted and never shown again; they only go to the server of the URL, never to another server after a redirect."
        >
          <FormField
            label="Request headers"
            help="At most 20. For an API key add a header such as X-Api-Key and turn on Secret."
            error={err("http.headers")}
          >
            <div className="space-y-2">
              {headers.fields.map((f, i) => {
                const row = headerRows?.[i];
                const stored = Boolean(row?.secret && row.stored);
                return (
                  <div key={f.id} className="grid gap-2 sm:grid-cols-[minmax(0,12rem)_minmax(0,1fr)_auto_auto] sm:items-center">
                    <Input mono aria-label={`Header ${i + 1} name`} placeholder="X-Api-Key" {...form.register(`http.headers.${i}.name`)} />
                    <Input
                      mono
                      aria-label={`Header ${i + 1} value`}
                      type={row?.secret ? "password" : "text"}
                      autoComplete="off"
                      placeholder={stored ? "Stored: leave empty to keep" : "Value"}
                      {...form.register(`http.headers.${i}.value`)}
                    />
                    <Controller
                      control={form.control}
                      name={`http.headers.${i}.secret`}
                      render={({ field }) => (
                        <label className="flex items-center gap-2 text-[13px]">
                          <Switch
                            checked={field.value}
                            onCheckedChange={(v) => {
                              field.onChange(v);
                              // a value that is no longer secret must be entered again
                              if (!v) form.setValue(`http.headers.${i}.stored`, false, { shouldDirty: true });
                            }}
                            aria-label={`Header ${i + 1} is secret`}
                          />
                          Secret
                        </label>
                      )}
                    />
                    <Button variant="ghost" size="icon" aria-label={`Remove header ${i + 1}`} onClick={() => headers.remove(i)}>
                      <Trash2 aria-hidden />
                    </Button>
                  </div>
                );
              })}
              {headers.fields.length < 20 && (
                <Button variant="secondary" size="sm" onClick={() => headers.append({ name: "", value: "", secret: false, stored: false })}>
                  <Plus aria-hidden />
                  Add header
                </Button>
              )}
            </div>
          </FormField>
          <div className="grid gap-4 sm:grid-cols-2">
            <FormField label="Basic auth user" help="Optional user name for HTTP basic auth." error={err("http.basicUser")}>
              <Input autoComplete="off" {...form.register("http.basicUser")} />
            </FormField>
            <FormField
              label="Basic auth password"
              help={basicStored && basicUser ? "Stored. Leave empty to keep it." : "Stored encrypted, never shown again."}
              error={err("http.basicPassword")}
            >
              <Input
                type="password"
                autoComplete="new-password"
                disabled={!basicUser}
                placeholder={basicStored && basicUser ? "••••••••" : ""}
                {...form.register("http.basicPassword")}
              />
            </FormField>
          </div>
        </Section>
      )}

      {type === "traffic" && (
        <Section
          title="Traffic drop"
          description="Every 5 minutes compares the requests of the host in the last 60 minutes with the same 60 minutes on each of the previous 7 days (their average). Needs analytics storage; without it the check stays unknown."
        >
          <div className="grid gap-4 sm:grid-cols-2">
            <FormField label="Minimum share (%)" help="Fails below this share of the usual traffic, 1 to 99." error={err("traffic.minPercent")}>
              <Input
                type="number"
                inputMode="numeric"
                min={1}
                max={99}
                {...form.register("traffic.minPercent", { valueAsNumber: true, validate: whole(1, 99) })}
              />
            </FormField>
            <FormField
              label="Minimum usual traffic (requests per hour)"
              help="Hours with less usual traffic are not judged."
              error={err("traffic.minBaseline")}
            >
              <Input
                type="number"
                inputMode="numeric"
                min={1}
                max={10000000}
                {...form.register("traffic.minBaseline", { valueAsNumber: true, validate: whole(1, 10000000) })}
              />
            </FormField>
          </div>
        </Section>
      )}

      {type === "tcp" && (
        <Section title="TCP port">
          <div className="grid gap-4 sm:grid-cols-[1fr_10rem]">
            <FormField label="Host" required help={managed ? follows : "IP address or host name."} error={err("tcp.host")}>
              <Input
                mono
                placeholder="192.0.2.10"
                readOnly={managed}
                className={cn(managed && readOnlyClass)}
                {...form.register("tcp.host", { validate: required("a host") })}
              />
            </FormField>
            <FormField label="Port" required error={err("tcp.port")}>
              <Input
                type="number"
                inputMode="numeric"
                min={1}
                max={65535}
                placeholder="5432"
                readOnly={managed}
                className={cn(managed && readOnlyClass)}
                {...form.register("tcp.port", {
                  setValueAs: (v: string | number | null) => (v === "" || v === null ? null : Number(v)),
                  validate: whole(1, 65535, "a port"),
                })}
              />
            </FormField>
          </div>
        </Section>
      )}

      {type === "ping" && (
        <Section title="Ping">
          <FormField label="Host" required help="IP address or host name." error={err("ping.host")}>
            <Input mono placeholder="192.0.2.10" {...form.register("ping.host", { validate: required("a host") })} />
          </FormField>
        </Section>
      )}

      {type === "cert" && (
        <Section title="Certificate">
          <div className="grid gap-4 sm:grid-cols-[1fr_10rem]">
            <FormField label="Host" required help="IP address or host name to connect to." error={err("cert.host")}>
              <Input mono placeholder="shop.example.com" {...form.register("cert.host", { validate: required("a host") })} />
            </FormField>
            <FormField label="Port" required error={err("cert.port")}>
              <Input
                type="number"
                inputMode="numeric"
                min={1}
                max={65535}
                {...form.register("cert.port", { valueAsNumber: true, validate: whole(1, 65535, "a port") })}
              />
            </FormField>
          </div>
          <div className="grid gap-4 sm:grid-cols-[1fr_10rem]">
            <FormField label="Server name" help="Name sent in the TLS handshake (SNI). Empty: the host." error={err("cert.serverName")}>
              <Input mono placeholder="shop.example.com" {...form.register("cert.serverName")} />
            </FormField>
            <FormField label="Minimum days left" help="Fails when fewer days are left." error={err("cert.days")}>
              <Input
                type="number"
                inputMode="numeric"
                min={1}
                max={365}
                {...form.register("cert.days", { valueAsNumber: true, validate: whole(1, 365) })}
              />
            </FormField>
          </div>
          <Controller
            control={form.control}
            name="cert.verify"
            render={({ field }) => (
              <SwitchRow
                label="Verify the certificate"
                help="Checks the chain and the name. Turn off to watch only the expiry of a self-signed certificate."
                checked={field.value}
                onChange={field.onChange}
              />
            )}
          />
        </Section>
      )}

      {type === "passive" && (
        <Section
          title="Traffic"
          description="Checked every minute from the requests nginx passes to the upstream. A window with fewer requests than the minimum, or no traffic, counts as passed."
        >
          <div className="grid gap-4 sm:grid-cols-3">
            <FormField
              label="Error rate (%)"
              help="Fails when at least this share of the upstream requests fails (5xx or no answer)."
              error={err("passive.errorRatePercent")}
            >
              <Input
                type="number"
                inputMode="numeric"
                min={5}
                max={100}
                {...form.register("passive.errorRatePercent", { valueAsNumber: true, validate: whole(5, 100) })}
              />
            </FormField>
            <FormField label="Minimum requests" help="Only judge a window with at least this many requests." error={err("passive.minRequests")}>
              <Input
                type="number"
                inputMode="numeric"
                min={1}
                max={100000}
                {...form.register("passive.minRequests", { valueAsNumber: true, validate: whole(1, 100000) })}
              />
            </FormField>
            <FormField label="Window (minutes)" help="Length of the window, 1 to 60." error={err("passive.windowMinutes")}>
              <Input
                type="number"
                inputMode="numeric"
                min={1}
                max={60}
                {...form.register("passive.windowMinutes", { valueAsNumber: true, validate: whole(1, 60) })}
              />
            </FormField>
          </div>
        </Section>
      )}

      {showLocations && (
        <Section title="Locations" description="Where the check runs. Checks from several instances tell an outage of the target from a problem of one network.">
          <Controller
            control={form.control}
            name="checkFrom"
            rules={{
              validate: (v, all) => {
                if (!canCheckFrom(all.type) || v.mode !== "selected") return true;
                if (v.instances.length === 0) return "Tick at least one instance.";
                return v.instances.length <= maxLocations || `Tick at most ${maxLocations} instances.`;
              },
            }}
            render={({ field }) => <CheckFromField value={field.value} onChange={field.onChange} error={err("checkFrom")} />}
          />
          {checkFromMode !== "local" && (
            <Controller
              control={form.control}
              name="downRule"
              render={({ field }) => <DownRuleField value={field.value} onChange={field.onChange} />}
            />
          )}
        </Section>
      )}

      <Section title="Checks and notification">
        {type === "passive" ? (
          <p className="text-[13px] text-muted">Traffic checks run every 60 seconds.</p>
        ) : type === "traffic" ? (
          <p className="text-[13px] text-muted">Traffic drop checks run every 5 minutes.</p>
        ) : (
          <div className="grid gap-4 sm:grid-cols-2">
            <FormField label="Interval (seconds)" required help="Time between checks, 20 to 86400." error={err("interval")}>
              <Input
                type="number"
                inputMode="numeric"
                min={20}
                max={86400}
                {...form.register("interval", { valueAsNumber: true, validate: whole(20, 86400) })}
              />
            </FormField>
            <FormField label="Timeout (seconds)" required help="1 to 60, and shorter than the interval." error={err("timeout")}>
              <Input
                type="number"
                inputMode="numeric"
                min={1}
                max={60}
                {...form.register("timeout", {
                  valueAsNumber: true,
                  validate: (v, all) => {
                    const r = whole(1, 60)(v);
                    if (r !== true) return r;
                    return v < all.interval || "Must be shorter than the interval.";
                  },
                })}
              />
            </FormField>
          </div>
        )}
        <div className="grid gap-4 sm:grid-cols-2">
          <FormField
            label="Failed checks before down"
            required
            help="Failed checks in a row before the monitor is down and an incident opens, 1 to 10."
            error={err("threshold")}
          >
            <Input
              type="number"
              inputMode="numeric"
              min={1}
              max={10}
              {...form.register("threshold", { valueAsNumber: true, validate: whole(1, 10) })}
            />
          </FormField>
          <Controller
            control={form.control}
            name="severity"
            render={({ field }) => (
              <FormField label="Severity" help="Critical: sent at once, also during quiet hours.">
                <Select value={field.value} onValueChange={field.onChange} options={severityOptions} />
              </FormField>
            )}
          />
        </div>
      </Section>

      <div ref={alertRef} className="scroll-mt-4">
        <ProblemAlert problem={mapped?.alert ?? null} fields={[]} />
      </div>

      <div className="sticky bottom-0 z-10 -mx-4 flex flex-wrap items-center justify-end gap-2 border-t border-line bg-canvas/95 px-4 py-3 backdrop-blur sm:mx-0 sm:rounded-xl sm:border sm:bg-surface/95">
        <Button asChild variant="secondary">
          <Link to={cancelTo}>Cancel</Link>
        </Button>
        <Button type="submit" pending={pending}>
          {monitor ? "Save monitor" : "Create monitor"}
        </Button>
      </div>
    </form>
  );
}
