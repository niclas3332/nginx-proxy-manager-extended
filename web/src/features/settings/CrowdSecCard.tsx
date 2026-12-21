import { TriangleAlert } from "lucide-react";
import { useEffect, useId, useState } from "react";
import { qk } from "../../api/keys";
import { Controller, useForm, useWatch, type UseFormReturn } from "react-hook-form";
import type { Problem } from "../../api/client";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Checkbox } from "../../components/ui/checkbox";
import { Input } from "../../components/ui/input";
import { Select } from "../../components/ui/select";
import { Skeleton } from "../../components/ui/skeleton";
import { Switch } from "../../components/ui/switch";
import { toast } from "../../components/ui/toast";
import { formatDateTime, formatRelative } from "../../lib/format";
import { fieldErrors, toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useCan } from "../auth/useMe";
import { FleetSettings, useFleetAll, type ApplySpec, type SettingField } from "../fleet/FleetSettings";
import { InstanceProvider, useInstance } from "../fleet/instance";
import { useLiveFleet } from "../fleet/lists";
import { SwitchInstanceButton } from "../fleet/SelectionHint";
import { listText, onOff } from "../fleet/settingsOverview";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { insecureTransport, saveCrowdSecSettings, skipText, useCrowdSecSettings, useCrowdSecStatus, useSyncCrowdSec, type CrowdSecSettings, type CrowdSecStatus } from "./crowdsec";
import { CrowdSecDecisionsDialog } from "./CrowdSecDecisionsDialog";

const origins = ["crowdsec", "cscli", "CAPI", "lists", "console"];

/** keep = send nothing, replace = send the value, remove = send "" */
type SecretAction = "keep" | "replace" | "remove";

type Provider = "none" | "turnstile" | "hcaptcha";

type Values = {
  enabled: boolean;
  lapi_url: string;
  poll_seconds: number;
  origins: string[];
  key_action: SecretAction;
  key: string;
  machine_id: string;
  machine_password_action: SecretAction;
  machine_password: string;
  appsec_url: string;
  access_log_file: boolean;
  remove_protected: boolean;
  captcha_provider: Provider;
  captcha_site_id: string;
  captcha_secret_action: SecretAction;
  captcha_secret: string;
  captcha_grace_minutes: number;
};

type SecretName = "key" | "machine_password" | "captcha_secret";

const toValues = (s: CrowdSecSettings): Values => ({
  enabled: s.enabled,
  lapi_url: s.lapi_url,
  poll_seconds: s.poll_seconds,
  origins: s.origins ?? [],
  key_action: "keep",
  key: "",
  machine_id: s.machine_id,
  machine_password_action: "keep",
  machine_password: "",
  appsec_url: s.appsec_url,
  access_log_file: s.access_log_file,
  remove_protected: s.remove_protected,
  captcha_provider: (s.captcha_provider || "none") as Provider,
  captcha_site_id: s.captcha_site_id,
  captcha_secret_action: "keep",
  captcha_secret: "",
  captcha_grace_minutes: s.captcha_grace_minutes || 240,
});

const providers = [
  { value: "none", label: "None (captcha decisions are skipped)" },
  { value: "turnstile", label: "Cloudflare Turnstile" },
  { value: "hcaptcha", label: "hCaptcha" },
];

/** The value to send for a secret: undefined keeps the stored one. */
function secretValue(action: SecretAction, value: string): string | undefined {
  if (action === "replace") return value;
  if (action === "remove") return "";
  return undefined;
}

function StatusLine({ s }: { s: CrowdSecStatus }) {
  const tone = s.state === "ok" ? "ok" : s.state === "failing" ? "danger" : "neutral";
  const skipped = Object.entries(s.skipped ?? {}).filter(([, n]) => n > 0);
  return (
    <div className="space-y-1 text-sm">
      <p className="flex flex-wrap items-center gap-2">
        <Badge tone={tone} dot>
          {s.state}
        </Badge>
        <span>
          {s.addresses.toLocaleString()} address{s.addresses === 1 ? "" : "es"}
          {s.ranges > 0 && ` and ${s.ranges.toLocaleString()} range${s.ranges === 1 ? "" : "s"}`} blocked from {s.decisions.toLocaleString()} decision
          {s.decisions === 1 ? "" : "s"}
          {s.captcha > 0 && `, ${s.captcha.toLocaleString()} with captcha`}
        </span>
        <span className="text-muted">{s.last_success_at ? `last success ${formatDateTime(s.last_success_at)}` : "no successful sync yet"}</span>
      </p>
      {s.last_error && <p className="text-danger">Last sync failed: {s.last_error}. The current blocks stay.</p>}
      {s.alerts === "failing" && <p className="text-danger">Pushing scanner blocks failed: {s.alert_error}. npme retries.</p>}
      {s.protected_error && (
        <p className="text-danger">Removing a decision of a never-blocked address failed: {s.protected_error}. npme retries in 5 minutes.</p>
      )}
      {s.protected_removed_24h > 0 && (
        <p className="text-[13px] text-muted">
          {s.protected_removed_24h.toLocaleString()} decision{s.protected_removed_24h === 1 ? "" : "s"} of never-blocked addresses removed in the last 24 hours
        </p>
      )}
      {skipped.length > 0 && (
        <p className="text-[13px] text-muted">Skipped: {skipped.map(([k, n]) => `${n} ${skipText[k] ?? k}`).join(", ")}</p>
      )}
    </div>
  );
}

/** A stored secret: shows set or not set, with Set/Replace and Remove; the value is never shown. */
function SecretField({
  form,
  name,
  label,
  isSet,
  help,
  required,
}: {
  form: UseFormReturn<Values>;
  name: SecretName;
  label: string;
  isSet: boolean;
  help: React.ReactNode;
  required: string;
}) {
  const actionName = (name === "key" ? "key_action" : `${name}_action`) as "key_action" | "machine_password_action" | "captcha_secret_action";
  const action = useWatch({ control: form.control, name: actionName });
  const error = form.formState.errors[name]?.message;
  return (
    <div>
      <p className="mb-1.5 text-sm font-medium">{label}</p>
      {action === "replace" ? (
        <div className="flex max-w-md gap-2">
          <Input
            type="password"
            autoComplete="new-password"
            aria-label={`New ${label.toLowerCase()}`}
            autoFocus
            {...form.register(name, { validate: (v) => v !== "" || form.getValues(actionName) !== "replace" || required })}
          />
          <Button
            type="button"
            variant="ghost"
            onClick={() => {
              form.setValue(actionName, "keep", { shouldDirty: true });
              form.setValue(name, "");
            }}
          >
            Cancel
          </Button>
        </div>
      ) : action === "remove" ? (
        <div className="flex items-center gap-2 text-sm">
          <span>It will be removed.</span>
          <Button type="button" variant="ghost" size="sm" onClick={() => form.setValue(actionName, "keep", { shouldDirty: true })}>
            Undo
          </Button>
        </div>
      ) : (
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <span className="text-muted">{isSet ? "set" : "not set"}</span>
          <Button type="button" variant="secondary" size="sm" onClick={() => form.setValue(actionName, "replace", { shouldDirty: true })}>
            {isSet ? "Replace" : "Set"}
          </Button>
          {isSet && (
            <Button type="button" variant="secondary" size="sm" onClick={() => form.setValue(actionName, "remove", { shouldDirty: true })}>
              Remove
            </Button>
          )}
        </div>
      )}
      {error && <p className="mt-1.5 text-[13px] text-danger">{error}</p>}
      <p className="mt-1.5 text-[13px] text-muted">{help}</p>
    </div>
  );
}

function SwitchRow({ id, label, help, children }: { id: string; label: string; help: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-4">
      <div className="min-w-0">
        <label htmlFor={id} className="text-sm font-medium">
          {label}
        </label>
        <p className="mt-0.5 text-[13px] text-muted">{help}</p>
      </div>
      {children}
    </div>
  );
}

const pickStatus = (b: unknown) => [b as CrowdSecStatus];

/** Sync now of one instance (inside its InstanceProvider). */
function SyncButton() {
  const sync = useSyncCrowdSec();
  return (
    <Button
      variant="secondary"
      size="sm"
      pending={sync.isPending}
      onClick={() =>
        sync.mutate(undefined, {
          onSuccess: () => toast({ title: "Sync started" }),
          onError: (e) => {
            const p = toProblem(e);
            toast({ tone: "danger", title: p.detail ?? "The sync could not start", description: p.hint });
          },
        })
      }
    >
      Sync now
    </Button>
  );
}

/**
 * The CrowdSec state of every instance (get-fleet-live get-crowdsec-status), one row each with its own Sync now and
 * decisions; "Switch" selects that instance (its settings).
 */
function FleetCrowdSecStatus() {
  const can = useCan();
  const { query, instances } = useLiveFleet<CrowdSecStatus>("get-crowdsec-status", {}, pickStatus, { key: qk.crowdsecStatus, refetchInterval: 30_000 });
  return (
    <QueryState query={query} loading={<Skeleton className="h-24" />} isEmpty={() => false}>
      {(items) => {
        const byId = new Map(items.map((x) => [x._instance ?? "local", x]));
        return (
          <div className="space-y-2">
            <p className="text-sm font-medium">Every instance</p>
            <Table>
              <THead>
                <tr>
                  <TH>Instance</TH>
                  <TH>State</TH>
                  <TH className="hidden sm:table-cell">Blocked</TH>
                  <TH className="hidden md:table-cell">Last success</TH>
                  <TH>
                    <span className="sr-only">Actions</span>
                  </TH>
                </tr>
              </THead>
              <TBody>
                {(instances ?? []).map((i) => {
                  const st = byId.get(i.id);
                  const on = st !== undefined && st.state !== "off";
                  const writable = i.ref === null || i.state === "online";
                  return (
                    <TR key={i.id}>
                      <TD>
                        <span className="flex flex-wrap items-baseline gap-x-2">
                          <span className="font-medium">{i.name}</span>
                          <SwitchInstanceButton instance={i.ref} label="Switch" className="text-xs text-accent hover:underline" />
                        </span>
                      </TD>
                      <TD>
                        {st ? (
                          <span className="block">
                            <Badge tone={st.state === "ok" ? "ok" : st.state === "failing" ? "danger" : "neutral"} dot>
                              {st.state}
                            </Badge>
                            {st.last_error && <span className="mt-0.5 block max-w-64 truncate text-xs text-danger" title={st.last_error}>{st.last_error}</span>}
                          </span>
                        ) : (
                          <span className="text-[13px] text-muted">{i.error === "instance_offline" ? "Instance offline" : i.error ? `Unknown (${i.error})` : "Unknown"}</span>
                        )}
                      </TD>
                      <TD className="hidden text-[13px] tabular-nums sm:table-cell">
                        {on ? `${st.addresses.toLocaleString()} addresses${st.ranges > 0 ? `, ${st.ranges.toLocaleString()} ranges` : ""}` : "–"}
                      </TD>
                      <TD className="hidden text-[13px] md:table-cell">{on && st.last_success_at ? formatRelative(st.last_success_at) : "–"}</TD>
                      <TD className="text-right">
                        {on && writable && (
                          <InstanceProvider value={i.ref}>
                            <span className="inline-flex flex-wrap justify-end gap-1.5">
                              {can("scanner:write", "*") && <SyncButton />}
                              <CrowdSecDecisionsDialog />
                            </span>
                          </InstanceProvider>
                        )}
                      </TD>
                    </TR>
                  );
                })}
              </TBody>
            </Table>
          </div>
        );
      }}
    </QueryState>
  );
}

function CrowdSecForm({ saved, readOnly }: { saved: CrowdSecSettings; readOnly: boolean }) {
  const id = useId();
  const can = useCan();
  const inst = useInstance();
  const form = useForm<Values>({ defaultValues: toValues(saved) });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  const guard = useStaleGuard(form, JSON.stringify(toValues(saved)), () => toValues(saved), pending);
  const server = problem ? fieldErrors(problem) : {};
  const errors = form.formState.errors;
  const enabled = useWatch({ control: form.control, name: "enabled" });
  const provider = useWatch({ control: form.control, name: "captcha_provider" });
  const status = useCrowdSecStatus(saved.enabled);
  const sync = useSyncCrowdSec();
  const lapiUrl = useWatch({ control: form.control, name: "lapi_url" });
  const warn = insecureTransport(lapiUrl);
  const submit = form.handleSubmit(async (v) => {
    setProblem(null);
    setPending(true);
    try {
      const res = await saveCrowdSecSettings({
        enabled: v.enabled,
        lapi_url: v.lapi_url.trim(),
        poll_seconds: v.poll_seconds,
        origins: v.origins,
        key: secretValue(v.key_action, v.key),
        machine_id: v.machine_id.trim(),
        machine_password: secretValue(v.machine_password_action, v.machine_password),
        appsec_url: v.appsec_url.trim(),
        access_log_file: v.access_log_file,
        remove_protected: v.remove_protected,
        captcha_provider: v.captcha_provider,
        captcha_site_id: v.captcha_provider === "none" ? "" : v.captcha_site_id.trim(),
        captcha_secret: secretValue(v.captcha_secret_action, v.captcha_secret),
        captcha_grace_minutes: v.captcha_grace_minutes,
      }, inst);
      // Drop the secrets from the form state right after the request.
      form.reset(toValues(res));
      toast({ title: "CrowdSec settings saved" });
    } catch (e) {
      setProblem(toProblem(e));
      form.setValue("key", "");
      form.setValue("machine_password", "");
      form.setValue("captcha_secret", "");
    } finally {
      setPending(false);
    }
  });
  return (
    <div className="space-y-5">
      {saved.enabled && <QueryState query={status} loading={<Skeleton className="h-10" />}>{(s) => <StatusLine s={s} />}</QueryState>}
      {saved.enabled && (
        <div className="flex flex-wrap gap-2">
          {can("scanner:write", "*") && (
            <Button
              variant="secondary"
              pending={sync.isPending}
              onClick={() => sync.mutate(undefined, { onSuccess: () => toast({ title: "Sync started" }) })}
            >
              Sync now
            </Button>
          )}
          <CrowdSecDecisionsDialog />
        </div>
      )}
      <ProblemAlert problem={sync.error ? toProblem(sync.error) : null} />
      <form noValidate onSubmit={submit} className="space-y-5">
        {guard.stale && <StaleNote what="configuration" onReload={guard.reload} />}
        <fieldset disabled={readOnly} className="min-w-0 space-y-5">
          <SwitchRow
            id={`${id}-enabled`}
            label="Block addresses from CrowdSec"
            help="npme pulls ban decisions from the Local API and closes the connection of those addresses, like the scanner blocker."
          >
            <Controller
              control={form.control}
              name="enabled"
              render={({ field }) => <Switch id={`${id}-enabled`} checked={field.value} onCheckedChange={field.onChange} disabled={readOnly} className="mt-0.5" />}
            />
          </SwitchRow>
          <div className="grid gap-5 sm:grid-cols-2">
            <FormField label="Local API URL" error={errors.lapi_url?.message ?? server.lapi_url} help="For example http://crowdsec:8080">
              <Input mono autoComplete="off" {...form.register("lapi_url")} />
            </FormField>
            <FormField label="Seconds between syncs" error={errors.poll_seconds?.message ?? server.poll_seconds} help="10 to 300.">
              <Input
                type="number"
                inputMode="numeric"
                min={10}
                max={300}
                className="sm:max-w-32"
                {...form.register("poll_seconds", {
                  valueAsNumber: true,
                  validate: (v) => (Number.isInteger(v) && v >= 10 && v <= 300) || "Enter a number from 10 to 300.",
                })}
              />
            </FormField>
          </div>
          <SecretField
            form={form}
            name="key"
            label="Bouncer key"
            isSet={saved.key_set}
            required="Enter the key."
            help={
              <>
                From <span className="font-mono">cscli bouncers add npme</span>. Never shown again after saving.
              </>
            }
          />
          <fieldset>
            <legend className="mb-1.5 text-sm font-medium">Decision origins</legend>
            <Controller
              control={form.control}
              name="origins"
              render={({ field }) => (
                <div className="flex flex-wrap gap-x-5 gap-y-2">
                  {origins.map((o) => (
                    <div key={o} className="flex items-center gap-2">
                      <Checkbox
                        id={`${id}-o-${o}`}
                        checked={field.value.includes(o)}
                        onCheckedChange={(c) => field.onChange(c === true ? [...field.value, o] : field.value.filter((x) => x !== o))}
                      />
                      <label htmlFor={`${id}-o-${o}`} className="text-sm">
                        {o}
                      </label>
                    </div>
                  ))}
                </div>
              )}
            />
            <p className="mt-1.5 text-[13px] text-muted">None ticked = all origins.</p>
          </fieldset>

          <div className="space-y-5 border-t border-line pt-5">
            <h3 className="text-sm font-semibold">Report scanner blocks</h3>
            <p className="-mt-3 text-[13px] text-muted">
              With a machine login, npme sends every automatic scanner block to the Local API as an alert with a ban (scenario{" "}
              <span className="font-mono">npme/scanner</span>), so your other bouncers block the address too.
            </p>
            <FormField label="Machine name" error={errors.machine_id?.message ?? server.machine_id} help="Empty: nothing is reported.">
              <Input mono autoComplete="off" className="max-w-md" maxLength={255} {...form.register("machine_id")} />
            </FormField>
            <SecretField
              form={form}
              name="machine_password"
              label="Machine password"
              isSet={saved.machine_password_set}
              required="Enter the password."
              help={
                <>
                  From <span className="font-mono">cscli machines add npme --password &lt;password&gt;</span>.
                </>
              }
            />
            <SwitchRow
              id={`${id}-removeprotected`}
              label="Remove CrowdSec decisions for never-blocked addresses"
              help="Needs the machine login. When a CrowdSec decision bans exactly one address that npme never blocks (your allow list and hostname entries, fleet addresses), npme deletes it at the Local API, so your other bouncers drop it too. At most once per address every 5 minutes. Ranges, trusted proxies and private addresses are never deleted."
            >
              <Controller
                control={form.control}
                name="remove_protected"
                render={({ field }) => (
                  <Switch id={`${id}-removeprotected`} checked={field.value} onCheckedChange={field.onChange} disabled={readOnly} className="mt-0.5" />
                )}
              />
            </SwitchRow>
          </div>

          <div className="space-y-5 border-t border-line pt-5">
            <h3 className="text-sm font-semibold">AppSec (web application firewall)</h3>
            <FormField
              label="AppSec URL"
              error={errors.appsec_url?.message ?? server.appsec_url}
              help={`Hosts with "CrowdSec AppSec" on check every request here (method, address and headers; never the body). Empty: ${saved.appsec_effective_url || "http://<Local API host>:7422/"}. If the check fails or takes longer than 500 ms, the request is allowed.`}
            >
              <Input mono autoComplete="off" className="max-w-md" placeholder="http://crowdsec:7422" {...form.register("appsec_url")} />
            </FormField>
          </div>

          <div className="space-y-5 border-t border-line pt-5">
            <SwitchRow
              id={`${id}-accesslog`}
              label="Write an access log file for CrowdSec"
              help={
                <>
                  Every request goes to <span className="font-mono">{saved.access_log_path || "/data/logs/access.log"}</span> in nginx's combined format with
                  the host in front, so the CrowdSec nginx parser reads it. Share the folder with the CrowdSec container (see README). Works also while
                  blocking is off.
                </>
              }
            >
              <Controller
                control={form.control}
                name="access_log_file"
                render={({ field }) => <Switch id={`${id}-accesslog`} checked={field.value} onCheckedChange={field.onChange} disabled={readOnly} className="mt-0.5" />}
              />
            </SwitchRow>
          </div>

          <div className="space-y-5 border-t border-line pt-5">
            <h3 className="text-sm font-semibold">Captcha</h3>
            <p className="-mt-3 text-[13px] text-muted">
              Addresses with a CrowdSec captcha decision get a check page on proxy, site and app hosts. After they solve it, they are not asked again for the grace
              time.
            </p>
            <Controller
              control={form.control}
              name="captcha_provider"
              render={({ field }) => (
                <FormField label="Provider" error={server.captcha_provider}>
                  <Select value={field.value} onValueChange={(v) => field.onChange(v as Provider)} options={providers} className="sm:max-w-80" />
                </FormField>
              )}
            />
            {provider !== "none" && (
              <>
                <div className="grid gap-5 sm:grid-cols-2">
                  <FormField label="Site key" error={errors.captcha_site_id?.message ?? server.captcha_site_id}>
                    <Input
                      mono
                      autoComplete="off"
                      maxLength={255}
                      {...form.register("captcha_site_id", {
                        validate: (v) => form.getValues("captcha_provider") === "none" || v.trim() !== "" || "Enter the site key.",
                      })}
                    />
                  </FormField>
                  <FormField
                    label="Grace time in minutes"
                    error={errors.captcha_grace_minutes?.message ?? server.captcha_grace_minutes}
                    help="5 to 10080 (7 days)."
                  >
                    <Input
                      type="number"
                      inputMode="numeric"
                      min={5}
                      max={10080}
                      className="sm:max-w-32"
                      {...form.register("captcha_grace_minutes", {
                        valueAsNumber: true,
                        validate: (v) => (Number.isInteger(v) && v >= 5 && v <= 10080) || "Enter a number from 5 to 10080.",
                      })}
                    />
                  </FormField>
                </div>
                <SecretField
                  form={form}
                  name="captcha_secret"
                  label="Secret key"
                  isSet={saved.captcha_secret_set}
                  required="Enter the secret key."
                  help="The secret key of the site at the provider. Never shown again after saving."
                />
              </>
            )}
          </div>
        </fieldset>
        {warn && (
          <p role="status" className="flex gap-2 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-[13px]">
            <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
            The Local API address uses http with a public host name or address: the bouncer key crosses the network in plain text. Use https or a private network.
          </p>
        )}
        {enabled && !saved.enabled && <p className="text-[13px] text-muted">Saving checks the Local API with the key before CrowdSec turns on.</p>}
        <ProblemAlert
          problem={problem}
          fields={["lapi_url", "poll_seconds", "machine_id", "appsec_url", "captcha_provider", "captcha_site_id", "captcha_grace_minutes"]}
        />
        {readOnly ? (
          <p className="text-[13px] text-muted">You can see these settings, but changing them needs the settings:write permission.</p>
        ) : (
          <div className="flex flex-wrap items-center gap-2">
            <Button type="submit" pending={pending} disabled={!form.formState.isDirty}>
              Save
            </Button>
            {form.formState.isDirty && (
              <Button
                variant="ghost"
                onClick={() => {
                  form.reset();
                  setProblem(null);
                }}
                disabled={pending}
              >
                Discard changes
              </Button>
            )}
          </div>
        )}
      </form>
    </div>
  );
}

/**
 * The values of every instance under All. Local API, key, machine login, AppSec, the access log file and the captcha
 * provider (with its secret) belong to each instance; "Apply to all instances" copies the sync interval, the origins,
 * the removal of protected decisions and the captcha grace time. Secrets are never sent.
 */
const fleetFields: SettingField<CrowdSecSettings>[] = [
  { label: "Block addresses from CrowdSec", text: (s) => onOff(s.enabled) },
  { label: "Local API URL", text: (s) => s.lapi_url || "–" },
  { label: "Bouncer key", text: (s) => (s.key_set ? "set" : "not set") },
  { label: "Seconds between syncs", text: (s) => String(s.poll_seconds), shared: true },
  { label: "Decision origins", text: (s) => listText(s.origins, "all"), shared: true },
  { label: "Report scanner blocks (machine)", text: (s) => (s.machine_id ? `${s.machine_id}, password ${s.machine_password_set ? "set" : "not set"}` : "off") },
  { label: "Remove decisions for never-blocked addresses", text: (s) => onOff(s.remove_protected), shared: true },
  { label: "AppSec URL", text: (s) => s.appsec_url || `default (${s.appsec_effective_url || "Local API host, port 7422"})` },
  { label: "Access log file for CrowdSec", text: (s) => onOff(s.access_log_file) },
  { label: "Captcha provider", text: (s) => (s.captcha_provider ? `${s.captcha_provider}, secret ${s.captcha_secret_set ? "set" : "not set"}` : "none") },
  { label: "Captcha grace time", text: (s) => `${s.captcha_grace_minutes || 240} minutes`, shared: true },
];

const fleetApply: ApplySpec<CrowdSecSettings> = {
  scope: "settings:write",
  put: (inst, t, s) =>
    saveCrowdSecSettings(
      {
        enabled: t.enabled,
        lapi_url: t.lapi_url,
        poll_seconds: s.poll_seconds,
        origins: s.origins ?? [],
        machine_id: t.machine_id,
        appsec_url: t.appsec_url,
        access_log_file: t.access_log_file,
        remove_protected: s.remove_protected,
        captcha_provider: (t.captcha_provider || "none") as Provider,
        captcha_site_id: t.captcha_provider ? t.captcha_site_id : "",
        captcha_grace_minutes: s.captcha_grace_minutes || 240,
      },
      inst,
    ),
};

export function CrowdSecBody() {
  const can = useCan();
  const settings = useCrowdSecSettings();
  return (
    <QueryState query={settings} loading={<Skeleton className="h-40" />}>
      {(s) => <CrowdSecForm saved={s} readOnly={!can("settings:write", "*")} />}
    </QueryState>
  );
}

/** Settings card "CrowdSec" (anchor #crowdsec). Under All the state and settings of every instance. */
export function CrowdSecCard() {
  const can = useCan();
  const all = useFleetAll();
  const allowed = can("logs:read", "*");
  // The page loads lazily, so the browser's own anchor jump has nothing to jump to yet.
  useEffect(() => {
    if (allowed && window.location.hash === "#crowdsec") document.getElementById("crowdsec")?.scrollIntoView();
  }, [allowed]);
  if (!allowed) return null;
  return (
    <Card id="crowdsec" className="scroll-mt-20">
      <CardHeader
        title="CrowdSec"
        description="Close the connection of addresses that CrowdSec bans, show captcha decisions a check page, check requests with AppSec, and report scanner blocks back to CrowdSec."
      />
      <CardContent className="space-y-5">
        {all && <FleetCrowdSecStatus />}
        <FleetSettings op="get-crowdsec-settings" queryKey={qk.crowdsecSettings} what="CrowdSec settings" fields={fleetFields} apply={fleetApply}>
          <CrowdSecBody />
        </FleetSettings>
      </CardContent>
    </Card>
  );
}
