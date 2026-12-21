import { useMutation } from "@tanstack/react-query";
import { BarChart3, Info, TriangleAlert } from "lucide-react";
import { useState } from "react";
import { Controller, useForm } from "react-hook-form";
import { clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Checkbox } from "../../components/ui/checkbox";
import { Input } from "../../components/ui/input";
import { RadioCards } from "../../components/ui/radio-cards";
import { Textarea } from "../../components/ui/textarea";
import { toast } from "../../components/ui/toast";
import { privacyLevels } from "../../lib/privacy";
import { fieldErrors, problemCode, toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useCan } from "../auth/useMe";
import { FleetSettings, type ApplySpec, type SettingField } from "../fleet/FleetSettings";
import { ikey, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";
import { listText, onOff } from "../fleet/settingsOverview";
import { useAnalyticsSettings, type AnalyticsSettings } from "../hosts/api";

/** The shared levels; the global default is marked. */
const levels = privacyLevels.map((l) => (l.value === "anonymize_after" ? { ...l, title: `${l.title} (default)` } : l));

/** How much a level removes from stored rows; same ranks as levelRank in internal/analytics (no_ip and off remove the same). */
const strictness: Record<string, number> = { full: 0, anonymize_after: 1, anonymous: 2, no_ip: 3, off: 3 };

const botOptions = [
  { value: "store", title: "Store bot requests", description: "Search engines, crawlers and scanners are stored; analytics can show or hide them." },
  { value: "drop", title: "Do not store bot requests", description: "Saves space. Bot requests still count in the request counters." },
];

type Values = {
  privacy: string;
  anonymize_days: number;
  raw_retention_days: number;
  bots: string;
  hide_own: boolean;
  hide_special: boolean;
  hide_checks: boolean;
  /** The own list, one entry per line. */
  own_extra: string;
};

/** Limits of the own list (analytics MaxOwnExtra, MaxOwnExtraHosts). */
const MAX_OWN = 100;
const MAX_OWN_HOSTS = 20;

const ownLines = (text: string) =>
  text
    .split(/[\n,]/)
    .map((l) => l.trim())
    .filter((l) => l !== "");

/** Checks the size of the own list; the server checks each entry. */
function ownError(text: string): string | true {
  const lines = ownLines(text);
  if (lines.length > MAX_OWN) return `At most ${MAX_OWN} entries.`;
  const names = lines.filter((l) => !/^[0-9a-fA-F:.]+(\/\d{1,3})?$/.test(l)).length;
  if (names > MAX_OWN_HOSTS) return `At most ${MAX_OWN_HOSTS} host names.`;
  return true;
}

/** The PUT body of the form values. */
function toBody(v: Values) {
  return {
    privacy: v.privacy,
    anonymize_days: v.anonymize_days,
    raw_retention_days: v.raw_retention_days,
    bots: v.bots,
    hide: { own: v.hide_own, special: v.hide_special, checks: v.hide_checks },
    own_extra: ownLines(v.own_extra),
  };
}

const hideOptions: { name: "hide_own" | "hide_special" | "hide_checks"; label: string }[] = [
  { name: "hide_own", label: "Own addresses — fleet servers, allow-list entries and the list below" },
  { name: "hide_special", label: "Special addresses — private, loopback, link-local and CGNAT ranges" },
  { name: "hide_checks", label: "npme's own checks — uptime probes and health checks" },
];

const dayRules = (what: string) => ({
  valueAsNumber: true as const,
  validate: (v: number) => (Number.isInteger(v) && v >= 1 && v <= 3650) || `Enter ${what} between 1 and 3650 days.`,
});

/** What a save would remove from stored data; empty when the change only affects new requests. */
function losses(saved: AnalyticsSettings, next: Values): string[] {
  const out: string[] = [];
  const from = strictness[saved.privacy] ?? 0;
  const to = strictness[next.privacy] ?? 0;
  if (to > from) {
    const global = "for hosts that use the global level";
    if (next.privacy === "anonymize_after") out.push(`Full IP addresses older than ${next.anonymize_days} days are shortened ${global}.`);
    else if (next.privacy === "anonymous") out.push(`All stored full IP addresses are shortened to their network ${global}.`);
    else out.push(`All stored IP addresses are removed ${global}.`);
  }
  // The days also apply to hosts that chose "Shorten after some days" themselves.
  if (next.anonymize_days < saved.anonymize_days) {
    out.push(
      `Full IP addresses older than ${next.anonymize_days} days (instead of ${saved.anonymize_days}) are shortened for hosts that use the “Shorten IP addresses after some days” level.`,
    );
  }
  if (next.raw_retention_days < saved.raw_retention_days) {
    out.push(`Single requests older than ${next.raw_retention_days} days are deleted (only the totals stay).`);
  }
  return out;
}

const toValues = (s: AnalyticsSettings): Values => ({
  privacy: s.privacy,
  anonymize_days: s.anonymize_days,
  raw_retention_days: s.raw_retention_days,
  bots: s.bots,
  // An instance without the setting hides everything (the defaults).
  hide_own: s.hide?.own ?? true,
  hide_special: s.hide?.special ?? true,
  hide_checks: s.hide?.checks ?? true,
  own_extra: (s.own_extra ?? []).join("\n"),
});

function SettingsForm({ saved, readOnly }: { saved: AnalyticsSettings; readOnly: boolean }) {
  const form = useForm<Values>({ defaultValues: toValues(saved) });
  // The settings have no updated_at; their values are the version.
  const guard = useStaleGuard(form, JSON.stringify(toValues(saved)), () => toValues(saved));
  const [confirm, setConfirm] = useState<{ values: Values; lost: string[] } | null>(null);

  const inst = useInstance();
  const save = useMutation({
    mutationFn: async (v: Values) => unwrap(await clientFor(inst).PUT("/api/v1/settings/analytics", { body: toBody(v) })),
    onSuccess: (s) => {
      queryClient.setQueryData(ikey(inst, qk.analyticsSettings), s);
      // The overview of every instance (Settings under All) lives under the same key.
      void queryClient.invalidateQueries({ queryKey: [...qk.analyticsSettings, "fleet"] });
      form.reset(toValues(s));
      // Analytics answers depend on the retention (which ranges still have single requests).
      void invalidateFor(inst, qk.analytics);
      toast({ title: "Analytics settings saved" });
    },
  });
  const problem = save.error ? toProblem(save.error) : null;
  const serverErrors = problem ? fieldErrors(problem) : {};
  const errorOf = (name: keyof Values) => form.formState.errors[name]?.message ?? serverErrors[name];

  const submit = form.handleSubmit((v) => {
    save.reset();
    const lost = losses(saved, v);
    if (lost.length > 0) setConfirm({ values: v, lost });
    else save.mutate(v);
  });

  return (
    <form noValidate onSubmit={submit} className="space-y-6">
      {saved.stored_invalid && (
        <div role="alert" className="flex gap-3 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-3 text-sm">
          <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
          <div>
            <p className="font-medium">Stored settings were unreadable. Nothing is stored until you save them.</p>
            <p className="mt-0.5 text-[13px] text-muted">The form shows the defaults with the level off. Choose your settings and save.</p>
          </div>
        </div>
      )}
      {guard.stale && <StaleNote what="configuration" onReload={guard.reload} />}
      <fieldset disabled={readOnly} className="min-w-0 space-y-6">
        <Controller
          control={form.control}
          name="privacy"
          render={({ field }) => (
            <FormField
              label="Privacy level"
              error={errorOf("privacy")}
              help="Countries are looked up from the full IP address before npme shortens or drops it. Hosts can choose their own level in their Analytics privacy section. Every level, also Off, keeps the request counters for Prometheus (/metrics)."
            >
              <RadioCards value={field.value} onValueChange={field.onChange} options={levels} columns={1} />
            </FormField>
          )}
        />

        <div className="flex gap-3 rounded-lg border border-line bg-raised/50 px-3.5 py-3 text-[13px]">
          <Info className="mt-0.5 size-4 shrink-0 text-accent" aria-hidden />
          <div className="space-y-1">
            <p>
              <span className="font-medium">A stricter level also applies to requests already stored.</span> Their IP addresses are shortened or
              removed within the next hour.
            </p>
            <p className="text-muted">A looser level only applies to new requests. Data that was shortened or removed never comes back.</p>
          </div>
        </div>

        <div className="grid gap-5 sm:grid-cols-2">
          <FormField
            label="Shorten IP addresses after"
            required
            error={errorOf("anonymize_days")}
            help="Days (1 to 3650). Used by the “Shorten IP addresses after some days” level, globally or on hosts that choose it."
          >
            <Input type="number" inputMode="numeric" min={1} max={3650} className="sm:max-w-40" {...form.register("anonymize_days", dayRules("a number"))} />
          </FormField>
          <FormField
            label="Keep single requests for"
            required
            error={errorOf("raw_retention_days")}
            help="Days (1 to 3650). After that only totals stay: per minute for 7 days, per hour for a year, per day forever."
          >
            <Input type="number" inputMode="numeric" min={1} max={3650} className="sm:max-w-40" {...form.register("raw_retention_days", dayRules("a number"))} />
          </FormField>
        </div>

        <Controller
          control={form.control}
          name="bots"
          render={({ field }) => (
            <FormField label="Bots" error={errorOf("bots")} help="npme recognises bots by their user agent.">
              <RadioCards value={field.value} onValueChange={field.onChange} options={botOptions} />
            </FormField>
          )}
        />

        <section aria-labelledby="hide-title" className="space-y-3">
          <div>
            <h3 id="hide-title" className="text-sm font-medium">
              Hide from analytics
            </h3>
            <p className="mt-0.5 text-[13px] text-muted">
              These requests are still stored, but the analytics views leave them out unless you choose “Show” there. A request keeps the class it got when
              it was stored: an address added later does not change older requests.
            </p>
          </div>
          <div className="space-y-2">
            {hideOptions.map((o) => (
              <Controller
                key={o.name}
                control={form.control}
                name={o.name}
                render={({ field }) => (
                  <label className="flex items-start gap-2.5 text-sm">
                    <Checkbox className="mt-0.5" checked={field.value} onCheckedChange={(c) => field.onChange(c === true)} />
                    {o.label}
                  </label>
                )}
              />
            ))}
          </div>
          <FormField
            label="Own addresses"
            error={errorOf("own_extra")}
            help={`One per line: IP addresses, CIDR ranges or host names (a dynamic-DNS name is resolved every 5 minutes). At most ${MAX_OWN} entries, at most ${MAX_OWN_HOSTS} host names. The fleet's servers and the scanner allow list count as own already.`}
          >
            <Textarea mono rows={4} placeholder={"203.0.113.7\n198.51.100.0/24\nhome.example.net"} {...form.register("own_extra", { validate: ownError })} />
          </FormField>
        </section>
      </fieldset>

      <ProblemAlert problem={problem} fields={["privacy", "anonymize_days", "raw_retention_days", "bots", "own_extra"]} />

      {readOnly ? (
        <p className="text-[13px] text-muted">You can see these settings, but changing them needs the settings:write permission.</p>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" pending={save.isPending} disabled={!form.formState.isDirty && !saved.stored_invalid}>
            Save analytics settings
          </Button>
          {form.formState.isDirty && (
            <Button
              variant="ghost"
              onClick={() => {
                form.reset();
                save.reset();
              }}
              disabled={save.isPending}
            >
              Discard changes
            </Button>
          )}
        </div>
      )}

      <ConfirmDialog
        open={confirm !== null}
        onOpenChange={(o) => !o && setConfirm(null)}
        title="Remove stored analytics data?"
        description="Saving these analytics settings changes requests that are already stored. This cannot be undone."
        confirmLabel="Save and remove data"
        destructive
        pending={save.isPending}
        problem={problem}
        onConfirm={() => confirm && save.mutateAsync(confirm.values)}
      >
        <ul className="list-disc space-y-1 pl-5 text-sm">{confirm?.lost.map((l) => <li key={l}>{l}</li>)}</ul>
      </ConfirmDialog>
    </form>
  );
}

/** The values of every instance under All; every one is the same kind of choice on every instance. */
const fleetFields: SettingField<AnalyticsSettings>[] = [
  { label: "Privacy level", text: (s) => privacyLevels.find((l) => l.value === s.privacy)?.title ?? s.privacy, shared: true },
  { label: "Shorten IP addresses after", text: (s) => `${s.anonymize_days} days`, shared: true },
  { label: "Keep single requests for", text: (s) => `${s.raw_retention_days} days`, shared: true },
  { label: "Bots", text: (s) => (s.bots === "drop" ? "not stored" : "stored"), shared: true },
  {
    label: "Hide own / special addresses / npme's checks",
    text: (s) => [s.hide?.own ?? true, s.hide?.special ?? true, s.hide?.checks ?? true].map(onOff).join(" / "),
    shared: true,
  },
  { label: "Own addresses", text: (s) => listText(s.own_extra), shared: true },
];

/** Writes the analytics settings of source to an instance and refreshes its analytics. */
async function putAnalytics(inst: InstanceRef, s: AnalyticsSettings) {
  try {
    unwrap(await clientFor(inst).PUT("/api/v1/settings/analytics", { body: toBody(toValues(s)) }));
  } finally {
    await Promise.all([invalidateFor(inst, qk.analyticsSettings), invalidateFor(inst, qk.analytics)]);
  }
}

const fleetApply: ApplySpec<AnalyticsSettings> = {
  scope: "settings:write",
  put: (inst, _target, s) => putAnalytics(inst, s),
  warn: (target, s) => losses(target, toValues(s)),
};

function AnalyticsSettingsBody() {
  const can = useCan();
  const settings = useAnalyticsSettings();
  const off = problemCode(settings.error) === "analytics_unavailable";
  if (off) return <AnalyticsOff hint={toProblem(settings.error).hint} />;
  return <QueryState query={settings}>{(s) => <SettingsForm saved={s} readOnly={!can("settings:write")} />}</QueryState>;
}

/** Global analytics settings: privacy level, how long single requests are kept, bots. Saving needs settings:write. */
export function AnalyticsSettingsForm() {
  return (
    <Card>
      <CardHeader
        title="Analytics"
        description="What npme stores about each request to your hosts, and for how long. Saved changes are recorded in the audit log."
      />
      <CardContent>
        <FleetSettings op="get-analytics-settings" queryKey={qk.analyticsSettings} what="analytics settings" fields={fleetFields} apply={fleetApply}>
          <AnalyticsSettingsBody />
        </FleetSettings>
      </CardContent>
    </Card>
  );
}

/** Muted note for 503 analytics_unavailable: storage is off or the analytics database failed to open. */
export function AnalyticsOff({ hint }: { hint?: string }) {
  return (
    <div className="flex gap-3 rounded-lg bg-raised/60 px-3.5 py-3 text-sm">
      <BarChart3 className="mt-0.5 size-4 shrink-0 text-muted" aria-hidden />
      <div>
        <p className="font-medium">Analytics are off</p>
        <p className="mt-0.5 text-[13px] text-muted">{hint || "npme stores no requests. The request counters for Prometheus (/metrics) still count."}</p>
      </div>
    </div>
  );
}
