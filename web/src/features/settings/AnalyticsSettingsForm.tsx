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
import { Input } from "../../components/ui/input";
import { RadioCards } from "../../components/ui/radio-cards";
import { toast } from "../../components/ui/toast";
import { privacyLevels } from "../../lib/privacy";
import { fieldErrors, problemCode, toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useCan } from "../auth/useMe";
import { ikey, invalidateFor, useInstance } from "../fleet/instance";
import { useAnalyticsSettings, type AnalyticsSettings } from "../hosts/api";

/** The shared levels; the global default is marked. */
const levels = privacyLevels.map((l) => (l.value === "anonymize_after" ? { ...l, title: `${l.title} (default)` } : l));

/** How much a level removes from stored rows; same ranks as levelRank in internal/analytics (no_ip and off remove the same). */
const strictness: Record<string, number> = { full: 0, anonymize_after: 1, anonymous: 2, no_ip: 3, off: 3 };

const botOptions = [
  { value: "store", title: "Store bot requests", description: "Search engines, crawlers and scanners are stored; analytics can show or hide them." },
  { value: "drop", title: "Do not store bot requests", description: "Saves space. Bot requests still count in the request counters." },
];

type Values = { privacy: string; anonymize_days: number; raw_retention_days: number; bots: string };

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
});

function SettingsForm({ saved, readOnly }: { saved: AnalyticsSettings; readOnly: boolean }) {
  const form = useForm<Values>({ defaultValues: toValues(saved) });
  // The settings have no updated_at; their values are the version.
  const guard = useStaleGuard(form, JSON.stringify(toValues(saved)), () => toValues(saved));
  const [confirm, setConfirm] = useState<{ values: Values; lost: string[] } | null>(null);

  const inst = useInstance();
  const save = useMutation({
    mutationFn: async (v: Values) => unwrap(await clientFor(inst).PUT("/api/v1/settings/analytics", { body: v })),
    onSuccess: (s) => {
      queryClient.setQueryData(ikey(inst, qk.analyticsSettings), s);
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
      </fieldset>

      <ProblemAlert problem={problem} fields={["privacy", "anonymize_days", "raw_retention_days", "bots"]} />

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

/** Global analytics settings: privacy level, how long single requests are kept, bots. Saving needs settings:write. */
export function AnalyticsSettingsForm() {
  const can = useCan();
  const settings = useAnalyticsSettings();
  const off = problemCode(settings.error) === "analytics_unavailable";
  return (
    <Card>
      <CardHeader
        title="Analytics"
        description="What npme stores about each request to your hosts, and for how long. Saved changes are recorded in the audit log."
      />
      <CardContent>
        {off ? (
          <AnalyticsOff hint={toProblem(settings.error).hint} />
        ) : (
          <QueryState query={settings}>
            {(s) => <SettingsForm saved={s} readOnly={!can("settings:write")} />}
          </QueryState>
        )}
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
