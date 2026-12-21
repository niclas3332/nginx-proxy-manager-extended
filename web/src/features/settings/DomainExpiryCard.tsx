import { useQuery } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import { useId, useState } from "react";
import { Controller, useForm } from "react-hook-form";
import { clientFor, unwrap, type Problem } from "../../api/client";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Badge, type BadgeTone } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { Skeleton } from "../../components/ui/skeleton";
import { Switch } from "../../components/ui/switch";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { formatDateTime } from "../../lib/format";
import { fieldErrors, toProblem } from "../../lib/problem";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";
import { useCan } from "../auth/useMe";
import { FleetSettings, useFleetAll, type ApplySpec, type SettingField } from "../fleet/FleetSettings";
import { ikey, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";
import { useLiveFleet } from "../fleet/lists";
import { onOff } from "../fleet/settingsOverview";
import { dedupeDomains } from "../fleet/merge";
import { CRITICAL_DAYS, expiryText, type DomainItem, type DomainList } from "../dashboard/attention/domains";

type DomainSettings = Omit<components["schemas"]["DomainSettingsBody"], "$schema">;

export const PRIVACY_NOTE = "npme sends your domain names to the public RDAP servers of their registries once a day.";

/** Most warn days (internal/domainexp maxWarnDays). */
const MAX_WARN_DAYS = 180;

/** The domain expiry settings of an instance (hosts:read on all hosts). */
function useDomainSettings(inst: InstanceRef, enabled: boolean) {
  return useQuery({
    queryKey: ikey(inst, qk.domainExpirySettings),
    enabled,
    queryFn: async ({ signal }): Promise<DomainSettings> => {
      const b = unwrap(await clientFor(inst).GET("/api/v1/settings/domains", { signal }));
      return { enabled: b.enabled, warn_days: b.warn_days };
    },
    staleTime: 5 * 60_000,
  });
}

/**
 * The registrable domains of an instance's hosts with their expiry. pollUntil (unix ms): refetch every 5 s until
 * then (a check runs in the background).
 */
export function useDomainExpiry(inst: InstanceRef, enabled: boolean, pollUntil = 0) {
  return useQuery({
    queryKey: ikey(inst, qk.domainExpiry),
    enabled,
    queryFn: async ({ signal }): Promise<DomainList> => unwrap(await clientFor(inst).GET("/api/v1/domains/expiry", { signal })),
    refetchInterval: () => (Date.now() < pollUntil ? 5_000 : 5 * 60_000),
  });
}

const stateNames: Record<DomainItem["state"], { label: string; tone: BadgeTone }> = {
  ok: { label: "Known", tone: "ok" },
  unknown: { label: "Unknown", tone: "neutral" },
  not_found: { label: "Not found", tone: "warn" },
  error: { label: "Check failed", tone: "warn" },
  pending: { label: "Not checked yet", tone: "neutral" },
};

/** A row of the table: warn = warn_days of its instance, instances = names under All (else undefined). */
type DomainRow = DomainItem & { warn: number; instances?: string[] };

function DomainTable({ rows }: { rows: DomainRow[] }) {
  if (rows.length === 0) return <p className="text-[13px] text-muted">No hosts with a domain yet.</p>;
  const several = rows.some((r) => r.instances);
  return (
    <Table>
      <THead>
        <tr>
          <TH>Domain</TH>
          <TH>Expires</TH>
          {several && <TH className="hidden sm:table-cell">Instances</TH>}
          <TH className="hidden sm:table-cell">Registrar</TH>
          <TH className="hidden md:table-cell">Checked</TH>
        </tr>
      </THead>
      <TBody>
        {rows.map((d) => {
          const st = stateNames[d.state] ?? { label: d.state, tone: "neutral" as const };
          const days = d.days_left;
          return (
            <TR key={d.domain}>
              <TD className="max-w-56">
                <span className="block truncate font-mono text-[13px]">{d.domain}</span>
                <span className="block text-xs text-muted">
                  {(d.hosts?.length ?? 0) === 1 ? "1 host" : `${d.hosts?.length ?? 0} hosts`}
                </span>
              </TD>
              <TD className="text-[13px]">
                {d.expires_at ? (
                  <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                    <span className="whitespace-nowrap">{formatDateTime(d.expires_at)}</span>
                    {days !== undefined && (
                      <Badge tone={days <= CRITICAL_DAYS ? "danger" : days <= d.warn ? "warn" : "neutral"}>{expiryText(days)}</Badge>
                    )}
                  </span>
                ) : (
                  <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                    <Badge tone={st.tone}>{st.label}</Badge>
                    {d.note && <span className="text-xs text-muted">{d.note}</span>}
                  </span>
                )}
                {d.expires_at && d.state === "error" && d.note && <span className="mt-0.5 block text-xs text-muted">Last check failed: {d.note}</span>}
              </TD>
              {several && <TD className="hidden max-w-48 text-[13px] sm:table-cell">{(d.instances ?? []).join(", ")}</TD>}
              <TD className="hidden max-w-40 text-[13px] sm:table-cell">
                <span className="block truncate">{d.registrar || "–"}</span>
              </TD>
              <TD className="hidden text-[13px] whitespace-nowrap text-muted md:table-cell">{d.checked_at ? formatDateTime(d.checked_at) : "–"}</TD>
            </TR>
          );
        })}
      </TBody>
    </Table>
  );
}

/** The domains of every instance (get-fleet-live list-domain-expiry), one row per domain with the instances naming it. */
function FleetDomainTable() {
  const lists = useLiveFleet<DomainList>("list-domain-expiry", {}, (b) => [b as DomainList], { key: qk.domainExpiry, refetchInterval: 5 * 60_000 }).query;
  return (
    <QueryState query={lists} loading={<Skeleton className="h-24" />}>
      {(ls) => {
        const warn = new Map<string, number>();
        const items = ls.flatMap((l) =>
          (l.items ?? []).map((d) => {
            const key = d.domain.toLowerCase();
            warn.set(key, Math.max(warn.get(key) ?? 0, l.warn_days));
            return { ...d, _instance: l._instance, _instanceName: l._instanceName };
          }),
        );
        const rows = dedupeDomains(items)
          .sort((a, b) => a.domain.localeCompare(b.domain))
          .map((d) => ({ ...d, warn: warn.get(d.domain.toLowerCase()) ?? 0, instances: d.instances.map((i) => i.name) }));
        return <DomainTable rows={rows} />;
      }}
    </QueryState>
  );
}

function SettingsForm({ saved, readOnly, canCheck }: { saved: DomainSettings; readOnly: boolean; canCheck: boolean }) {
  const inst = useInstance();
  const form = useForm<DomainSettings>({ defaultValues: saved });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [checkProblem, setCheckProblem] = useState<Problem | null>(null);
  const [pending, setPending] = useState(false);
  const [checking, setChecking] = useState(false);
  const [pollUntil, setPollUntil] = useState(0);
  // The settings have no updated_at; their values are the version.
  const guard = useStaleGuard(form, JSON.stringify(saved), () => saved, pending);
  const list = useDomainExpiry(inst, true, pollUntil);
  const serverErrors = problem ? fieldErrors(problem) : {};
  const id = useId();

  const submit = form.handleSubmit(async (v) => {
    setProblem(null);
    setPending(true);
    try {
      unwrap(await clientFor(inst).PUT("/api/v1/settings/domains", { body: { enabled: v.enabled, warn_days: v.warn_days } }));
      form.reset(v);
      toast({ title: "Domain expiry settings saved" });
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
      await Promise.all([invalidateFor(inst, qk.domainExpirySettings), invalidateFor(inst, qk.domainExpiry)]);
    }
  });

  const check = async () => {
    setCheckProblem(null);
    setChecking(true);
    try {
      unwrap(await clientFor(inst).POST("/api/v1/domains/expiry/check"));
      toast({ title: "Checking every domain", description: "The list updates as the answers arrive." });
      setPollUntil(Date.now() + 60_000);
      await invalidateFor(inst, qk.domainExpiry);
    } catch (e) {
      setCheckProblem(toProblem(e));
    } finally {
      setChecking(false);
    }
  };

  return (
    <div className="space-y-5">
      <form noValidate onSubmit={submit} className="space-y-5">
        {guard.stale && <StaleNote what="configuration" onReload={guard.reload} />}
        <fieldset disabled={readOnly} className="min-w-0 space-y-5">
          <div className="flex items-start justify-between gap-4">
            <div className="min-w-0">
              <label htmlFor={id} className="text-sm font-medium">
                Check the domain expiry
              </label>
              <p id={`${id}-help`} className="mt-0.5 text-[13px] text-muted">
                {PRIVACY_NOTE}
              </p>
            </div>
            <Controller
              control={form.control}
              name="enabled"
              render={({ field }) => <Switch id={id} checked={field.value} onCheckedChange={field.onChange} aria-describedby={`${id}-help`} className="mt-0.5" />}
            />
          </div>
          <FormField
            label="Warn days"
            required
            error={form.formState.errors.warn_days?.message ?? serverErrors.warn_days}
            help={`A notification (event: Domain expiring) and the dashboard warn this many days before a domain expires (1 to ${MAX_WARN_DAYS}).`}
          >
            <Input
              type="number"
              inputMode="numeric"
              min={1}
              max={MAX_WARN_DAYS}
              className="sm:max-w-40"
              {...form.register("warn_days", {
                valueAsNumber: true,
                validate: (n) => (Number.isInteger(n) && n >= 1 && n <= MAX_WARN_DAYS) || `Enter a whole number from 1 to ${MAX_WARN_DAYS}.`,
              })}
            />
          </FormField>
        </fieldset>
        <ProblemAlert problem={problem} fields={["warn_days"]} />
        {readOnly ? (
          <p className="text-[13px] text-muted">You can see these settings, but changing them needs the settings:write permission.</p>
        ) : (
          <div className="flex flex-wrap items-center gap-2">
            <Button type="submit" pending={pending} disabled={!form.formState.isDirty}>
              Save domain expiry settings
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
      <div className="space-y-3 border-t border-line pt-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="text-sm font-medium">Domains of your hosts</p>
          {canCheck && (
            <Button variant="secondary" size="sm" onClick={check} pending={checking} disabled={!saved.enabled}>
              <RefreshCw aria-hidden />
              Check now
            </Button>
          )}
        </div>
        {!saved.enabled && <p className="text-[13px] text-muted">The check is off: the dates below are from the last check and are not updated.</p>}
        <ProblemAlert problem={checkProblem} />
        <QueryState query={list} loading={<Skeleton className="h-24" />}>
          {(l) => <DomainTable rows={(l.items ?? []).map((d) => ({ ...d, warn: l.warn_days }))} />}
        </QueryState>
      </div>
    </div>
  );
}

/** The values of every instance under All; both are the same kind of choice on every instance. */
const fleetFields: SettingField<DomainSettings>[] = [
  { label: "Check the domain expiry", text: (s) => onOff(s.enabled), shared: true },
  { label: "Warn days", text: (s) => `${s.warn_days} days`, shared: true },
];

const fleetApply: ApplySpec<DomainSettings> = {
  scope: "settings:write",
  put: async (inst, _target, s) => {
    try {
      unwrap(await clientFor(inst).PUT("/api/v1/settings/domains", { body: { enabled: s.enabled, warn_days: s.warn_days } }));
    } finally {
      await Promise.all([invalidateFor(inst, qk.domainExpirySettings), invalidateFor(inst, qk.domainExpiry)]);
    }
  },
};

/** The settings, "Check now" and the domains of one instance. */
function DomainExpiryBody() {
  const can = useCan();
  const inst = useInstance();
  const settings = useDomainSettings(inst, can("hosts:read", "*"));
  return (
    <QueryState query={settings} loading={<Skeleton className="h-40" />}>
      {(s) => <SettingsForm saved={s} readOnly={!can("settings:write", "*")} canCheck={can("hosts:write", "*")} />}
    </QueryState>
  );
}

/** Settings → Domain expiry: the RDAP check of the registrable domains of the hosts, warn days, "Check now". */
export function DomainExpiryCard() {
  // All on a controller: the settings of every instance and the domains of every instance.
  const all = useFleetAll();
  return (
    <Card>
      <CardHeader
        title="Domain expiry"
        description="Warns before the registration of a domain of your hosts runs out. Registries that publish no expiry date (for example .de) show as unknown. Saved changes are recorded in the audit log."
      />
      <CardContent className="space-y-5">
        <FleetSettings op="get-domain-expiry-settings" queryKey={qk.domainExpirySettings} what="domain expiry settings" fields={fleetFields} apply={fleetApply}>
          <DomainExpiryBody />
        </FleetSettings>
        {all && (
          <div className="space-y-3 border-t border-line pt-5">
            <p className="text-sm font-medium">Domains of your hosts</p>
            <FleetDomainTable />
          </div>
        )}
      </CardContent>
    </Card>
  );
}
