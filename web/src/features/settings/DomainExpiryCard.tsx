import { useQuery } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import { useState } from "react";
import { clientFor, unwrap, type Problem } from "../../api/client";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Badge, type BadgeTone } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Skeleton } from "../../components/ui/skeleton";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { formatDateTime } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { FfNumber, FfSwitchRow, FleetSaveBar, FleetScope, FleetStale, useFleetForm } from "../fleet/FleetForm";
import { ikey, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";
import { useLiveFleet } from "../fleet/lists";
import { dedupeDomains } from "../fleet/merge";
import { groupNotes, instanceSetLabel, instanceSetText, onInstancesText, type InstanceNote } from "../fleet/notes";
import { CRITICAL_DAYS, expiryText, type DomainItem, type DomainList } from "../dashboard/attention/domains";

type DomainSettings = Omit<components["schemas"]["DomainSettingsBody"], "$schema">;

export const PRIVACY_NOTE = "npme sends your domain names to the public RDAP servers of their registries once a day.";

/** Most warn days (internal/domainexp maxWarnDays). */
const MAX_WARN_DAYS = 180;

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

/** total = number of instances of the list: a domain on every one of them shows "All instances". */
function DomainTable({ rows, total = 1 }: { rows: DomainRow[]; total?: number }) {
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
              {several && (
                <TD className="hidden max-w-48 text-[13px] sm:table-cell" title={(d.instances ?? []).join(", ")}>
                  {instanceSetLabel(d.instances ?? [], total)}
                </TD>
              )}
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
        return <DomainTable rows={rows} total={new Set(ls.map((l) => l._instance ?? "local")).size} />;
      }}
    </QueryState>
  );
}

/** Writes the settings of an instance and refreshes its domains. */
async function putDomainSettings(inst: InstanceRef, v: DomainSettings) {
  try {
    unwrap(await clientFor(inst).PUT("/api/v1/settings/domains", { body: { enabled: v.enabled, warn_days: v.warn_days } }));
  } finally {
    await Promise.all([invalidateFor(inst, qk.domainExpirySettings), invalidateFor(inst, qk.domainExpiry)]);
  }
}

/** The domains of the current instance with "Check now". */
function DomainList({ enabled, canCheck }: { enabled: boolean; canCheck: boolean }) {
  const inst = useInstance();
  const [checkProblem, setCheckProblem] = useState<Problem | null>(null);
  const [checking, setChecking] = useState(false);
  const [pollUntil, setPollUntil] = useState(0);
  const list = useDomainExpiry(inst, true, pollUntil);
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
    <div className="space-y-3 border-t border-line pt-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm font-medium">Domains of your hosts</p>
        {canCheck && (
          <Button variant="secondary" size="sm" onClick={check} pending={checking} disabled={!enabled}>
            <RefreshCw aria-hidden />
            Check now
          </Button>
        )}
      </div>
      {!enabled && <p className="text-[13px] text-muted">The check is off: the dates below are from the last check and are not updated.</p>}
      <ProblemAlert problem={checkProblem} />
      <QueryState query={list} loading={<Skeleton className="h-24" />}>
        {(l) => <DomainTable rows={(l.items ?? []).map((d) => ({ ...d, warn: l.warn_days }))} />}
      </QueryState>
    </div>
  );
}

/** "Check now" on every instance of the form whose check is on. */
function FleetCheckButton({ targets, total }: { targets: { ref: InstanceRef; name: string }[]; total: number }) {
  const [checking, setChecking] = useState(false);
  const [problem, setProblem] = useState<Problem | null>(null);
  const check = async () => {
    setChecking(true);
    setProblem(null);
    const failed: InstanceNote[] = [];
    await Promise.all(
      targets.map(async (t) => {
        try {
          unwrap(await clientFor(t.ref).POST("/api/v1/domains/expiry/check"));
        } catch (e) {
          failed.push({ name: t.name, text: toProblem(e).detail ?? "failed" });
        } finally {
          await invalidateFor(t.ref, qk.domainExpiry);
        }
      }),
    );
    setChecking(false);
    if (failed.length > 0) {
      const where = groupNotes(failed).map((g) => `${instanceSetText(g.names, total)}: ${g.text}`);
      setProblem({ status: 0, code: "check_failed", detail: `The check could not start on ${where.join(" · ")}` });
    }
    else toast({ title: "Checking every domain", description: onInstancesText(targets.map((t) => t.name), total) });
  };
  return (
    <>
      <Button variant="secondary" size="sm" onClick={check} pending={checking} disabled={targets.length === 0}>
        <RefreshCw aria-hidden />
        Check now
      </Button>
      <ProblemAlert problem={problem} className="basis-full" />
    </>
  );
}

/** The settings (of every instance under All), "Check now" and the domains. */
function DomainExpiryBody() {
  const can = useCan();
  const readOnly = !can("settings:write", "*");
  const canCheck = can("hosts:write", "*");
  const form = useFleetForm<DomainSettings, DomainSettings>({
    op: "get-domain-expiry-settings",
    queryKey: qk.domainExpirySettings,
    what: "Domain expiry settings",
    toValues: (b) => ({ enabled: b.enabled, warn_days: b.warn_days }),
    write: (ref, v) => putDomainSettings(ref, v),
    enabled: can("hosts:read", "*"),
    validate: { warn_days: (n) => (Number.isInteger(n) && n >= 1 && n <= MAX_WARN_DAYS ? undefined : `Enter a whole number from 1 to ${MAX_WARN_DAYS}.`) },
  });
  return (
    <QueryState query={form.query} loading={<Skeleton className="h-40" />} isEmpty={() => false}>
      {() => (
        <div className="space-y-5">
          <form noValidate onSubmit={(e) => e.preventDefault()} className="space-y-5">
            <FleetScope form={form} />
            <FleetStale form={form} what="configuration" />
            <fieldset disabled={readOnly} className="min-w-0 space-y-5">
              <FfSwitchRow field={form.field("enabled")} label="Check the domain expiry" help={PRIVACY_NOTE} />
              <FfNumber
                field={form.field("warn_days")}
                label="Warn days"
                required
                min={1}
                max={MAX_WARN_DAYS}
                unit="days"
                help={`A notification (event: Domain expiring) and the dashboard warn this many days before a domain expires (1 to ${MAX_WARN_DAYS}).`}
              />
            </fieldset>
            <FleetSaveBar
              form={form}
              label="Save domain expiry settings"
              readOnly={readOnly}
              readOnlyText="You can see these settings, but changing them needs the settings:write permission."
              fields={["warn_days"]}
            />
          </form>
          {form.scope.multi ? (
            <div className="space-y-3 border-t border-line pt-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-sm font-medium">Domains of your hosts</p>
                {canCheck && <FleetCheckButton targets={form.rows.filter((r) => r.values.enabled)} total={form.scope.total} />}
              </div>
              <FleetDomainTable />
            </div>
          ) : (
            <DomainList enabled={form.rows[0]?.values.enabled ?? false} canCheck={canCheck} />
          )}
        </div>
      )}
    </QueryState>
  );
}

/** Settings → Domain expiry: the RDAP check of the registrable domains of the hosts, warn days, "Check now". */
export function DomainExpiryCard() {
  return (
    <Card>
      <CardHeader
        title="Domain expiry"
        description="Warns before the registration of a domain of your hosts runs out. Registries that publish no expiry date (for example .de) show as unknown. Saved changes are recorded in the audit log."
      />
      <CardContent className="space-y-5">
        <DomainExpiryBody />
      </CardContent>
    </Card>
  );
}
