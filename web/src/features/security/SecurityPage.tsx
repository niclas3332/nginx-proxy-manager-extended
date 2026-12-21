import { ScanSearch, ShieldCheck, TriangleAlert, X } from "lucide-react";
import { useDeferredValue, useId, useMemo, useState, type ReactNode } from "react";
import { useSearchParams } from "react-router";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Input } from "../../components/ui/input";
import { Select } from "../../components/ui/select";
import { Skeleton } from "../../components/ui/skeleton";
import { toast } from "../../components/ui/toast";
import { formatDateTime, formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { clientFor, unwrap, type Problem } from "../../api/client";
import { SettingsButton } from "../settings/SettingsDialog";
import { useCan } from "../auth/useMe";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, type InstanceRef } from "../fleet/instance";
import { useFleetInstances, useSelection, type Tagged } from "../fleet/lists";
import { useReadOnlyInstances } from "../fleet/listUtil";
import { saveSecuritySettings, useScanSecurity, useSecurityFindings, useSecurityOverviews, type FindingFilter, type SecurityOverview } from "./api";
import { FindingsTable } from "./FindingsTable";
import { apiTarget, mergeOverviews, parseTarget, severities } from "./model";
import { SeverityBadge } from "./SeverityBadge";
import { TargetsTable } from "./TargetsTable";

type Min = NonNullable<FindingFilter["min_severity"]>;
const minOptions = [
  { value: "any", label: "Any severity" },
  { value: "low", label: "Low and above" },
  { value: "medium", label: "Medium and above" },
  { value: "high", label: "High and above" },
  { value: "critical", label: "Critical only" },
];
const usageOptions = [
  { value: "any", label: "Any usage" },
  { value: "imported", label: "Imported by your code" },
  { value: "not_imported", label: "Only used by other packages" },
  { value: "unknown", label: "Usage unknown" },
];
const statusOptions = [
  { value: "open", label: "Open" },
  { value: "resolved", label: "Resolved" },
  { value: "all", label: "Open and resolved" },
];

function Banner({ children }: { children: ReactNode }) {
  return (
    <div role="alert" className="mb-5 flex gap-3 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-3 text-sm">
      <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
      <div>{children}</div>
    </div>
  );
}

/** "Turn on scanning" of one instance: keeps its other settings and switches scanning on (settings:write). */
function TurnOnScanning({ instance }: { instance: InstanceRef }) {
  const [pending, setPending] = useState(false);
  const [problem, setProblem] = useState<Problem | null>(null);
  const run = async () => {
    setPending(true);
    setProblem(null);
    try {
      const s = unwrap(await clientFor(instance).GET("/api/v1/settings/security"));
      await saveSecuritySettings({ enabled: true, event_min_severity: s.event_min_severity, event_dev: s.event_dev, exclude_packages: s.exclude_packages ?? [] }, instance);
      toast({ title: "Security scanning turned on", description: "npme scans every site and app now." });
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setPending(false);
    }
  };
  return (
    <>
      <Button size="sm" onClick={run} pending={pending}>
        Turn on scanning
      </Button>
      {problem && <ProblemAlert problem={problem} className="basis-full" />}
    </>
  );
}

/** The warning of one instance's overview; name (several instances shown) starts its headline. */
function Banners({ o, name }: { o: Tagged<SecurityOverview>; name?: string }) {
  const can = useCan();
  const lead = name ? `${name}: ` : "";
  const write = can("settings:write", "*");
  const date = o.last_success_at ? formatDateTime(o.last_success_at) : null;
  return (
    <>
      {o.forced_off ? (
        <Banner>
          <p className="font-medium">{lead}Scanning is turned off by NPME_SECURITY_SCAN=off</p>
          <p className="mt-0.5 text-[13px] text-muted">Nothing is sent to OSV.dev.{date && ` These results are from ${date}.`}</p>
        </Banner>
      ) : o.stored_invalid ? (
        <Banner>
          <p className="font-medium">{lead}Stored settings were unreadable. Scanning is off.</p>
          <p className="mt-0.5 text-[13px] text-muted">Check the security settings and save them.</p>
          {write && (
            <div className="mt-2">
              <SettingsButton kind="security" instance={o._instance}>
                Open security settings
              </SettingsButton>
            </div>
          )}
        </Banner>
      ) : !o.enabled ? (
        <Banner>
          <p className="font-medium">{lead}Scanning is turned off.</p>
          <p className="mt-0.5 text-[13px] text-muted">{date ? `These results are from ${date}.` : "Nothing has been scanned yet."}</p>
          {write && (
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <TurnOnScanning instance={o._instance} />
              <SettingsButton kind="security" instance={o._instance} variant="ghost">
                Settings
              </SettingsButton>
            </div>
          )}
        </Banner>
      ) : o.stale ? (
        <Banner>
          <p className="font-medium">{lead}The last successful scan is older than 3 days.</p>
          <p className="mt-0.5 text-[13px] text-muted">OSV.dev may be unreachable from this instance. The status of each target below shows the error.</p>
        </Banner>
      ) : null}
    </>
  );
}

/** "Scan now" of one instance: rights and the request follow that instance (InstanceProvider). */
function ScanButton({
  label,
  disabled,
  onStarted,
  onError,
}: {
  label: string;
  disabled: boolean;
  onStarted: () => void;
  onError: (e: unknown) => void;
}) {
  const can = useCan();
  const scan = useScanSecurity();
  if (!(can("sites:deploy", "site", "*") || can("apps:deploy", "app", "*"))) return null;
  return (
    <Button
      onClick={() =>
        scan.mutate([], {
          onSuccess: (res) => {
            onStarted();
            const n = (res.targets ?? []).length;
            toast({ title: "Scan started", description: `${n} ${n === 1 ? "target" : "targets"} will be checked in a moment.` });
          },
          onError,
        })
      }
      pending={scan.isPending}
      disabled={disabled}
    >
      <ScanSearch aria-hidden />
      {label}
    </Button>
  );
}

/** /security: scan state of every site and app and their known vulnerabilities (OSV.dev). */
export function SecurityPage() {
  const fleet = useFleetInstances();
  const selection = useSelection();
  const [fastUntil, setFastUntil] = useState(0);
  const { query: overview, instances } = useSecurityOverviews(fastUntil);
  const readOnlyInstances = useReadOnlyInstances(instances);
  const [params, setParams] = useSearchParams();
  const [scanError, setScanError] = useState<unknown>(null);
  const searchId = useId();
  const showInstance = fleet.isController && selection.value === "all";

  const set = (key: string, value: string | null) =>
    setParams(
      (p) => {
        const next = new URLSearchParams(p);
        if (value === null || value === "") next.delete(key);
        else next.set(key, value);
        return next;
      },
      { replace: true },
    );

  const target = parseTarget(params.get("target"));
  const targetValue = target ? params.get("target") : null;
  // A target of another instance narrows the live calls to that instance.
  const liveSelection = target?.instance === undefined ? undefined : target.instance === null ? "local" : target.instance;
  const min = (minOptions.some((o) => o.value === params.get("min")) ? params.get("min") : "any") as Min | "any";
  const status = (statusOptions.some((o) => o.value === params.get("status")) ? params.get("status") : "open") as FindingFilter["status"];
  const usage = (usageOptions.some((o) => o.value === params.get("usage")) ? params.get("usage") : "any") as NonNullable<FindingFilter["usage"]> | "any";
  const includeDev = params.get("dev") !== "0";
  const includePreviews = params.get("previews") === "1";
  const pkg = params.get("q") ?? "";
  const deferredPkg = useDeferredValue(pkg.trim());
  const { query: findings, instances: findingInstances } = useSecurityFindings(
    {
      status,
      include_dev: includeDev,
      previews: includePreviews,
      ...(target && { target: apiTarget(target) }),
      ...(min !== "any" && { min_severity: min }),
      ...(deferredPkg && { package: deferredPkg }),
      ...(usage !== "any" && { usage }),
    },
    fastUntil,
    liveSelection,
  );

  const overviews = overview.data;
  const allTargets = useMemo<Tagged<NonNullable<SecurityOverview["targets"]>[number]>[]>(
    () => (overviews ?? []).flatMap((o) => (o.targets ?? []).map((t) => ({ ...t, _instance: o._instance, _instanceName: o._instanceName }))),
    [overviews],
  );
  const merged = useMemo(() => mergeOverviews(overviews ?? []), [overviews]);
  const hasPreviews = allTargets.some((t) => t.preview);
  // One scan button per instance (one instance: "Scan now").
  const scanButtons = (overviews ?? []).map((o) => ({
    ref: o._instance,
    name: o._instanceName,
    disabled: o.forced_off || !o.enabled || (o.targets ?? []).length === 0 || readOnlyInstances.has(o._instance ?? "local"),
  }));
  const o = overviews && overviews.length > 0 ? { counts: merged.counts, last_success_at: merged.last_success_at } : undefined;
  const counts = o?.counts;
  const selectedName = target
    ? (allTargets.find((t) => !t.preview && t.kind === target.kind && t.id === target.id && (target.instance === undefined || target.instance === t._instance))?.name ?? target.id)
    : null;
  return (
    <>
      <PageHeader
        title="Security"
        description={
          <>
            npme checks the packages in the lockfiles of your live sites and apps against OSV.dev. Only package names and versions are sent.
            {o && (
              <span className="mt-2 flex flex-wrap items-center gap-2">
                {counts && severities.some((s) => counts[s] > 0) ? (
                  severities.map((s) => (counts[s] > 0 ? <SeverityBadge key={s} severity={s} count={counts[s]} /> : null))
                ) : (
                  <Badge tone="ok" dot>
                    No open findings
                  </Badge>
                )}
                <span className="text-[13px]">{o.last_success_at ? `Last successful scan ${formatRelative(o.last_success_at)}` : "No successful scan yet"}</span>
              </span>
            )}
          </>
        }
        actions={
          <div className="flex flex-wrap justify-end gap-2">
            {scanButtons.map((b) => (
              <InstanceProvider key={b.ref ?? "local"} value={b.ref}>
                <ScanButton
                  label={scanButtons.length > 1 ? `Scan ${b.name}` : "Scan now"}
                  disabled={b.disabled}
                  onStarted={() => {
                    setScanError(null);
                    setFastUntil(Date.now() + 90_000);
                  }}
                  onError={setScanError}
                />
              </InstanceProvider>
            ))}
          </div>
        }
      />
      {scanError !== null && (
        <div className="mb-5">
          <ProblemAlert problem={toProblem(scanError)} />
        </div>
      )}
      <InstanceBanners instances={instances} what="security scans" />
      <QueryState
        query={overview}
        loading={<Skeleton className="h-48 w-full" />}
        isEmpty={(d) => d.every((x) => (x.targets ?? []).length === 0)}
        empty={<EmptyState icon={<ShieldCheck />} title="No sites or apps yet" description="Create a site or an app and deploy it with a lockfile. npme then checks it for known vulnerabilities." />}
      >
        {(d) => (
          <div className="space-y-8">
            {d.map((x) => (
              <Banners key={x._instance ?? "local"} o={x} name={showInstance ? x._instanceName : undefined} />
            ))}
            <section aria-labelledby={`${searchId}-targets`} className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 id={`${searchId}-targets`} className="text-[15px] font-semibold">
                  Sites and apps
                </h2>
                {hasPreviews && (
                  <label className="flex items-center gap-2 text-sm">
                    <Checkbox checked={includePreviews} onCheckedChange={(c) => set("previews", c === true ? "1" : null)} />
                    Include previews
                  </label>
                )}
              </div>
              <TargetsTable
                targets={allTargets.filter((t) => includePreviews || !t.preview)}
                selected={targetValue}
                onSelect={(v) => set("target", v === targetValue ? null : v)}
                showInstance={showInstance}
              />
            </section>
            <section aria-labelledby={`${searchId}-findings`} className="space-y-3">
              <h2 id={`${searchId}-findings`} className="text-[15px] font-semibold">
                Findings
              </h2>
              <div className="flex flex-wrap items-center gap-2">
                {targetValue && (
                  <Button variant="secondary" size="sm" onClick={() => set("target", null)}>
                    {selectedName}
                    <X aria-hidden />
                    <span className="sr-only">Show findings of all targets</span>
                  </Button>
                )}
                <Select value={min} onValueChange={(v) => set("min", v === "any" ? null : v)} options={minOptions} aria-label="Minimum severity" className="w-48" />
                <Select value={status} onValueChange={(v) => set("status", v === "open" ? null : v)} options={statusOptions} aria-label="Status" className="w-44" />
                <Select value={usage} onValueChange={(v) => set("usage", v === "any" ? null : v)} options={usageOptions} aria-label="Usage" className="w-56" />
                <Input
                  type="search"
                  value={pkg}
                  onChange={(e) => set("q", e.target.value)}
                  placeholder="Search packages"
                  aria-label="Search packages"
                  className="w-48"
                />
                <label className="flex items-center gap-2 text-sm">
                  <Checkbox checked={includeDev} onCheckedChange={(c) => set("dev", c === true ? null : "0")} />
                  Include dev dependencies
                </label>
              </div>
              <QueryState
                query={findings}
                loading={<Skeleton className="h-32 w-full" />}
                isEmpty={(r) => r.findings.length === 0}
                empty={
                  <EmptyState
                    icon={<ShieldCheck />}
                    title={status === "resolved" ? "No resolved findings" : "No known vulnerabilities in your sites and apps."}
                    description={status === "open" && !targetValue && min === "any" && usage === "any" && !deferredPkg ? undefined : "No finding matches these filters."}
                  />
                }
              >
                {(r) => (
                  <>
                    <InstanceBanners instances={findingInstances} what="findings" />
                    <FindingsTable findings={r.findings} showInstance={showInstance} />
                    {r.truncated && <p className="mt-2 text-[13px] text-muted">More findings match. Filter by target, severity or package to see them.</p>}
                  </>
                )}
              </QueryState>
            </section>
          </div>
        )}
      </QueryState>
    </>
  );
}
