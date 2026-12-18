import { ScanSearch, ShieldCheck, TriangleAlert, X } from "lucide-react";
import { useDeferredValue, useId, useState, type ReactNode } from "react";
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
import { useCan } from "../auth/useMe";
import { useScanSecurity, useSecurityFindings, useSecurityOverview, type FindingFilter, type SecurityOverview } from "./api";
import { FindingsTable } from "./FindingsTable";
import { parseTarget, severities } from "./model";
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

function Banners({ o }: { o: SecurityOverview }) {
  const date = o.last_success_at ? formatDateTime(o.last_success_at) : null;
  return (
    <>
      {o.forced_off ? (
        <Banner>
          <p className="font-medium">Scanning is turned off by NPME_SECURITY_SCAN=off</p>
          <p className="mt-0.5 text-[13px] text-muted">Nothing is sent to OSV.dev.{date && ` These results are from ${date}.`}</p>
        </Banner>
      ) : o.stored_invalid ? (
        <Banner>
          <p className="font-medium">Stored settings were unreadable. Scanning is off.</p>
          <p className="mt-0.5 text-[13px] text-muted">Check the security settings on the Settings page and save them.</p>
        </Banner>
      ) : !o.enabled ? (
        <Banner>
          <p className="font-medium">Scanning is turned off.</p>
          <p className="mt-0.5 text-[13px] text-muted">Switch it on in the security settings on the Settings page.{date && ` These results are from ${date}.`}</p>
        </Banner>
      ) : o.stale ? (
        <Banner>
          <p className="font-medium">The last successful scan is older than 3 days.</p>
          <p className="mt-0.5 text-[13px] text-muted">OSV.dev may be unreachable from this instance. The status of each target below shows the error.</p>
        </Banner>
      ) : null}
    </>
  );
}

/** /security: scan state of every site and app and their known vulnerabilities (OSV.dev). */
export function SecurityPage() {
  const can = useCan();
  const [fastUntil, setFastUntil] = useState(0);
  const overview = useSecurityOverview(fastUntil);
  const [params, setParams] = useSearchParams();
  const scan = useScanSecurity();
  const searchId = useId();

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
  const targetValue = target ? `${target.kind}:${target.id}` : null;
  const min = (minOptions.some((o) => o.value === params.get("min")) ? params.get("min") : "any") as Min | "any";
  const status = (statusOptions.some((o) => o.value === params.get("status")) ? params.get("status") : "open") as FindingFilter["status"];
  const usage = (usageOptions.some((o) => o.value === params.get("usage")) ? params.get("usage") : "any") as NonNullable<FindingFilter["usage"]> | "any";
  const includeDev = params.get("dev") !== "0";
  const includePreviews = params.get("previews") === "1";
  const pkg = params.get("q") ?? "";
  const deferredPkg = useDeferredValue(pkg.trim());
  const findings = useSecurityFindings(
    {
      status,
      include_dev: includeDev,
      previews: includePreviews,
      ...(targetValue && { target: targetValue }),
      ...(min !== "any" && { min_severity: min }),
      ...(deferredPkg && { package: deferredPkg }),
      ...(usage !== "any" && { usage }),
    },
    fastUntil,
  );

  const canScan = can("sites:deploy", "site", "*") || can("apps:deploy", "app", "*");
  const o = overview.data;
  const scanDisabled = !o || o.forced_off || !o.enabled || (o.targets ?? []).length === 0;
  const hasPreviews = (o?.targets ?? []).some((t) => t.preview);
  const onScan = () =>
    scan.mutate([], {
      onSuccess: (res) => {
        setFastUntil(Date.now() + 90_000);
        const n = (res.targets ?? []).length;
        toast({ title: "Scan started", description: `${n} ${n === 1 ? "target" : "targets"} will be checked in a moment.` });
      },
    });

  const counts = o?.counts;
  const selectedName = targetValue ? ((o?.targets ?? []).find((t) => !t.preview && `${t.kind}:${t.id}` === targetValue)?.name ?? target?.id) : null;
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
          canScan && (
            <Button onClick={onScan} pending={scan.isPending} disabled={scanDisabled}>
              <ScanSearch aria-hidden />
              Scan now
            </Button>
          )
        }
      />
      {scan.error && (
        <div className="mb-5">
          <ProblemAlert problem={toProblem(scan.error)} />
        </div>
      )}
      <QueryState
        query={overview}
        loading={<Skeleton className="h-48 w-full" />}
        isEmpty={(d) => (d.targets ?? []).length === 0}
        empty={<EmptyState icon={<ShieldCheck />} title="No sites or apps yet" description="Create a site or an app and deploy it with a lockfile. npme then checks it for known vulnerabilities." />}
      >
        {(d) => (
          <div className="space-y-8">
            <Banners o={d} />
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
              <TargetsTable targets={(d.targets ?? []).filter((t) => includePreviews || !t.preview)} selected={targetValue} onSelect={(v) => set("target", v === targetValue ? null : v)} />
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
                    <FindingsTable findings={r.findings} />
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
