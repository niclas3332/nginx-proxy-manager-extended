import { useQuery } from "@tanstack/react-query";
import { ExternalLink } from "lucide-react";
import type { ReactNode } from "react";
import { useNavigate } from "react-router";
import { api, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Skeleton } from "../../components/ui/skeleton";
import { formatDateTime } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { AppsSettingsCard } from "../apps/AppsSettingsCard";
import { BuildsSettingsCard } from "../builds/BuildsSettingsCard";
import { useCan, useMe } from "../auth/useMe";
import { InstanceProvider } from "../fleet/instance";
import { selectionRef, useFleetInstances, useSelection } from "../fleet/lists";
import { RemoteOnly } from "../fleet/RunsOn";
import { ErrorSettingsCard } from "../errors/ErrorSettingsCard";
import { useUpdateStatus } from "../notifications/api";
import { NotificationSettingsCard } from "../notifications/NotificationSettingsCard";
import { ScannerSettingsCard } from "../scanner/ScannerSettingsCard";
import { SecuritySettingsCard } from "../security/SecuritySettingsCard";
import { UptimeSettingsCard } from "../uptime/UptimeSettingsCard";
import { useUpdateWizard } from "../wizard/api";
import { AdminPortCard } from "./AdminPortCard";
import { DomainExpiryCard } from "./DomainExpiryCard";
import { AnalyticsSettingsForm } from "./AnalyticsSettingsForm";
import { NginxConfigViewer } from "./NginxConfigViewer";
import { CrowdSecCard } from "./CrowdSecCard";
import { NginxStatusCard } from "./NginxStatusCard";
import { OAuthCard } from "./OAuthCard";
import { OidcCard } from "./OidcCard";

const readme = "https://github.com/niclas3332/nginx-proxy-manager-extended";

function OutLink({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a href={href} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-accent hover:underline">
      {children}
      <ExternalLink className="size-3.5" aria-hidden />
      <span className="sr-only"> (opens in a new tab)</span>
    </a>
  );
}

/** Latest release from the daily update check; nothing while the check is off or has not run yet. */
function UpdateLine() {
  const u = useUpdateStatus().data;
  if (!u || !u.enabled || !u.latest) return null;
  return (
    <p className="text-sm">
      Latest release: <span className="font-mono text-[13px]">{u.latest}</span>
      {u.checked_at && <span className="text-muted"> (checked {formatDateTime(u.checked_at)})</span>}
      {u.available && (
        <>
          {" "}
          <OutLink href={u.url}>Release notes</OutLink>
        </>
      )}
    </p>
  );
}

function About() {
  const version = useQuery({
    queryKey: qk.version,
    queryFn: async () => unwrap(await api.GET("/api/v1/system/version")),
    staleTime: Infinity,
  });
  return (
    <Card>
      <CardHeader title="About" />
      <CardContent className="space-y-4">
        <QueryState query={version} loading={<Skeleton className="h-5 w-56" />}>
          {(v) => (
            <dl className="grid grid-cols-[6rem_1fr] gap-y-1.5 text-sm">
              <dt className="text-muted">Version</dt>
              <dd className="font-mono text-[13px]">{v.version}</dd>
              <dt className="text-muted">Commit</dt>
              <dd className="font-mono text-[13px] break-all">{v.commit}</dd>
            </dl>
          )}
        </QueryState>
        <UpdateLine />
        <ul className="space-y-3 text-sm">
          <li>
            <OutLink href="/api/docs">API docs</OutLink>
            <p className="text-[13px] text-muted">Every endpoint of the admin API; you can try them with your login.</p>
          </li>
          <li>
            <OutLink href={`${readme}#metrics`}>Metrics for Prometheus</OutLink>
            <p className="text-[13px] text-muted">How to scrape /metrics: requests, errors and certificate expiry per host.</p>
          </li>
          <li>
            <OutLink href={`${readme}#tracking-and-analytics`}>Tracking and analytics</OutLink>
            <p className="text-[13px] text-muted">What npme stores per request and how the privacy levels work, in detail.</p>
          </li>
        </ul>
      </CardContent>
    </Card>
  );
}

/** Starts the setup wizard again (status in_progress) and opens it. */
function SetupWizardCard() {
  const navigate = useNavigate();
  const update = useUpdateWizard();
  return (
    <Card>
      <CardHeader
        title="Setup wizard"
        description="Guides you through two-factor login, your own admin domain with a certificate, the admin host and the admin port."
      />
      <CardContent className="space-y-3">
        <ProblemAlert problem={update.error ? toProblem(update.error) : null} />
        <Button variant="secondary" pending={update.isPending} onClick={() => update.mutate({ status: "in_progress" }, { onSuccess: () => navigate("/wizard") })}>
          Run the setup wizard again
        </Button>
      </CardContent>
    </Card>
  );
}

/** The feature settings cards of one instance (the provider above decides which); the rights follow that instance. */
function FeatureCards({ afterAnalytics }: { afterAnalytics?: ReactNode }) {
  const can = useCan();
  return (
    <>
      {can("analytics:read", "any") && <AnalyticsSettingsForm />}
      {afterAnalytics}
      {can("notifications:read") && <NotificationSettingsCard />}
      {can("uptime:read", "*") && <UptimeSettingsCard />}
      {can("hosts:read", "*") && <DomainExpiryCard />}
      {can("logs:read", "*") && <ErrorSettingsCard />}
      {can("logs:read", "*") && <ScannerSettingsCard />}
      {can("apps:read", "app", "*") && <AppsSettingsCard />}
      <BuildsSettingsCard />
      {(can("sites:read", "site", "*") || can("apps:read", "app", "*")) && <SecuritySettingsCard />}
    </>
  );
}

/** CrowdSec and nginx of one instance. */
function ServerCards() {
  const can = useCan();
  return (
    <>
      <CrowdSecCard />
      {can("hosts:read") && <NginxStatusCard />}
      {can("hosts:snippets") && <NginxConfigViewer />}
    </>
  );
}

export function SettingsPage() {
  const sel = useSelection();
  // A picked instance is not validated until the instance list is loaded: show no forms or actions before that.
  if (sel.pending && sel.value !== "all") {
    return (
      <>
        <PageHeader title="Settings" />
        <Skeleton className="h-40 w-full" />
      </>
    );
  }
  // Keyed by the instance, so no form state carries over from another instance.
  return <SettingsContent key={sel.value} />;
}

function SettingsContent() {
  const can = useCan();
  const fleet = useFleetInstances();
  const sel = useSelection();
  // With All the settings are those of this instance; one instance selected: the cards work on it through the proxy.
  const ref = selectionRef(sel.value) ?? null;
  const inst = ref === null ? undefined : fleet.find(ref);
  // The wizard and the admin port need a login session (not an API token) and settings:write.
  const session = useMe().data?.kind === "session";
  return (
    <>
      <PageHeader
        title="Settings"
        description="Analytics privacy and retention, notification, uptime, domain expiry, error reporting, scanner blocker, apps and security scanning settings, the admin port, the state of nginx, the setup wizard, the version of this npme and the update status."
      />
      {fleet.isController && sel.value === "all" && (
        <p role="status" className="mb-4 rounded-lg border border-line bg-raised px-3.5 py-2.5 text-[13px]">
          These are the settings of {fleet.localName}. Pick another instance in the selector to see and change its settings.
        </p>
      )}
      {inst && (
        <p role="status" className="mb-4 rounded-lg border border-line bg-raised px-3.5 py-2.5 text-[13px]">
          Settings of <span className="font-medium">{inst.name}</span>
          {inst.state !== "online" && ` (${inst.state === "version_mismatch" ? `runs ${inst.version}: read-only until both run the same version` : "offline: nothing can load or save until it is back"})`}.
        </p>
      )}
      <div className="space-y-6">
        <InstanceProvider value={ref}>
          <FeatureCards afterAnalytics={ref === null ? can("settings:write") && <AdminPortCard /> : <RemoteOnly instance={ref} page="The admin port" />} />
        </InstanceProvider>
        {ref === null ? (
          <>
            <OidcCard />
            <OAuthCard />
          </>
        ) : (
          <>
            <RemoteOnly instance={ref} page="Single sign-on (OIDC)" />
            <RemoteOnly instance={ref} page="OAuth for MCP" />
          </>
        )}
        <InstanceProvider value={ref}>
          <ServerCards />
        </InstanceProvider>
        {ref === null && session && can("settings:write") && <SetupWizardCard />}
        {ref === null && <About />}
      </div>
    </>
  );
}
