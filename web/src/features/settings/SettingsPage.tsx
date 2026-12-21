import { useQuery } from "@tanstack/react-query";
import { ExternalLink } from "lucide-react";
import { useEffect, type ReactNode } from "react";
import { useLocation, useNavigate, useSearchParams } from "react-router";
import { clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Skeleton } from "../../components/ui/skeleton";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { formatDateTime } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { AppsSettingsCard } from "../apps/AppsSettingsCard";
import { BuildsSettingsCard } from "../builds/BuildsSettingsCard";
import { useCan, useMe } from "../auth/useMe";
import { ikey, InstanceProvider, instancePath, useInstance, type InstanceRef } from "../fleet/instance";
import { stateLabel, stateTone } from "../fleet/model";
import { selectionRef, useFleetInstances, useSelection } from "../fleet/lists";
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

/**
 * Latest release from the daily update check of an instance (null = this one; another one through the fleet, so
 * "available" compares with its version); nothing while the check is off or has not run yet.
 */
function UpdateLine({ instance }: { instance: InstanceRef }) {
  const local = useUpdateStatus();
  const remote = useQuery({
    queryKey: ikey(instance, qk.updateStatus),
    enabled: instance !== null,
    queryFn: async () => unwrap(await clientFor(instance).GET("/api/v1/system/update")),
    staleTime: 5 * 60_000,
  });
  const u = instance === null ? local.data : remote.data;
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

/** The npme version of every instance (All on a controller): this one from get-version, the others from the fleet. */
function FleetVersions({ local }: { local: string }) {
  const fleet = useFleetInstances();
  return (
    <Table>
      <THead>
        <tr>
          <TH>Instance</TH>
          <TH>Version</TH>
          <TH>State</TH>
        </tr>
      </THead>
      <TBody>
        <TR>
          <TD className="font-medium">{fleet.localName}</TD>
          <TD className="font-mono text-[13px]">{local}</TD>
          <TD>
            <Badge tone="ok" dot>
              This instance
            </Badge>
          </TD>
        </TR>
        {fleet.instances.map((i) => (
          <TR key={i.id}>
            <TD className="font-medium">{i.name}</TD>
            <TD className="font-mono text-[13px]">
              {i.version || "–"}
              {!i.compatible && i.version && (
                <Badge tone="warn" className="ml-1.5">
                  Other version
                </Badge>
              )}
            </TD>
            <TD>
              <Badge tone={stateTone(i.state)} dot>
                {stateLabel(i.state)}
              </Badge>
            </TD>
          </TR>
        ))}
      </TBody>
    </Table>
  );
}

/** Version and links. instance: the instance whose version is shown (null = this one); all: every instance's version. */
function About({ instance, all }: { instance: InstanceRef; all: boolean }) {
  const version = useQuery({
    queryKey: ikey(instance, qk.version),
    queryFn: async () => unwrap(await clientFor(instance).GET("/api/v1/system/version")),
    staleTime: instance === null ? Infinity : 60_000,
  });
  return (
    <Card>
      <CardHeader title="About" />
      <CardContent className="space-y-4">
        <QueryState query={version} loading={<Skeleton className="h-5 w-56" />}>
          {(v) =>
            all ? (
              <FleetVersions local={v.version} />
            ) : (
              <dl className="grid grid-cols-[6rem_1fr] gap-y-1.5 text-sm">
                <dt className="text-muted">Version</dt>
                <dd className="font-mono text-[13px]">{v.version}</dd>
                <dt className="text-muted">Commit</dt>
                <dd className="font-mono text-[13px] break-all">{v.commit}</dd>
              </dl>
            )
          }
        </QueryState>
        <UpdateLine instance={instance} />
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

/** Starts the setup wizard of the current instance again (status in_progress) and opens it (another one under /i/<id>/wizard). */
function SetupWizardCard() {
  const navigate = useNavigate();
  const inst = useInstance();
  const update = useUpdateWizard();
  return (
    <Card>
      <CardHeader
        title="Setup wizard"
        description="Guides you through two-factor login, your own admin domain with a certificate, the admin host and the admin port."
      />
      <CardContent className="space-y-3">
        <ProblemAlert problem={update.error ? toProblem(update.error) : null} />
        <Button variant="secondary" pending={update.isPending} onClick={() => update.mutate({ status: "in_progress" }, { onSuccess: () => navigate(instancePath(inst, "/wizard")) })}>
          Run the setup wizard again
        </Button>
      </CardContent>
    </Card>
  );
}

/** The tabs of the Settings page (?tab=, deep-linkable; a card anchor like #crowdsec opens its tab). */
const tabs = [
  { value: "analytics", label: "Analytics" },
  { value: "monitoring", label: "Monitoring" },
  { value: "security", label: "Security" },
  { value: "hosting", label: "Hosting" },
  { value: "access", label: "Access & login" },
  { value: "server", label: "Server & about" },
] as const;

type TabId = (typeof tabs)[number]["value"];

/** The tab of a card anchor (links like /settings#crowdsec). */
const anchorTab: Record<string, TabId> = {
  analytics: "analytics",
  notifications: "monitoring",
  uptime: "monitoring",
  domains: "monitoring",
  errors: "monitoring",
  scanner: "security",
  crowdsec: "security",
  security: "security",
  apps: "hosting",
  builds: "hosting",
  "admin-port": "access",
  oidc: "access",
  oauth: "access",
  wizard: "access",
  nginx: "server",
  about: "server",
};

/** The tab of the URL: ?tab=, else the tab of the #anchor, else the first. */
export function settingsTab(tab: string | null, hash: string): TabId {
  const t = tabs.find((x) => x.value === tab);
  if (t) return t.value;
  return anchorTab[hash.replace(/^#/, "")] ?? "analytics";
}

/** A card with an anchor id (#uptime), so links can open it. */
function Anchor({ id, children }: { id: string; children: ReactNode }) {
  return (
    <div id={id} className="scroll-mt-20">
      {children}
    </div>
  );
}

/** The cards of one tab for one instance (the provider above decides which); the rights follow that instance. */
function TabCards({ tab }: { tab: TabId }) {
  const can = useCan();
  switch (tab) {
    case "analytics":
      return can("analytics:read", "any") ? (
        <Anchor id="analytics">
          <AnalyticsSettingsForm />
        </Anchor>
      ) : null;
    case "monitoring":
      return (
        <>
          {can("notifications:read") && (
            <Anchor id="notifications">
              <NotificationSettingsCard />
            </Anchor>
          )}
          {can("uptime:read", "*") && (
            <Anchor id="uptime">
              <UptimeSettingsCard />
            </Anchor>
          )}
          {can("hosts:read", "*") && (
            <Anchor id="domains">
              <DomainExpiryCard />
            </Anchor>
          )}
          {can("logs:read", "*") && (
            <Anchor id="errors">
              <ErrorSettingsCard />
            </Anchor>
          )}
        </>
      );
    case "security":
      return (
        <>
          {can("logs:read", "*") && (
            <Anchor id="scanner">
              <ScannerSettingsCard />
            </Anchor>
          )}
          {/* The CrowdSec card carries its own #crowdsec anchor. */}
          <CrowdSecCard />
          {(can("sites:read", "site", "*") || can("apps:read", "app", "*")) && (
            <Anchor id="security">
              <SecuritySettingsCard />
            </Anchor>
          )}
        </>
      );
    case "hosting":
      return (
        <>
          {can("apps:read", "app", "*") && (
            <Anchor id="apps">
              <AppsSettingsCard />
            </Anchor>
          )}
          <Anchor id="builds">
            <BuildsSettingsCard />
          </Anchor>
        </>
      );
    case "access":
      return (
        <>
          {can("settings:write") && (
            <Anchor id="admin-port">
              <AdminPortCard />
            </Anchor>
          )}
          <Anchor id="oidc">
            <OidcCard />
          </Anchor>
          <Anchor id="oauth">
            <OAuthCard />
          </Anchor>
        </>
      );
    case "server":
      return (
        <Anchor id="nginx">
          <div className="space-y-6">
            {can("hosts:read") && <NginxStatusCard />}
            {can("hosts:snippets") && <NginxConfigViewer />}
          </div>
        </Anchor>
      );
  }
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
  const [params, setParams] = useSearchParams();
  const { hash } = useLocation();
  const tab = settingsTab(params.get("tab"), hash);
  // With All the settings are those of this instance; one instance selected: the cards work on it through the proxy.
  const ref = selectionRef(sel.value) ?? null;
  const inst = ref === null ? undefined : fleet.find(ref);
  // The wizard and the admin port need a login session (not an API token) and settings:write.
  const session = useMe().data?.kind === "session";
  // The page loads lazily: jump to a card anchor once its tab is shown.
  useEffect(() => {
    const id = hash.replace(/^#/, "");
    if (id) document.getElementById(id)?.scrollIntoView();
  }, [hash, tab]);
  const setTab = (v: string) =>
    setParams(
      (p) => {
        const n = new URLSearchParams(p);
        n.set("tab", v);
        return n;
      },
      { replace: true },
    );
  return (
    <>
      <PageHeader
        title="Settings"
        description="Analytics privacy and retention, notification, uptime, domain expiry, error reporting, scanner blocker, apps and security scanning settings, the admin port, single sign-on, MCP clients, CrowdSec, the state of nginx, the setup wizard, the npme version and the update status."
      />
      {fleet.isController && sel.value === "all" && (
        <p role="status" className="mb-4 rounded-lg border border-line bg-raised px-3.5 py-2.5 text-[13px]">
          Every card shows the settings of every instance: a value that is the same everywhere once with “All instances”, a different value with the
          instances that have it (“Show per instance” puts the instances side by side, each with its own Edit). “Edit the settings of” opens the form of
          one instance; “Apply to all instances” copies the values that are not instance-specific (never addresses, ports, paths or secrets).
        </p>
      )}
      {inst && (
        <p role="status" className="mb-4 rounded-lg border border-line bg-raised px-3.5 py-2.5 text-[13px]">
          Settings of <span className="font-medium">{inst.name}</span>
          {inst.state !== "online" && ` (${inst.state === "version_mismatch" ? `runs ${inst.version}: read-only until both run the same version` : "offline: nothing can load or save until it is back"})`}.
        </p>
      )}
      <Tabs value={tab} onValueChange={setTab}>
        <TabsList aria-label="Settings sections" className="mb-5">
          {tabs.map((t) => (
            <TabsTrigger key={t.value} value={t.value}>
              {t.label}
            </TabsTrigger>
          ))}
        </TabsList>
      </Tabs>
      <div className="space-y-6">
        <InstanceProvider value={ref}>
          <TabCards tab={tab} />
        </InstanceProvider>
        {/* The wizard needs a login session (here; another instance accepts it through the controller). */}
        {tab === "access" && session && can("settings:write") && (
          <InstanceProvider value={ref}>
            <Anchor id="wizard">
              <SetupWizardCard />
            </Anchor>
          </InstanceProvider>
        )}
        {tab === "server" && (
          <Anchor id="about">
            <About instance={ref} all={fleet.isController && sel.value === "all"} />
          </Anchor>
        )}
      </div>
    </>
  );
}
