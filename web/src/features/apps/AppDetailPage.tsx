import { ArrowLeft, SearchX, TriangleAlert } from "lucide-react";
import { Link, useLocation, useParams } from "react-router";
import { ApiError } from "../../api/client";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { useInstance, useInstancePath, useListPath } from "../fleet/instance";
import { GitTab } from "../git/GitTab";
import { UploadsLaterNote } from "../fleet/listUtil";
import { SecurityBadge } from "../security/SecurityBadge";
import { useApp, useAppsSystem, type App } from "./api";
import { StateBadge } from "./AppsPage";
import { AppWorkflowCard } from "./AppWorkflowCard";
import { EnvTab } from "./EnvTab";
import { LogsTab } from "./LogsTab";
import { runtimeLabel } from "./model";
import { AppSettingsTab } from "./AppSettingsTab";
import { OverviewTab } from "./OverviewTab";
import { ResourcesTab } from "./ResourcesTab";
import { VersionsTab } from "./VersionsTab";

const tabs = [
  { value: "overview", label: "Overview", path: "" },
  { value: "logs", label: "Logs", path: "/logs" },
  { value: "versions", label: "Versions", path: "/versions" },
  { value: "env", label: "Environment", path: "/env" },
  { value: "resources", label: "Resources", path: "/resources" },
  { value: "git", label: "Git", path: "/git" },
  { value: "settings", label: "Settings", path: "/settings" },
] as const;

type Tab = (typeof tabs)[number]["value"];

function BackLink() {
  const listPath = useListPath();
  return (
    <Link to={listPath("/apps")} className="mb-3 inline-flex items-center gap-1.5 rounded text-sm text-muted hover:text-ink">
      <ArrowLeft className="size-4" aria-hidden />
      Apps
    </Link>
  );
}

/** Short note while apps cannot run; /apps shows the steps. */
function Unavailable() {
  const system = useAppsSystem();
  const listPath = useListPath();
  if (!system.data || system.data.available) return null;
  return (
    <div role="status" className="mb-5 flex flex-wrap items-center gap-x-3 gap-y-2 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-[13px]">
      <TriangleAlert className="size-4 shrink-0 text-warn" aria-hidden />
      <span className="min-w-0 flex-1 break-words">
        {system.data.enabled ? `Apps cannot run on this instance: ${system.data.reason}` : "Apps are turned off on this instance: the app does not run."}
      </span>
      <Button asChild variant="secondary" size="sm">
        <Link to={listPath("/apps")}>How to turn them on</Link>
      </Button>
    </div>
  );
}

function Details({ app }: { app: App }) {
  const { pathname } = useLocation();
  const path = useInstancePath();
  const remote = useInstance() !== null;
  const current: Tab = tabs.find((t) => t.path !== "" && pathname.endsWith(t.path))?.value ?? "overview";
  return (
    <>
      <PageHeader
        title={app.name}
        description={
          <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <StateBadge app={app} />
            <span>{runtimeLabel(app.runtime)}</span>
            {app.active_version ? <span>version #{app.active_version.number} live</span> : <span>nothing live yet</span>}
            <SecurityBadge kind="app" id={app.id} />
          </span>
        }
      />
      <Unavailable />
      <Tabs value={current} className="mb-5">
        <TabsList aria-label="App">
          {tabs.map((t) => (
            <TabsTrigger key={t.value} value={t.value} asChild>
              <Link to={path(`/apps/${app.id}${t.path}`)}>{t.label}</Link>
            </TabsTrigger>
          ))}
        </TabsList>
      </Tabs>
      {current === "overview" ? (
        <OverviewTab app={app} />
      ) : current === "logs" ? (
        <LogsTab key={app.id} app={app} />
      ) : current === "versions" ? (
        <div className="space-y-5">
          <VersionsTab app={app} />
          {remote ? <UploadsLaterNote what="Workflows" /> : <AppWorkflowCard key={app.id} app={app} />}
        </div>
      ) : current === "env" ? (
        <EnvTab key={app.id} app={app} />
      ) : current === "resources" ? (
        <ResourcesTab key={app.id} app={app} />
      ) : current === "git" ? (
        <GitTab key={app.id} kind="app" target={{ id: app.id, name: app.name }} />
      ) : current === "settings" ? (
        <AppSettingsTab key={app.id} app={app} />
      ) : null}
    </>
  );
}

/** /apps/:id and its tabs (logs, versions, env, resources, settings; the tab follows the URL); refetched every 10 s. */
export function AppDetailPage() {
  const { id = "" } = useParams();
  const listPath = useListPath();
  const app = useApp(id);
  if (app.error instanceof ApiError && app.error.status === 404) {
    return (
      <>
        <BackLink />
        <EmptyState
          icon={<SearchX />}
          title="App not found"
          description="It may have been deleted. The apps page shows all apps."
          action={
            <Button asChild variant="secondary">
              <Link to={listPath("/apps")}>Back to apps</Link>
            </Button>
          }
        />
      </>
    );
  }
  return (
    <>
      <BackLink />
      <QueryState query={app}>{(a) => <Details app={a} />}</QueryState>
    </>
  );
}
