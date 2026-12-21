import { ArrowLeft, ExternalLink, Undo2, SearchX } from "lucide-react";
import { Link, useLocation, useParams } from "react-router";
import { ApiError } from "../../api/client";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { toast } from "../../components/ui/toast";
import { formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { invalidateFor, useInstance, useInstancePath, useListPath } from "../fleet/instance";
import { qk } from "../../api/keys";
import { NewHostButton } from "../hosts/HostDialog";
import { useRollbackSite, useSite, useSiteVersions, type Site } from "./api";
import { GitTab } from "../git/GitTab";
import { SecurityBadge } from "../security/SecurityBadge";
import { DeployTab } from "./DeployTab";
import { SiteSettingsTab } from "./SiteSettingsTab";
import { VersionsTab } from "./VersionsTab";

function BackLink() {
  const listPath = useListPath();
  return (
    <Link to={listPath("/sites")} className="mb-3 inline-flex items-center gap-1.5 rounded text-sm text-muted hover:text-ink">
      <ArrowLeft className="size-4" aria-hidden />
      Sites
    </Link>
  );
}

/** Live version and the domains that serve the site, under the title. */
function Summary({ site }: { site: Site }) {
  const v = site.active_version;
  const domains = site.domains ?? [];
  return (
    <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
      {v ? (
        <Badge tone="ok" dot>
          Version #{v.number} live
        </Badge>
      ) : (
        <Badge>Nothing live yet</Badge>
      )}
      {v && <span>since {formatRelative(v.activated_at ?? v.created_at)}</span>}
      <SecurityBadge kind="site" id={site.id} />
      {domains.map((d) =>
        d.startsWith("*") ? (
          <span key={d} className="font-mono text-[13px]">
            {d}
          </span>
        ) : (
          <a
            key={d}
            href={`https://${d}/`}
            target="_blank"
            rel="noreferrer noopener"
            className="inline-flex items-center gap-1 font-mono text-[13px] text-accent underline-offset-2 hover:underline"
          >
            {d}
            <ExternalLink className="size-3.5" aria-hidden />
            <span className="sr-only">(opens in a new tab)</span>
          </a>
        ),
      )}
    </span>
  );
}

function RollbackButton({ site }: { site: Site }) {
  const rollback = useRollbackSite();
  const versions = useSiteVersions(site.id);
  const previous = versions.data?.find((v) => v.id === site.previous_version_id);
  return (
    <ConfirmDialog
      trigger={
        <Button variant="secondary" disabled={!site.previous_version_id}>
          <Undo2 aria-hidden />
          Roll back
        </Button>
      }
      title={`Roll back "${site.name}"?`}
      description={`${previous ? `Version #${previous.number}` : "The previous version"} becomes live again at once. You can switch back by activating version #${site.active_version?.number ?? "?"}.`}
      confirmLabel="Roll back"
      pending={rollback.isPending}
      problem={rollback.error ? toProblem(rollback.error) : null}
      onOpenChange={(o) => !o && rollback.reset()}
      onConfirm={async () => {
        const v = await rollback.mutateAsync(site.id);
        toast({ title: `Version #${v.number} is live`, description: site.name });
      }}
    />
  );
}

const tabs = [
  { value: "versions", label: "Versions", path: "" },
  { value: "deploy", label: "Deploy", path: "/deploy" },
  { value: "git", label: "Git", path: "/git" },
  { value: "settings", label: "Settings", path: "/settings" },
];

function Details({ site }: { site: Site }) {
  const can = useCan();
  const path = useInstancePath();
  const inst = useInstance();
  const { pathname } = useLocation();
  const current = pathname.endsWith("/deploy") ? "deploy" : pathname.endsWith("/git") ? "git" : pathname.endsWith("/settings") ? "settings" : "versions";
  const noHost = (site.host_ids ?? []).length === 0 && (site.domains ?? []).length === 0;
  return (
    <>
      <PageHeader
        title={site.name}
        description={<Summary site={site} />}
        actions={can("sites:deploy", "site", site.id) && <RollbackButton site={site} />}
      />
      {noHost && (
        <div className="mb-5 flex flex-wrap items-center gap-x-3 gap-y-2 rounded-lg border border-line bg-raised/50 px-3.5 py-2.5 text-[13px]">
          <span className="min-w-0 flex-1 text-muted">No host serves this site yet. Add a host of kind Static site to make it reachable under a domain.</span>
          {can("hosts:write") && (
            <NewHostButton variant="secondary" size="sm" kind="site" siteId={site.id} onCreated={() => void invalidateFor(inst, qk.sites)}>
              Add host
            </NewHostButton>
          )}
        </div>
      )}
      <Tabs value={current} className="mb-5">
        <TabsList aria-label="Site">
          {tabs.map((t) => (
            <TabsTrigger key={t.value} value={t.value} asChild>
              <Link to={path(`/sites/${site.id}${t.path}`)}>{t.label}</Link>
            </TabsTrigger>
          ))}
        </TabsList>
      </Tabs>
      {current === "versions" ? <VersionsTab site={site} /> : current === "deploy" ? <DeployTab site={site} /> : current === "git" ? <GitTab key={site.id} kind="site" target={{ id: site.id, name: site.name }} /> : <SiteSettingsTab key={site.id} site={site} />}
    </>
  );
}

/** /sites/:id, /sites/:id/deploy, /sites/:id/git and /sites/:id/settings (the tab follows the URL); refetched every 30 s. */
export function SiteDetailPage() {
  const { id = "" } = useParams();
  const listPath = useListPath();
  const site = useSite(id);
  if (site.error instanceof ApiError && site.error.status === 404) {
    return (
      <>
        <BackLink />
        <EmptyState
          icon={<SearchX />}
          title="Site not found"
          description="It may have been deleted. The sites page shows all sites."
          action={
            <Button asChild variant="secondary">
              <Link to={listPath("/sites")}>Back to sites</Link>
            </Button>
          }
        />
      </>
    );
  }
  return (
    <>
      <BackLink />
      <QueryState query={site}>{(s) => <Details site={s} />}</QueryState>
    </>
  );
}
