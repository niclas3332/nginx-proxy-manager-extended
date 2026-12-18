import { Boxes, Plus } from "lucide-react";
import { useState } from "react";
import { Link, useLocation } from "react-router";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { SkeletonRows } from "../../components/ui/skeleton";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { formatDateTime, formatRelative } from "../../lib/format";
import { useCan } from "../auth/useMe";
import { SecurityBadge } from "../security/SecurityBadge";
import { useApps, useAppsSystem, type App } from "./api";
import { AppsDisabled } from "./AppsDisabled";
import { badgeTone, formatBytes, runtimeLabel, stateLabel, stateTone } from "./model";
import { NewAppDialog } from "./NewAppDialog";
import { ProtectionsTab } from "./ProtectionsTab";
import { RuntimesTab } from "./RuntimesTab";

const tabs = [
  { value: "apps", label: "Apps", to: "/apps" },
  { value: "runtimes", label: "Runtimes", to: "/apps/runtimes" },
  { value: "protections", label: "Protections", to: "/apps/protections" },
];

/** State badge with the time since the app is in it. */
export function StateBadge({ app }: { app: App }) {
  return (
    <Badge tone={badgeTone(stateTone(app.state))} dot title={app.state_since ? `Since ${formatDateTime(app.state_since)}` : undefined}>
      {stateLabel(app.state)}
    </Badge>
  );
}

function Domains({ app }: { app: App }) {
  const domains = (app.hosts ?? []).flatMap((h) => h.domains ?? []);
  if (domains.length === 0) return <span className="text-xs text-muted">No host serves it</span>;
  const shown = domains.slice(0, 2);
  return (
    <span className="flex flex-wrap gap-x-2 gap-y-0.5">
      {shown.map((d) => (
        <span key={d} className="font-mono text-[12.5px] break-all">
          {d}
        </span>
      ))}
      {domains.length > shown.length && <span className="text-xs text-muted">+{domains.length - shown.length} more</span>}
    </span>
  );
}

function AppsTable({ apps }: { apps: App[] }) {
  return (
    <Table>
      <THead>
        <tr>
          <TH>Name</TH>
          <TH>State</TH>
          <TH className="hidden sm:table-cell">Live version</TH>
          <TH className="hidden lg:table-cell">Memory</TH>
          <TH className="hidden md:table-cell">Domains</TH>
        </tr>
      </THead>
      <TBody>
        {[...apps]
          .sort((a, b) => a.name.localeCompare(b.name))
          .map((a) => {
            const v = a.active_version;
            return (
              <TR key={a.id} className="relative">
                <TD className="max-w-40 sm:max-w-56">
                  <Link to={`/apps/${a.id}`} className="block truncate font-medium after:absolute after:inset-0 hover:underline">
                    {a.name}
                  </Link>
                  <span className="block text-xs text-muted">{runtimeLabel(a.runtime)}</span>
                  <SecurityBadge kind="app" id={a.id} />
                </TD>
                <TD>
                  <StateBadge app={a} />
                  {a.state_since && (
                    <span className="mt-0.5 block text-xs text-muted" title={formatDateTime(a.state_since)}>
                      {formatRelative(a.state_since)}
                    </span>
                  )}
                </TD>
                <TD className="hidden max-w-48 sm:table-cell">
                  {v ? (
                    <span className="flex min-w-0 items-baseline gap-1.5">
                      <span className="font-mono text-[13px] font-medium">#{v.number}</span>
                      {v.label && <span className="min-w-0 truncate text-[13px]">{v.label}</span>}
                    </span>
                  ) : (
                    <span className="text-[13px] text-muted">Nothing live yet</span>
                  )}
                </TD>
                <TD className="hidden text-[13px] whitespace-nowrap tabular-nums lg:table-cell">
                  {a.resources && a.resources.processes > 0 ? formatBytes(a.resources.rss) : <span className="text-muted">–</span>}
                </TD>
                <TD className="hidden max-w-64 md:table-cell">
                  <Domains app={a} />
                </TD>
              </TR>
            );
          })}
      </TBody>
    </Table>
  );
}

/**
 * /apps, /apps/runtimes and /apps/protections (the tab follows the URL). While apps cannot run, every tab shows the
 * reason and the steps to turn them on; stored apps stay listed below.
 */
export function AppsPage() {
  const can = useCan();
  const { pathname } = useLocation();
  const current = pathname.endsWith("/runtimes") ? "runtimes" : pathname.endsWith("/protections") ? "protections" : "apps";
  // A token with grants for some apps only cannot read the system status; the list still works.
  const system = useAppsSystem();
  const unavailable = system.data && !system.data.available ? system.data : null;
  const apps = useApps(true, { poll: true });
  const [creating, setCreating] = useState(false);
  const addButton = !unavailable && can("apps:write", "app") && (
    <Button onClick={() => setCreating(true)}>
      <Plus aria-hidden />
      New app
    </Button>
  );
  return (
    <>
      <PageHeader
        title="Apps"
        description="Node.js and PHP apps that npme runs in its own container, each as its own user in a sandbox. Upload a version, and a host of kind App puts the app on a domain."
        actions={current === "apps" && addButton}
      />
      <Tabs value={current} className="mb-5">
        <TabsList aria-label="Apps">
          {tabs.map((t) => (
            <TabsTrigger key={t.value} value={t.value} asChild>
              <Link to={t.to}>{t.label}</Link>
            </TabsTrigger>
          ))}
        </TabsList>
      </Tabs>
      <div className="space-y-6">
        {unavailable && <AppsDisabled system={unavailable} />}
        {current === "apps" && (
          <QueryState
            query={apps}
            empty={
              // While apps cannot run, the steps above are the whole page.
              unavailable ? (
                <></>
              ) : (
                <EmptyState
                  icon={<Boxes />}
                  title="No apps yet"
                  description="Create an app, upload its folder, and serve it with a host of kind App."
                  action={addButton}
                />
              )
            }
          >
            {(list) => <AppsTable apps={list} />}
          </QueryState>
        )}
        {/* list-runtimes answers 409 apps_disabled while apps cannot run: the steps above say why. */}
        {current === "runtimes" && system.isPending && <SkeletonRows rows={4} />}
        {current === "runtimes" && (system.data?.available || system.isError) && <RuntimesTab />}
        {current === "protections" && <ProtectionsTab />}
      </div>
      <NewAppDialog open={creating} onOpenChange={setCreating} />
    </>
  );
}
