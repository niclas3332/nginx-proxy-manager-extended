import { Plus } from "lucide-react";
import { useState } from "react";
import { Link, useLocation, useSearchParams } from "react-router";
import { PageHeader } from "../../components/PageHeader";
import { Button } from "../../components/ui/button";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { useCan } from "../auth/useMe";
import { InstanceTabs, inSelection } from "../fleet/InstanceTabs";
import { useMergedList, useSelection } from "../fleet/lists";
import { NewOnInstanceButton } from "../fleet/RunsOn";
import { monitorsQuery, statusPagesQuery, type StatusPage } from "./api";
import { IncidentsTab } from "./IncidentsTab";
import type { Monitor } from "./model";
import { MonitorsTab } from "./MonitorsTab";
import { StatusPagesTab } from "./StatusPagesTab";
import { UptimeSettingsCard } from "./UptimeSettingsCard";

type Section = "monitors" | "incidents" | "status-pages" | "settings";

const sections: { value: Section; label: string; to: string }[] = [
  { value: "monitors", label: "Monitors", to: "/uptime" },
  { value: "incidents", label: "Incidents", to: "/uptime/incidents" },
  { value: "status-pages", label: "Status pages", to: "/uptime/status-pages" },
  { value: "settings", label: "Settings", to: "/uptime/settings" },
];

function sectionOf(pathname: string): Section {
  if (pathname.endsWith("/incidents")) return "incidents";
  if (pathname.endsWith("/status-pages")) return "status-pages";
  if (pathname.endsWith("/settings")) return "settings";
  return "monitors";
}

/**
 * /uptime, /uptime/incidents, /uptime/status-pages and /uptime/settings (the tab follows the URL). Under the section
 * tabs a fleet controller shows the instance tabs (All + one per instance, synced with the instance selector).
 */
export function UptimePage() {
  const can = useCan();
  const { pathname } = useLocation();
  const [params, setParams] = useSearchParams();
  const sel = useSelection();
  const [addingPage, setAddingPage] = useState(false);
  const current = sectionOf(pathname);
  const openOnly = params.get("open") === "1";
  const canRead = can("uptime:read", "*");
  // The counts of the section tabs: the lists of every instance (the same queries the tabs use), narrowed to the
  // selected instance.
  const { query: monitors } = useMergedList({
    op: "list-uptime-monitors",
    local: monitorsQuery,
    pick: (b) => (b as { monitors?: Monitor[] | null }).monitors ?? [],
    selection: "all",
  });
  const { query: pages } = useMergedList({
    op: "list-status-pages",
    local: statusPagesQuery,
    pick: (b) => (b as { status_pages?: StatusPage[] | null }).status_pages ?? [],
    enabled: canRead,
    selection: "all",
  });
  const shownMonitors = monitors.data ? inSelection(monitors.data, sel.value) : null;
  const down = shownMonitors?.filter((m) => m.state === "down").length ?? 0;
  const shownPages = pages.data ? inSelection(pages.data, sel.value) : null;
  // The tabs keep the selection and the page's instance filter (?on=).
  const selected = params.get("instance");
  const hinted = params.get("on");
  const keep = new URLSearchParams({ ...(selected && { instance: selected }), ...(hinted && { on: hinted }) }).toString();
  const instanceSearch = keep ? `?${keep}` : "";
  const count = (n: number | undefined) => n !== undefined && <span className="text-xs text-muted tabular-nums">{n}</span>;
  return (
    <>
      <PageHeader
        title="Uptime"
        description="npme checks your hosts and other addresses on a schedule and opens an incident when a check keeps failing. Notification rules can tell you when a monitor goes down or comes back."
        actions={
          current === "monitors"
            ? can("uptime:write", "*") && <NewOnInstanceButton to="/uptime/monitors/new" label="Add monitor" />
            : current === "status-pages" &&
              can("uptime:write", "*") && (
                <Button onClick={() => setAddingPage(true)}>
                  <Plus aria-hidden />
                  Add status page
                </Button>
              )
        }
      />
      <Tabs value={current} className="mb-4">
        <TabsList aria-label="Uptime">
          {sections
            .filter((t) => t.value !== "settings" || canRead)
            .map((t) => (
              <TabsTrigger key={t.value} value={t.value} asChild>
                <Link to={{ pathname: t.to, search: instanceSearch }}>
                  {t.label}
                  {t.value === "monitors" && count(shownMonitors?.length)}
                  {t.value === "monitors" && down > 0 && <span className="text-xs font-normal text-danger">{down} down</span>}
                  {t.value === "status-pages" && count(shownPages?.length)}
                </Link>
              </TabsTrigger>
            ))}
        </TabsList>
      </Tabs>
      {current === "monitors" ? (
        <MonitorsTab />
      ) : current === "incidents" ? (
        <>
          <InstanceTabs className="mb-4" />
          <IncidentsTab openOnly={openOnly} onOpenOnlyChange={(v) => setParams({ ...(selected && { instance: selected }), ...(hinted && { on: hinted }), ...(v && { open: "1" }) }, { replace: true })} />
        </>
      ) : current === "status-pages" ? (
        <StatusPagesTab adding={addingPage} onAddingChange={setAddingPage} />
      ) : (
        <>
          <InstanceTabs className="mb-4" />
          {canRead && (
            <UptimeSettingsCard description="Default checks for new hosts, how long check results are kept, and whether ping works. Saved changes are recorded in the audit log." />
          )}
        </>
      )}
    </>
  );
}
