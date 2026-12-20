import { Plus } from "lucide-react";
import { useState } from "react";
import { Link, useLocation, useSearchParams } from "react-router";
import { PageHeader } from "../../components/PageHeader";
import { Button } from "../../components/ui/button";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { useCan } from "../auth/useMe";
import { NewOnInstanceButton } from "../fleet/RunsOn";
import { IncidentsTab } from "./IncidentsTab";
import { MonitorsTab } from "./MonitorsTab";
import { StatusPagesTab } from "./StatusPagesTab";

const tabs = [
  { value: "monitors", label: "Monitors", to: "/uptime" },
  { value: "incidents", label: "Incidents", to: "/uptime/incidents" },
  { value: "status-pages", label: "Status pages", to: "/uptime/status-pages" },
];

/** /uptime, /uptime/incidents and /uptime/status-pages (the tab follows the URL). */
export function UptimePage() {
  const can = useCan();
  const { pathname } = useLocation();
  const [params, setParams] = useSearchParams();
  const [addingPage, setAddingPage] = useState(false);
  const current = pathname.endsWith("/incidents") ? "incidents" : pathname.endsWith("/status-pages") ? "status-pages" : "monitors";
  const openOnly = params.get("open") === "1";
  // The tabs keep the selected instance.
  const selected = params.get("instance");
  const instanceSearch = selected ? `?instance=${encodeURIComponent(selected)}` : "";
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
      <Tabs value={current} className="mb-5">
        <TabsList aria-label="Uptime">
          {tabs.map((t) => (
            <TabsTrigger key={t.value} value={t.value} asChild>
              <Link to={{ pathname: t.to, search: instanceSearch }}>{t.label}</Link>
            </TabsTrigger>
          ))}
        </TabsList>
      </Tabs>
      {current === "monitors" ? (
        <MonitorsTab />
      ) : current === "incidents" ? (
        <IncidentsTab openOnly={openOnly} onOpenOnlyChange={(v) => setParams({ ...(selected && { instance: selected }), ...(v && { open: "1" }) }, { replace: true })} />
      ) : (
        <StatusPagesTab adding={addingPage} onAddingChange={setAddingPage} />
      )}
    </>
  );
}
