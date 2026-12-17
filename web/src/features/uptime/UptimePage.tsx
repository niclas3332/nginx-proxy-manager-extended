import { Plus } from "lucide-react";
import { Link, useLocation, useSearchParams } from "react-router";
import { PageHeader } from "../../components/PageHeader";
import { Button } from "../../components/ui/button";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { useCan } from "../auth/useMe";
import { IncidentsTab } from "./IncidentsTab";
import { MonitorsTab } from "./MonitorsTab";

const tabs = [
  { value: "monitors", label: "Monitors", to: "/uptime" },
  { value: "incidents", label: "Incidents", to: "/uptime/incidents" },
];

/** /uptime and /uptime/incidents (the tab follows the URL). */
export function UptimePage() {
  const can = useCan();
  const { pathname } = useLocation();
  const [params, setParams] = useSearchParams();
  const current = pathname.endsWith("/incidents") ? "incidents" : "monitors";
  const openOnly = params.get("open") === "1";
  return (
    <>
      <PageHeader
        title="Uptime"
        description="npme checks your hosts and other addresses on a schedule and opens an incident when a check keeps failing. Notification rules can tell you when a monitor goes down or comes back."
        actions={
          current === "monitors" &&
          can("uptime:write") && (
            <Button asChild>
              <Link to="/uptime/monitors/new">
                <Plus aria-hidden />
                Add monitor
              </Link>
            </Button>
          )
        }
      />
      <Tabs value={current} className="mb-5">
        <TabsList aria-label="Uptime">
          {tabs.map((t) => (
            <TabsTrigger key={t.value} value={t.value} asChild>
              <Link to={t.to}>{t.label}</Link>
            </TabsTrigger>
          ))}
        </TabsList>
      </Tabs>
      {current === "monitors" ? (
        <MonitorsTab />
      ) : (
        <IncidentsTab openOnly={openOnly} onOpenOnlyChange={(v) => setParams(v ? { open: "1" } : {}, { replace: true })} />
      )}
    </>
  );
}
