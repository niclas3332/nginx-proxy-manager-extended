import { Link, useLocation } from "react-router";
import { PageHeader } from "../../components/PageHeader";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { ChannelsTab } from "./ChannelsTab";
import { HistoryTab } from "./HistoryTab";
import { RulesTab } from "./RulesTab";

const tabs = [
  { value: "channels", label: "Channels", to: "/notifications" },
  { value: "rules", label: "Rules", to: "/notifications/rules" },
  { value: "history", label: "History", to: "/notifications/history" },
];

export function NotificationsPage() {
  const { pathname } = useLocation();
  const current = pathname.endsWith("/rules")
    ? "rules"
    : pathname.endsWith("/history")
      ? "history"
      : "channels";
  return (
    <>
      <PageHeader
        title="Notifications"
        description="npme tells you when a certificate is about to expire, nginx rejects a configuration, a login comes from a new address or an update is available. Channels are the places it sends to, rules pick what goes where."
      />
      <Tabs value={current} className="mb-5">
        <TabsList aria-label="Notifications">
          {tabs.map((t) => (
            <TabsTrigger key={t.value} value={t.value} asChild>
              <Link to={t.to}>{t.label}</Link>
            </TabsTrigger>
          ))}
        </TabsList>
      </Tabs>
      {current === "channels" ? (
        <ChannelsTab />
      ) : current === "rules" ? (
        <RulesTab />
      ) : (
        <HistoryTab />
      )}
    </>
  );
}
