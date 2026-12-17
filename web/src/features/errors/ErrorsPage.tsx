import { Database, TriangleAlert } from "lucide-react";
import { useCallback, useEffect, useMemo } from "react";
import { Link, useLocation, useSearchParams } from "react-router";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { Button } from "../../components/ui/button";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { formatDateTime } from "../../lib/format";
import { problemCode } from "../../lib/problem";
import { OFF } from "../analytics/api";
import { DAY_MS, RANGE_MS, useAnalyticsNow } from "../analytics/state";
import { useCan } from "../auth/useMe";
import { useAnalyticsSettings } from "../hosts/api";
import { useHostNames } from "../uptime/api";
import { useErrorSettings, useErrorTimeseries } from "./api";
import { ErrorFilters } from "./ErrorFilters";
import { ErrorsChart } from "./ErrorsChart";
import { GroupsTab } from "./GroupsTab";
import { IncidentsTab } from "./IncidentsTab";
import { errorParams, errorRange, errorSearch, parseErrorSearch, type ErrorFilters as Filters } from "./model";
import { RawTab } from "./RawTab";

type Tab = "groups" | "raw" | "incidents";

const tabs: { value: Tab; label: string; to: string }[] = [
  { value: "groups", label: "Groups", to: "/errors" },
  { value: "raw", label: "Raw", to: "/errors/raw" },
  { value: "incidents", label: "Incidents", to: "/errors/incidents" },
];

/** /errors, /errors/raw and /errors/incidents (the tab follows the URL; the filters are in the search string). */
export function ErrorsPage() {
  const can = useCan();
  const { pathname } = useLocation();
  const [sp, setSp] = useSearchParams();
  const raw = sp.toString();
  const filters = useMemo(() => parseErrorSearch(new URLSearchParams(raw)), [raw]);
  const openOnly = sp.get("open") === "1";
  const current: Tab = pathname.endsWith("/raw") ? "raw" : pathname.endsWith("/incidents") ? "incidents" : "groups";

  // Relative ranges end at the next minute boundary; now moves on with a filter change, tab focus or every 30 s in a
  // new minute, so the 30 s refetches cover the newest errors.
  const { now, freshen, reset } = useAnalyticsNow();
  useEffect(() => {
    const t = setInterval(freshen, 30_000);
    return () => clearInterval(t);
  }, [freshen]);

  const allowed = can("logs:read");
  const hostNames = useHostNames();
  const settings = useErrorSettings(allowed && can("logs:read", "*"));
  const days = useAnalyticsSettings().data?.raw_retention_days;
  const params = errorParams(filters, now, days);
  // Shares the chart's query; only used to see whether error reports are available.
  const series = useErrorTimeseries(params, allowed && current !== "incidents");

  const search = (f: Filters, open = false) => {
    const s = errorSearch(f);
    if (open) s.set("open", "1");
    return s.toString();
  };
  const change = useCallback(
    (next: Filters) => {
      if (next.range !== filters.range) reset();
      else freshen();
      const s = errorSearch(next);
      if (current === "incidents" && openOnly) s.set("open", "1");
      setSp(s);
    },
    [filters.range, reset, freshen, setSp, current, openOnly],
  );
  const clear = () => change({ range: filters.range });

  const header = (
    <PageHeader
      title="Errors"
      description="5xx responses, stream errors and failed nginx reloads or certificate orders, grouped by cause. An incident opens when the error rate of a host jumps."
    />
  );
  if (!allowed) {
    return (
      <>
        {header}
        <EmptyState icon={<TriangleAlert />} title="No access to errors" description="Your account or token needs the logs:read permission." />
      </>
    );
  }

  const { clipped } = errorRange(filters, now, days);
  const reportsOff = problemCode(series.error) === OFF;

  let body;
  if (current === "incidents") {
    body = (
      <div className="space-y-4">
        <ErrorFilters filters={filters} onChange={change} hostNames={hostNames} causes={undefined} onlyHost />
        <IncidentsTab
          host={filters.host ?? ""}
          openOnly={openOnly}
          onOpenOnlyChange={(v) => setSp(search(filters, v), { replace: true })}
          hostNames={hostNames}
        />
      </div>
    );
  } else if (reportsOff) {
    body = (
      <EmptyState
        icon={<Database />}
        title="Error reports need the analytics database"
        description="Incidents still work."
        action={
          <Button asChild variant="secondary">
            <Link to={{ pathname: "/errors/incidents", search: search(filters) }}>Show incidents</Link>
          </Button>
        }
      />
    );
  } else {
    body = (
      <div className="space-y-5">
        <div className="space-y-2">
          <ErrorFilters filters={filters} onChange={change} hostNames={hostNames} causes={settings.data?.causes ?? undefined} />
          {clipped && days !== undefined && RANGE_MS[filters.range] > days * DAY_MS && (
            <p className="text-xs text-muted">
              Error rows are kept for {days} days, so this goes back to {formatDateTime(Number(params.from))} only.
            </p>
          )}
        </div>
        <ErrorsChart params={params} cause={filters.cause} onCause={(cause) => change({ ...filters, cause })} />
        {current === "raw" ? (
          <RawTab params={params} filters={filters} hostNames={hostNames} onClear={clear} />
        ) : (
          <GroupsTab params={params} filters={filters} hostNames={hostNames} onClear={clear} />
        )}
      </div>
    );
  }

  return (
    <>
      {header}
      <Tabs value={current} className="mb-5">
        <TabsList aria-label="Errors">
          {tabs.map((t) => (
            <TabsTrigger key={t.value} value={t.value} asChild>
              <Link to={{ pathname: t.to, search: search(filters) }}>{t.label}</Link>
            </TabsTrigger>
          ))}
        </TabsList>
      </Tabs>
      {body}
    </>
  );
}
