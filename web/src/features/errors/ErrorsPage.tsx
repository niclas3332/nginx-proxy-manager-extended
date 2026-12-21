import { useIsFetching, useQueries, useQueryClient } from "@tanstack/react-query";
import { Database, RotateCw, TriangleAlert } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useLocation, useSearchParams } from "react-router";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { Button } from "../../components/ui/button";
import { SkeletonRows } from "../../components/ui/skeleton";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { qk } from "../../api/keys";
import { formatDateTime } from "../../lib/format";
import { problemCode } from "../../lib/problem";
import { OFF } from "../analytics/api";
import { DAY_MS, RANGE_MS, useAnalyticsNow } from "../analytics/state";
import { useCan } from "../auth/useMe";
import type { InstanceRef } from "../fleet/context";
import { analyticsSettingsQuery } from "../hosts/api";
import { selectionRef, useFleetInstances, useMergedList, useSelection, type Selection } from "../fleet/lists";
import { hostsQuery, type Host } from "../hosts/api";
import { useErrorSettings, useErrorTimeseries } from "./api";
import { BrokenEndpoints } from "./BrokenEndpoints";
import { ErrorFilters } from "./ErrorFilters";
import { ErrorsChart } from "./ErrorsChart";
import { GroupsTab } from "./GroupsTab";
import { IncidentsTab } from "./IncidentsTab";
import { DEFAULT_RAW_DAYS, errorParams, errorRange, errorSearch, hostKey, hostSelection, parseErrorSearch, timerMayMoveRange, withSelection, type ErrorFilters as Filters } from "./model";
import { RawTab } from "./RawTab";

type Tab = "groups" | "raw" | "incidents" | "broken";

const tabs: { value: Tab; label: string; to: string }[] = [
  { value: "groups", label: "Groups", to: "/errors" },
  { value: "raw", label: "Raw", to: "/errors/raw" },
  { value: "incidents", label: "Incidents", to: "/errors/incidents" },
  { value: "broken", label: "Broken endpoints", to: "/errors/broken" },
];

/**
 * The raw retention (days) the error range is clipped to: the one of the instance the reports ask (a host filter or
 * the selected instance), under All the shortest of every instance that answers, so none of them answers 422
 * range_outside_raw_retention. ready: every needed setting answered or failed (enabled false: at once).
 */
function useRawRetention(enabled: boolean, liveSelection: Selection | undefined): { days?: number; ready: boolean } {
  const fleet = useFleetInstances();
  const sel = useSelection();
  const target: Selection = fleet.isController ? (liveSelection ?? sel.value) : "local";
  const refs: InstanceRef[] =
    target === "all" ? [null, ...fleet.instances.filter((i) => i.state !== "offline" && i.state !== "connecting").map((i) => i.id)] : [selectionRef(target) ?? null];
  const results = useQueries({ queries: refs.map((r) => analyticsSettingsQuery(r, enabled)) });
  const known = results.map((r) => r.data?.raw_retention_days).filter((d): d is number => d !== undefined);
  return { days: known.length > 0 ? Math.min(...known) : undefined, ready: !enabled || results.every((r) => !r.isPending) };
}

/** /errors, /errors/raw, /errors/incidents and /errors/broken (the tab follows the URL; the filters are in the search string). */
export function ErrorsPage() {
  const can = useCan();
  const { pathname } = useLocation();
  const [sp, setSp] = useSearchParams();
  const raw = sp.toString();
  const filters = useMemo(() => parseErrorSearch(new URLSearchParams(raw)), [raw]);
  const openOnly = sp.get("open") === "1";
  const current: Tab = pathname.endsWith("/raw") ? "raw" : pathname.endsWith("/incidents") ? "incidents" : pathname.endsWith("/broken") ? "broken" : "groups";

  // Relative ranges end at the next minute boundary; now moves on with a filter change, tab focus, Refresh, and every
  // 30 s in a new minute (so the 30 s refetches cover the newest errors) except while the Raw tab holds pages loaded
  // with "Load more" (timerMayMoveRange).
  const { now, freshen, reset } = useAnalyticsNow();
  const [rawPages, setRawPages] = useState(0);
  useEffect(() => {
    const t = setInterval(() => {
      if (timerMayMoveRange(current, rawPages)) freshen();
    }, 30_000);
    return () => clearInterval(t);
  }, [freshen, current, rawPages]);
  const qc = useQueryClient();
  const fetching = useIsFetching({ queryKey: qk.errorsAll }) > 0;
  const refresh = () => {
    reset();
    void qc.invalidateQueries({ queryKey: qk.errorsAll });
  };

  const allowed = can("logs:read");
  const fleet = useFleetInstances();
  const selection = useSelection();
  const showInstance = fleet.isController && selection.value === "all";
  // Hosts of every selected instance: names by hostKey, and the labels of the host filter (with the instance for All).
  const { query: hostList } = useMergedList({
    op: "list-hosts",
    local: hostsQuery,
    pick: (b) => (b as { hosts?: Host[] | null }).hosts ?? [],
    enabled: can("hosts:read"),
  });
  const hostNames = useMemo(() => (hostList.data ? new Map(hostList.data.map((h) => [hostKey(h._instance, h.id), h.name])) : null), [hostList.data]);
  const hostChoices = useMemo(
    () => (hostList.data ? new Map(hostList.data.map((h) => [hostKey(h._instance, h.id), showInstance ? `${h.name} · ${h._instanceName}` : h.name])) : null),
    [hostList.data, showInstance],
  );
  // A host filter names one instance: live calls go to that instance only.
  const liveSelection = hostSelection(filters.host);
  const settings = useErrorSettings(allowed && can("logs:read", "*"));
  // The range is clipped to the raw retention (else 422 range_outside_raw_retention). Without analytics:read it uses
  // the server default; a shorter stored retention then shows the server's error with its hint. With analytics:read
  // the reports wait for the settings, so the first request already has the right range.
  const canAnalytics = can("analytics:read", "any");
  const retention = useRawRetention(canAnalytics, liveSelection);
  const days = canAnalytics ? retention.days : undefined;
  const ready = retention.ready;
  const params = errorParams(filters, now, days ?? DEFAULT_RAW_DAYS);
  // Shares the chart's query; only used to see whether error reports are available.
  const series = useErrorTimeseries(params, allowed && ready && current !== "incidents" && current !== "broken", liveSelection);

  const search = (f: Filters, open = false) => {
    const s = withSelection(errorSearch(f), selection.chosen, selection.hint);
    if (open) s.set("open", "1");
    return s.toString();
  };
  const change = useCallback(
    (next: Filters) => {
      if (next.range !== filters.range) reset();
      else freshen();
      const s = withSelection(errorSearch(next), selection.chosen, selection.hint);
      if (current === "incidents" && openOnly) s.set("open", "1");
      setSp(s);
    },
    [filters.range, reset, freshen, setSp, current, openOnly, selection.chosen, selection.hint],
  );
  const clear = () => change({ range: filters.range });

  const header = (
    <PageHeader
      title="Errors"
      description="5xx responses, stream errors and failed nginx reloads or certificate orders, grouped by cause. An incident opens when the error rate of a host jumps; a broken endpoint is a path that worked and now fails."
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

  const { clipped } = errorRange(filters, now, days ?? DEFAULT_RAW_DAYS);
  // A controller reads every instance: the reports are off when each of them answered analytics_unavailable.
  const reportsOff = fleet.isController
    ? (series.instances?.length ?? 0) > 0 && (series.instances ?? []).every((i) => i.error === OFF)
    : problemCode(series.query.error) === OFF;

  let body;
  if (current === "incidents") {
    body = (
      <div className="space-y-4">
        <ErrorFilters filters={filters} onChange={change} hostNames={hostChoices} causes={undefined} onlyHost />
        <IncidentsTab
          host={filters.host ?? ""}
          openOnly={openOnly}
          onOpenOnlyChange={(v) => setSp(search(filters, v), { replace: true })}
          hostNames={hostNames}
        />
      </div>
    );
  } else if (current === "broken") {
    body = (
      <div className="space-y-4">
        <ErrorFilters filters={filters} onChange={change} hostNames={hostChoices} causes={undefined} onlyHost />
        <BrokenEndpoints host={filters.host ?? ""} hostNames={hostNames} showInstance={showInstance} />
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
          <div className="flex items-start gap-2">
            <div className="min-w-0 flex-1">
              <ErrorFilters filters={filters} onChange={change} hostNames={hostChoices} causes={settings.data?.causes ?? undefined} />
            </div>
            <Button variant="ghost" size="icon" aria-label="Refresh now" title="Refresh now" onClick={refresh}>
              <RotateCw className={fetching ? "animate-spin" : undefined} aria-hidden />
            </Button>
          </div>
          {clipped && days !== undefined && RANGE_MS[filters.range] > days * DAY_MS && (
            <p className="text-xs text-muted">
              Error rows are kept for {days} days, so this goes back to {formatDateTime(Number(params.from))} only.
            </p>
          )}
        </div>
        {!ready ? (
          <SkeletonRows rows={8} />
        ) : (
          <>
            <ErrorsChart params={params} cause={filters.cause} onCause={(cause) => change({ ...filters, cause })} selection={liveSelection} />
            {current === "raw" ? (
              <RawTab params={params} filters={filters} hostNames={hostNames} selection={liveSelection} showInstance={showInstance} onClear={clear} onPages={setRawPages} />
            ) : (
              <GroupsTab params={params} filters={filters} hostNames={hostNames} selection={liveSelection} showInstance={showInstance} onClear={clear} />
            )}
          </>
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
