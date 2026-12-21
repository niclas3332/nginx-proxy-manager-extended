import { BarChart3, RotateCw } from "lucide-react";
import { useCallback, useEffect, useId, useState } from "react";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { Button } from "../../components/ui/button";
import { Select } from "../../components/ui/select";
import { Skeleton } from "../../components/ui/skeleton";
import { Switch } from "../../components/ui/switch";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { AnalyticsOff } from "../settings/AnalyticsSettingsForm";
import { analyticsOff, useRawDays, useSummary, useTop, type Dimension } from "./api";
import { AnalyticsCard } from "./components/AnalyticsCard";
import { AnalyticsViews, CsvLink } from "./components/AnalyticsNav";
import { CountryTable } from "./components/CountryTable";
import { FilterBar } from "./components/FilterBar";
import { KpiTiles } from "./components/KpiTiles";
import { RangePicker } from "./components/RangePicker";
import { TimeseriesChart } from "./components/TimeseriesChart";
import { TopTable } from "./components/TopTable";
import { WorldMap } from "./components/WorldMap";
import { DAY_MS, hasRawFilter, resolveRange, useAnalyticsNow, useAnalyticsState, type AnalyticsState, type SetOpts, type Bots } from "./state";

const botOptions: { value: Bots; label: string }[] = [
  { value: "include", label: "All requests" },
  { value: "exclude", label: "Without bots" },
  { value: "only", label: "Bots only" },
];

const topCards: Dimension[] = ["domains", "paths", "referrers", "browsers", "os", "devices", "status", "slowest_paths", "ips", "asns", "bots"];

/** Countries: world map and list from one top-list query (up to 100 countries). */
function CountriesCard({ state, now, onChange }: { state: AnalyticsState; now: number; onChange: (next: AnalyticsState) => void }) {
  const query = useTop(state, now, "countries", 100);
  return (
    <AnalyticsCard
      title="Countries"
      description="Where requests come from (GeoIP). Click a country to filter by it."
      source={query.data?.source}
      query={query}
    >
      {(d) => (
        <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_18rem]">
          <WorldMap items={d.items ?? []} state={state} onChange={onChange} />
          <CountryTable items={d.items ?? []} source={d.source} state={state} onChange={onChange} />
        </div>
      )}
    </AnalyticsCard>
  );
}

/** Analytics overview (spec §6.4): range, filters in the URL, totals, time series, map and top lists. */
export function AnalyticsPage() {
  const can = useCan();
  const [state, setState] = useAnalyticsState();
  const { now, refresh, freshen, reset } = useAnalyticsNow();
  const [auto, setAuto] = useState(false);
  const ids = useId();
  const days = useRawDays(state);
  const summary = useSummary(state, now);

  // A hidden tab skips the refresh; coming back to it moves the range forward (useAnalyticsNow).
  useEffect(() => {
    if (!auto) return;
    const t = window.setInterval(() => {
      if (!document.hidden) refresh();
    }, 60_000);
    return () => window.clearInterval(t);
  }, [auto, refresh]);

  // A new range starts at the current time; filter changes keep it unless it is older than a minute.
  const change = useCallback(
    (next: AnalyticsState, opts?: SetOpts) => {
      if (next.range !== state.range || next.from !== state.from || next.to !== state.to) reset();
      else freshen();
      setState(next, opts);
    },
    [setState, reset, freshen, state.range, state.from, state.to],
  );

  // Raw-only filters (path, referrer, browser, …) need a range inside the raw retention.
  const { from } = resolveRange(state, now);
  const rawBlocked = (source: string): string | null => {
    const outside = days !== undefined ? from < now - days * DAY_MS : source === "daily";
    if (!outside) return null;
    const kept = days !== undefined ? `Single requests are kept for ${days} days` : "Single requests are no longer stored for this range";
    return `${kept}, and the {filter} filter needs them. Choose a range within the last ${days ?? "few"} days to filter by it.`;
  };

  if (!can("analytics:read", "any")) {
    return (
      <>
        <PageHeader title="Analytics" />
        <EmptyState icon={<BarChart3 />} title="No access to analytics" description="Your account or token needs the analytics:read permission." />
      </>
    );
  }

  const off = analyticsOff(summary.error, summary.instances);
  // The other cards start once the summary has answered, so with analytics off only one request fails.
  const answered = !summary.isPending;

  return (
    <>
      <PageHeader
        title="Analytics"
        description="Requests to your hosts. Click any row to filter by it; the filters are part of the URL, so you can bookmark or share a view."
        actions={
          <>
            <AnalyticsViews state={state} />
            {!off && <CsvLink state={state} now={now} />}
          </>
        }
      />
      <InstanceBanners instances={summary.instances} what="analytics" />
      {off ? (
        <AnalyticsOff hint={toProblem(summary.error).hint} />
      ) : (
        <div className="space-y-5">
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-x-5 gap-y-3">
              <RangePicker state={state} onChange={change} now={now} />
              <label className="flex items-center gap-2 text-[13px]" htmlFor={`${ids}-cmp`}>
                <Switch id={`${ids}-cmp`} checked={state.compare} onCheckedChange={(v) => change({ ...state, compare: v })} />
                Compare with previous period
              </label>
              <div className="flex items-center gap-2">
                <span id={`${ids}-bots`} className="text-[13px] text-muted">
                  Bots
                </span>
                <Select
                  aria-labelledby={`${ids}-bots`}
                  value={state.bots}
                  onValueChange={(v) => change({ ...state, bots: v as Bots })}
                  options={botOptions}
                  className="h-8 w-36"
                />
              </div>
              <div className="flex items-center gap-2 sm:ml-auto">
                <label className="flex items-center gap-2 text-[13px]" htmlFor={`${ids}-auto`} title="Moves a relative range forward and reloads every minute">
                  <Switch id={`${ids}-auto`} checked={auto} onCheckedChange={setAuto} />
                  Refresh every minute
                </label>
                <Button variant="ghost" size="icon" aria-label="Refresh now" title="Refresh now" onClick={refresh}>
                  <RotateCw className={summary.isFetching ? "animate-spin" : undefined} aria-hidden />
                </Button>
              </div>
            </div>
            <FilterBar
              state={state}
              now={now}
              onChange={change}
              hidden={summary.data?.hidden === true}
              rawNote={days !== undefined ? `which are kept for ${days} days` : undefined}
            />
            {hasRawFilter(state) && (
              <p className="text-xs text-muted">
                Filters on other fields than domain, country, status class and bots read single stored requests
                {days !== undefined ? `, which are kept for ${days} days` : ""}.
              </p>
            )}
          </div>

          <KpiTiles query={summary} state={state} />
          {answered ? (
            <>
              <TimeseriesChart state={state} now={now} onChange={change} />
              <CountriesCard state={state} now={now} onChange={change} />
              <div className="grid gap-5 md:grid-cols-2 xl:grid-cols-3">
                {topCards.map((d) => (
                  <TopTable key={d} dimension={d} state={state} now={now} onChange={change} rawBlocked={rawBlocked} />
                ))}
              </div>
            </>
          ) : (
            <Skeleton className="h-80 w-full rounded-xl" />
          )}
        </div>
      )}
    </>
  );
}
