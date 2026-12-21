import { Download } from "lucide-react";
import { NavLink, useSearchParams } from "react-router";
import { Button } from "../../../components/ui/button";
import { Select } from "../../../components/ui/select";
import { Tooltip } from "../../../components/ui/tooltip";
import { cn } from "../../../lib/cn";
import { formatNumber } from "../../../lib/format";
import { useFleetInstances } from "../../fleet/lists";
import { HINT_PARAM, SELECTION_PARAM } from "../../fleet/selection";
import { CSV_MAX_ROWS, requestsCsvUrl, useExportInstance, useRawDays, useRetentionLeftOut } from "../api";
import { DAY_MS, resolveRange, toSearch, type AnalyticsState, type Bots } from "../state";

const views = [
  { to: "/analytics", label: "Overview" },
  { to: "/analytics/requests", label: "Requests" },
  { to: "/analytics/live", label: "Live" },
];

/**
 * Links between the analytics views (overview, single requests, live); each keeps the range and filters.
 * <AnalyticsViews state={s} />
 */
export function AnalyticsViews({ state }: { state: AnalyticsState }) {
  // The selection (?instance=) and a hint (?on=) stay when the user moves between the views.
  const [sp] = useSearchParams();
  const q = toSearch(state);
  for (const k of [SELECTION_PARAM, HINT_PARAM]) {
    const v = sp.get(k);
    if (v) q.set(k, v);
  }
  const search = q.toString();
  return (
    <nav aria-label="Analytics views" className="inline-flex rounded-lg border border-line bg-surface p-0.5">
      {views.map((v) => (
        <NavLink
          key={v.to}
          to={{ pathname: v.to, search }}
          end
          className={({ isActive }) =>
            cn("flex h-7 items-center rounded-md px-2.5 text-[13px] font-medium text-muted transition-colors hover:text-ink", isActive && "bg-raised text-ink")
          }
        >
          {v.label}
        </NavLink>
      ))}
    </nav>
  );
}

/** Why the CSV export is not possible for this range (it must start inside the raw retention), or null. */
export function useCsvBlocked(state: AnalyticsState, now: number): { reason: string; days: number } | null {
  const days = useRawDays(state);
  if (days === undefined) return null;
  const { from } = resolveRange(state, now);
  if (from >= now - days * DAY_MS) return null;
  return {
    reason: `Single requests are kept for ${days} days, and the export lists single requests. Choose a range within the last ${days} days.`,
    days,
  };
}

/** Note of the fleet export (selector "All"). */
export const fleetCsvNote = `Rows of every instance, newest first, up to 100 000 rows. Offline instances are left out.`;

export const csvNote = `Single requests of this range and these filters, newest first, up to ${formatNumber(CSV_MAX_ROWS)} rows. Times are UTC.`;

/**
 * Download of the single requests of the range and filters as CSV (a plain link: the browser downloads it with the
 * session cookie), with a short visible note. Disabled with an explanation when the range starts before the raw
 * retention.
 */
export function CsvLink({ state, now }: { state: AnalyticsState; now: number }) {
  const blocked = useCsvBlocked(state, now);
  const instance = useExportInstance(state);
  const fleet = useFleetInstances();
  const all = instance === "all";
  const retention = useRetentionLeftOut(state, now, all);
  const note = "text-xs text-muted";
  const everyLeftOut = all && retention.sources > 0 && retention.leftOut.length === retention.sources;
  if (blocked || everyLeftOut) {
    const reason = blocked
      ? blocked.reason
      : "Every instance keeps single requests for a shorter time than this range, and the export lists single requests. Choose a later start.";
    return (
      <span className="inline-flex items-center gap-2">
        <Tooltip content={reason}>
          <Button variant="secondary" size="sm" aria-disabled className="cursor-not-allowed opacity-50" onClick={(e) => e.preventDefault()}>
            <Download aria-hidden />
            Download CSV
          </Button>
        </Tooltip>
        <span className={note}>{blocked ? `Only for the last ${blocked.days} days` : "Range too old for every instance"}</span>
      </span>
    );
  }
  // All instances: one file from the fleet export; instances that cannot answer now are named before the download.
  const offline = all ? fleet.instances.filter((i) => i.state === "offline" || i.state === "connecting").map((i) => i.name) : [];
  const otherVersion = all ? fleet.instances.filter((i) => i.state === "version_mismatch").map((i) => i.name) : [];
  return (
    <span className="inline-flex flex-wrap items-center gap-2">
      <Tooltip content={all ? fleetCsvNote : csvNote}>
        <Button asChild variant="secondary" size="sm">
          <a href={requestsCsvUrl(state, now, instance)} download>
            <Download aria-hidden />
            Download CSV
          </a>
        </Button>
      </Tooltip>
      <span className={note}>{all ? `All instances, up to ${formatNumber(CSV_MAX_ROWS)} rows` : `Up to ${formatNumber(CSV_MAX_ROWS)} rows`}</span>
      {offline.length > 0 && <span className={note}>Offline, left out: {offline.join(", ")}</span>}
      {retention.leftOut.map((r) => (
        <span key={r.name} className={note}>
          {r.name} left out: {r.days > 0 ? `keeps raw rows ${r.days} days` : "stores no raw rows"}
        </span>
      ))}
      {otherVersion.length > 0 && <span className={note}>Other npme version, left out if it does not answer: {otherVersion.join(", ")}</span>}
    </span>
  );
}

const botOptions: { value: Bots; label: string }[] = [
  { value: "include", label: "All requests" },
  { value: "exclude", label: "Without bots" },
  { value: "only", label: "Bots only" },
];

/** Bots filter: all requests, without bots, or bots only. */
export function BotsSelect({ state, onChange, id }: { state: AnalyticsState; onChange: (next: AnalyticsState) => void; id: string }) {
  return (
    <div className="flex items-center gap-2">
      <span id={id} className="text-[13px] text-muted">
        Bots
      </span>
      <Select aria-labelledby={id} value={state.bots} onValueChange={(v) => onChange({ ...state, bots: v as Bots })} options={botOptions} className="h-8 w-36" />
    </div>
  );
}
