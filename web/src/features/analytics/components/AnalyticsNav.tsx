import { Download } from "lucide-react";
import { NavLink, useSearchParams } from "react-router";
import { Button } from "../../../components/ui/button";
import { Select } from "../../../components/ui/select";
import { Tooltip } from "../../../components/ui/tooltip";
import { cn } from "../../../lib/cn";
import { formatNumber } from "../../../lib/format";
import { CSV_MAX_ROWS, requestsCsvUrl, useExportInstance, useRawDays } from "../api";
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
  // The instance selector stays when the user moves between the views.
  const [sp] = useSearchParams();
  const q = toSearch(state);
  const instance = sp.get("instance");
  if (instance) q.set("instance", instance);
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

export const csvNote = `Single requests of this range and these filters, newest first, up to ${formatNumber(CSV_MAX_ROWS)} rows. Times are UTC.`;

/**
 * Download of the single requests of the range and filters as CSV (a plain link: the browser downloads it with the
 * session cookie), with a short visible note. Disabled with an explanation when the range starts before the raw
 * retention.
 */
export function CsvLink({ state, now }: { state: AnalyticsState; now: number }) {
  const blocked = useCsvBlocked(state, now);
  const instance = useExportInstance(state);
  const note = "text-xs text-muted";
  if (instance === undefined) {
    // All instances: a CSV file comes from one instance.
    return (
      <span className="inline-flex items-center gap-2">
        <Tooltip content="A CSV export comes from one instance. Pick an instance in the selector, or filter by one of its hosts.">
          <Button variant="secondary" size="sm" aria-disabled className="cursor-not-allowed opacity-50" onClick={(e) => e.preventDefault()}>
            <Download aria-hidden />
            Download CSV
          </Button>
        </Tooltip>
        <span className={note}>Pick one instance</span>
      </span>
    );
  }
  if (blocked) {
    return (
      <span className="inline-flex items-center gap-2">
        <Tooltip content={blocked.reason}>
          <Button variant="secondary" size="sm" aria-disabled className="cursor-not-allowed opacity-50" onClick={(e) => e.preventDefault()}>
            <Download aria-hidden />
            Download CSV
          </Button>
        </Tooltip>
        <span className={note}>Only for the last {blocked.days} days</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-2">
      <Tooltip content={csvNote}>
        <Button asChild variant="secondary" size="sm">
          <a href={requestsCsvUrl(state, now, instance)} download>
            <Download aria-hidden />
            Download CSV
          </a>
        </Button>
      </Tooltip>
      <span className={note}>Up to {formatNumber(CSV_MAX_ROWS)} rows</span>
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
