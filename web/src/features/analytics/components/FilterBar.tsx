import { EyeOff } from "lucide-react";
import { OpenHostLink } from "../../hosts/HostLinks";
import { useHostName } from "../api";
import { condText } from "../labels";
import { SegmentsMenu } from "../segments/SegmentsMenu";
import { clearFilters, withoutCond, withoutFilter, type AnalyticsState, type ChangeState } from "../state";
import { FilterBuilder } from "./FilterBuilder";
import { FilterChip } from "./FilterChip";

const botNames = { exclude: "Without bots", only: "Bots only" };

/**
 * "Own traffic hidden — Show": a muted line when an answer left out a traffic class (hidden), with a toggle to
 * traffic=all and back. Renders nothing otherwise (and for the Live segments remote / local).
 */
export function HiddenTraffic({ state, hidden, onChange }: { state: AnalyticsState; hidden: boolean; onChange: (next: AnalyticsState) => void }) {
  const link = "font-medium text-accent hover:underline";
  if (state.traffic === "all") {
    return (
      <p className="flex flex-wrap items-center gap-1.5 text-xs text-muted">
        Own traffic shown (own addresses, private networks and npme's checks) —
        <button type="button" className={link} onClick={() => onChange({ ...state, traffic: "" })}>
          Hide
        </button>
      </p>
    );
  }
  if (state.traffic === "remote" || state.traffic === "local") {
    return (
      <p className="flex flex-wrap items-center gap-1.5 text-xs text-muted">
        {state.traffic === "remote" ? "Only remote traffic (requests from other addresses)" : "Only local traffic (own addresses, private networks and npme's checks)"} —
        <button type="button" className={link} onClick={() => onChange({ ...state, traffic: "" })}>
          Reset
        </button>
      </p>
    );
  }
  if (!hidden) return null;
  return (
    <p className="flex flex-wrap items-center gap-1.5 text-xs text-muted">
      <EyeOff className="size-3.5" aria-hidden />
      <span title="Settings → Analytics → Hide from analytics: own addresses, special addresses (private networks) and npme's own checks">Own traffic hidden</span> —
      <button type="button" className={link} onClick={() => onChange({ ...state, traffic: "all" })}>
        Show
      </button>
    </p>
  );
}

/**
 * The filters of an analytics view: the saved filters ("Saved"), "+ Filter" (field, condition, values), the active
 * filters as chips (a click edits, × removes), "Clear all", and the hidden-traffic line.
 * <FilterBar state={s} now={now} onChange={set} hidden={summary.data?.hidden} />
 */
export function FilterBar({
  state,
  now,
  onChange,
  hidden = false,
  rawNote,
  trafficLine = true,
}: {
  state: AnalyticsState;
  now: number;
  onChange: ChangeState;
  /** Some answer of the view says hidden: true. */
  hidden?: boolean;
  /** Note under raw-only conditions in the editor ("which are kept for 7 days"). */
  rawNote?: string;
  /** false: no hidden-traffic line (the live view has its own traffic control). */
  trafficLine?: boolean;
}) {
  const hostName = useHostName();
  const host = state.filters.host;
  const bots = state.bots !== "include" ? botNames[state.bots] : null;
  const count = (host ? 1 : 0) + state.conds.length + (bots ? 1 : 0);
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2" aria-label="Active filters" role="group">
        <SegmentsMenu state={state} onChange={onChange} />
        <FilterBuilder state={state} now={now} onChange={onChange} rawNote={rawNote} />
        {host && (
          <FilterChip
            state={state}
            now={now}
            index={null}
            editable={false}
            title={`Host ${hostName(host)}`}
            label={
              <>
                <span className="text-muted">Host</span>
                <span className="min-w-0 truncate font-medium">{hostName(host)}</span>
              </>
            }
            onChange={onChange}
            onRemove={() => onChange(withoutFilter(state, "host"))}
          />
        )}
        {host && <OpenHostLink hostKey={host} />}
        {state.conds.map((c, i) => {
          const t = condText(c);
          return (
            <FilterChip
              key={`${i}:${c.field}:${c.op}:${c.values.join("\u0000")}`}
              state={state}
              now={now}
              index={i}
              rawNote={rawNote}
              title={`${t.field} ${t.op} ${t.values}`}
              label={
                <>
                  <span className="text-muted">{t.field}</span>
                  <span className={c.op === "not" ? "text-danger" : "text-muted"}>{t.op}</span>
                  <span className="min-w-0 truncate font-medium">{t.values}</span>
                </>
              }
              onChange={onChange}
              onRemove={() => onChange(withoutCond(state, i))}
            />
          );
        })}
        {bots && (
          <FilterChip
            state={state}
            now={now}
            index={null}
            bots
            title={bots}
            label={<span className="font-medium">{bots}</span>}
            onChange={onChange}
            onRemove={() => onChange({ ...state, bots: "include" })}
          />
        )}
        {count > 1 && (
          <button type="button" className="px-1 text-[13px] font-medium text-accent hover:underline" onClick={() => onChange(clearFilters(state))}>
            Clear all
          </button>
        )}
      </div>
      {trafficLine && <HiddenTraffic state={state} hidden={hidden} onChange={onChange} />}
    </div>
  );
}
