import { X } from "lucide-react";
import { useHostName } from "../api";
import { filterNames, filterValueLabel } from "../labels";
import { FILTER_KEYS, withoutFilter, type AnalyticsState } from "../state";

const botNames = { exclude: "Without bots", only: "Bots only" };

/**
 * The active filters as removable chips; renders nothing without filters.
 * <FilterBar state={s} onChange={set} />
 */
export function FilterBar({ state, onChange }: { state: AnalyticsState; onChange: (next: AnalyticsState) => void }) {
  const hostName = useHostName();
  const keys = FILTER_KEYS.filter((k) => state.filters[k]);
  const bots = state.bots !== "include" ? botNames[state.bots] : null;
  if (keys.length === 0 && !bots) return null;
  const chip = "inline-flex max-w-full items-center gap-1 rounded-full border border-line bg-surface py-0.5 pr-1 pl-2.5 text-[13px]";
  const remove = "grid size-5 shrink-0 place-items-center rounded-full text-muted hover:bg-raised hover:text-ink";
  return (
    <div className="flex flex-wrap items-center gap-2" aria-label="Active filters" role="group">
      {keys.map((k) => {
        const value = filterValueLabel(k, state.filters[k]!, hostName);
        return (
          <span key={k} className={chip}>
            <span className="text-muted">{filterNames[k]}</span>
            <span className="min-w-0 truncate font-medium" title={value}>
              {value}
            </span>
            <button type="button" className={remove} aria-label={`Remove filter ${filterNames[k]} ${value}`} onClick={() => onChange(withoutFilter(state, k))}>
              <X className="size-3.5" aria-hidden />
            </button>
          </span>
        );
      })}
      {bots && (
        <span className={chip}>
          <span className="font-medium">{bots}</span>
          <button type="button" className={remove} aria-label={`Remove filter ${bots}`} onClick={() => onChange({ ...state, bots: "include" })}>
            <X className="size-3.5" aria-hidden />
          </button>
        </span>
      )}
      {keys.length + (bots ? 1 : 0) > 1 && (
        <button type="button" className="px-1 text-[13px] font-medium text-accent hover:underline" onClick={() => onChange({ ...state, bots: "include", filters: {} })}>
          Clear all
        </button>
      )}
    </div>
  );
}
