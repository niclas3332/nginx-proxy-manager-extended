import { Check } from "lucide-react";
import { useEffect, useState } from "react";
import { cn } from "../../../lib/cn";
import { formatNumber } from "../../../lib/format";
import { useValues } from "../api";
import { normalizeValue, valueDimension, valueError, type CondField } from "../conds";
import { condValueLabel } from "../labels";
import type { AnalyticsState } from "../state";

/** Wait after typing before suggestions load. */
const TYPE_MS = 250;

function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = window.setTimeout(() => setV(value), ms);
    return () => window.clearTimeout(t);
  }, [value, ms]);
  return v;
}

/**
 * Suggested values of a condition field (get-analytics-values within the range and filters of base, which leaves out
 * the condition being edited), most requests first; a click adds or removes a value. Every instance of the selection
 * counts together. Renders nothing for fields without suggestions.
 */
export function ValueSuggest({
  base,
  now,
  field,
  q,
  selected,
  onPick,
}: {
  base: AnalyticsState;
  now: number;
  field: CondField;
  q: string;
  selected: string[];
  onPick: (value: string) => void;
}) {
  const dimension = valueDimension[field];
  const typed = useDebounced(q.trim(), TYPE_MS);
  const values = useValues(base, now, dimension ?? "", typed, dimension !== undefined);
  if (!dimension) return null;
  const note = "px-2 py-1.5 text-xs text-muted";
  if (values.isPending) return <p className={note}>Loading suggestions…</p>;
  if (values.isError || !values.data) return <p className={note}>No suggestions. You can still type any value.</p>;
  if (values.data.source === "none")
    return <p className={note}>Suggestions need single requests, and this range starts before they are kept. You can still type any value.</p>;
  // Status keys of daily data are classes (2xx); only values the field takes are offered.
  const items = values.data.items.filter((i) => valueError(field, normalizeValue(field, i.key)) === null);
  if (items.length === 0) return <p className={note}>{typed ? "No value contains this text in this range." : "No values in this range."}</p>;
  return (
    <ul className="max-h-56 overflow-y-auto py-1" aria-label="Suggestions">
      {items.map((i) => {
        const v = normalizeValue(field, i.key);
        const on = selected.includes(v);
        const label = field === "asn" && i.label && i.label !== i.key ? `${i.label} (AS${i.key})` : condValueLabel(field, v);
        return (
          <li key={i.key}>
            <button
              type="button"
              aria-pressed={on}
              onClick={() => onPick(v)}
              className={cn("flex w-full items-center gap-2 rounded-md px-2 py-1 text-left text-[13px] hover:bg-raised", on && "bg-accent-soft/70")}
            >
              <Check className={cn("size-3.5 shrink-0", on ? "text-accent" : "invisible")} aria-hidden />
              <span className="min-w-0 flex-1 truncate font-mono" title={i.key}>
                {label}
              </span>
              <span className="shrink-0 text-xs text-muted tabular-nums">{formatNumber(i.requests)}</span>
            </button>
          </li>
        );
      })}
    </ul>
  );
}
