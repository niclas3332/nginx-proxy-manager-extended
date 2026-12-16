import { useState } from "react";
import type { TopItem } from "../api";
import type { AnalyticsState } from "../state";
import { countrySpec, TopRows } from "./TopTable";

/** Countries next to the map, largest first; the first 10 and a button for the rest. */
export function CountryTable({
  items,
  source,
  state,
  onChange,
}: {
  items: TopItem[];
  source: string;
  state: AnalyticsState;
  onChange: (next: AnalyticsState) => void;
}) {
  const [all, setAll] = useState(false);
  if (items.length === 0) return <p className="py-6 text-center text-[13px] text-muted">{countrySpec.empty}</p>;
  const shown = all ? items : items.slice(0, 10);
  return (
    <div>
      <TopRows spec={countrySpec} items={shown} source={source} state={state} onChange={onChange} rawBlocked={null} />
      {items.length > 10 && (
        <button type="button" className="mt-2 text-[13px] font-medium text-accent hover:underline" onClick={() => setAll(!all)}>
          {all ? "Show the top 10" : `Show all ${items.length} countries`}
        </button>
      )}
    </div>
  );
}
