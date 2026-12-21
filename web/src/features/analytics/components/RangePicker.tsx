import { useId, useState, type FormEvent } from "react";
import { Button } from "../../../components/ui/button";
import { Input } from "../../../components/ui/input";
import { cn } from "../../../lib/cn";
import { formatDateTime } from "../../../lib/format";
import { MAX_CUSTOM_MS, RANGE_KEYS, resolveRange, type AnalyticsState, type RangeKey } from "../state";

const short: Record<RangeKey, string> = { "1h": "1h", "24h": "24h", "7d": "7d", "30d": "30d", "90d": "90d", custom: "Custom" };
const long: Record<RangeKey, string> = { "1h": "Last hour", "24h": "Last 24 hours", "7d": "Last 7 days", "30d": "Last 30 days", "90d": "Last 90 days", custom: "Custom range" };

const pad = (n: number) => String(n).padStart(2, "0");

const hm = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" });
const dayHm = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

/** End of a relative range: "19:42", or "15 Dec, 23:59" when it is not today. */
function untilLabel(to: number, now: number): string {
  return new Date(to).toDateString() === new Date(now).toDateString() ? hm.format(to) : dayHm.format(to);
}

/** Unix ms → value of a datetime-local input (local time, minutes). */
function toLocalInput(ms: number): string {
  const d = new Date(ms);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** Value of a datetime-local input (local time) → unix ms (UTC), or NaN. */
function fromLocalInput(v: string): number {
  return v ? new Date(v).getTime() : NaN;
}

/**
 * Range presets (1h, 24h, 7d, 30d, 90d) and a custom range with two local date-time fields.
 * <RangePicker state={s} onChange={set} now={now} />
 */
export function RangePicker({ state, onChange, now }: { state: AnalyticsState; onChange: (next: AnalyticsState) => void; now: number }) {
  const [editing, setEditing] = useState(false);
  const current = resolveRange(state, now);
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [error, setError] = useState("");
  const id = useId();

  function openCustom() {
    setFrom(toLocalInput(current.from));
    setTo(toLocalInput(current.to));
    setError("");
    setEditing(true);
  }

  function pick(r: RangeKey) {
    if (r === "custom") {
      if (editing) setEditing(false);
      else openCustom();
      return;
    }
    setEditing(false);
    const next = { ...state, range: r };
    delete next.from;
    delete next.to;
    onChange(next);
  }

  function apply(e: FormEvent) {
    e.preventDefault();
    const f = fromLocalInput(from);
    const t = fromLocalInput(to);
    if (Number.isNaN(f) || Number.isNaN(t)) return setError("Enter a start and an end.");
    if (f >= t) return setError("The end must be after the start.");
    if (t - f > MAX_CUSTOM_MS) return setError("A range can be at most 4,999 days long.");
    setEditing(false);
    onChange({ ...state, range: "custom", from: f, to: t });
  }

  return (
    <div className="flex flex-wrap items-center gap-2">
      <div role="group" aria-label="Time range" className="inline-flex rounded-lg border border-line bg-surface p-0.5">
        {RANGE_KEYS.map((r) => {
          const active = r === "custom" ? state.range === "custom" || editing : state.range === r && !editing;
          return (
            <button
              key={r}
              type="button"
              aria-pressed={active}
              title={long[r]}
              onClick={() => pick(r)}
              className={cn(
                "h-7 rounded-md px-2.5 text-[13px] font-medium text-muted tabular-nums transition-colors hover:text-ink",
                active && "bg-raised text-ink",
              )}
            >
              {short[r]}
            </button>
          );
        })}
      </div>
      {state.range !== "custom" && !editing && (
        <span className="text-[13px] text-muted tabular-nums" title="The range ends here (the current minute is included). It moves forward when you refresh, or change a filter or come back to this tab in a new minute.">
          until {untilLabel(current.to, now)}
        </span>
      )}
      {state.range === "custom" && !editing && (
        <button type="button" onClick={openCustom} className="rounded-md px-1 text-[13px] text-muted hover:text-ink hover:underline">
          {formatDateTime(current.from)} to {formatDateTime(current.to)}
        </button>
      )}
      {editing && (
        <form onSubmit={apply} className="flex w-full flex-wrap items-end gap-2 rounded-lg border border-line bg-surface p-3 sm:w-auto" noValidate>
          <label className="grid gap-1 text-xs text-muted" htmlFor={`${id}-from`}>
            Start (your local time)
            <Input id={`${id}-from`} type="datetime-local" value={from} onChange={(e) => setFrom(e.target.value)} className="h-8 w-52" required />
          </label>
          <label className="grid gap-1 text-xs text-muted" htmlFor={`${id}-to`}>
            End (not included)
            <Input id={`${id}-to`} type="datetime-local" value={to} onChange={(e) => setTo(e.target.value)} className="h-8 w-52" required />
          </label>
          <div className="flex gap-2">
            <Button type="submit" size="sm">
              Apply
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setEditing(false)}>
              Cancel
            </Button>
          </div>
          {error && (
            <p role="alert" className="w-full text-xs text-danger">
              {error}
            </p>
          )}
        </form>
      )}
    </div>
  );
}
