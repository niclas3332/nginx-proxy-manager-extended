import { X } from "lucide-react";
import { useState, type ReactNode } from "react";
import { cn } from "../../../lib/cn";
import { CondEditor, FilterPopover } from "./FilterBuilder";
import type { AnalyticsState } from "../state";

export const chipClass = "inline-flex max-w-full items-center rounded-full border border-line bg-surface text-[13px]";
const removeClass = "mr-1 grid size-5 shrink-0 place-items-center rounded-full text-muted hover:bg-raised hover:text-ink";

/**
 * One active filter as a chip: a click opens the editor (a condition, or the Bot field with bots), × removes it.
 * label: the chip text; editable false = only removable (the host filter).
 */
export function FilterChip({
  state,
  now,
  index,
  bots = false,
  label,
  title,
  rawNote,
  editable = true,
  onChange,
  onRemove,
}: {
  state: AnalyticsState;
  now: number;
  index: number | null;
  bots?: boolean;
  label: ReactNode;
  title: string;
  rawNote?: string;
  editable?: boolean;
  onChange: (next: AnalyticsState) => void;
  onRemove: () => void;
}) {
  const [open, setOpen] = useState(false);
  const text = <span className="flex min-w-0 items-baseline gap-1 truncate">{label}</span>;
  return (
    <span className={chipClass}>
      {editable ? (
        <FilterPopover
          open={open}
          onOpenChange={setOpen}
          trigger={
            <button type="button" className={cn("flex min-w-0 items-baseline gap-1 rounded-l-full py-0.5 pr-1 pl-2.5 text-left hover:bg-raised/60")} title={`Edit filter: ${title}`}>
              {text}
            </button>
          }
        >
          <CondEditor
            state={state}
            now={now}
            index={index}
            bots={bots}
            rawNote={rawNote}
            onCancel={() => setOpen(false)}
            onDone={(next) => {
              setOpen(false);
              onChange(next);
            }}
          />
        </FilterPopover>
      ) : (
        <span className="flex min-w-0 items-baseline gap-1 py-0.5 pr-1 pl-2.5" title={title}>
          {text}
        </span>
      )}
      <button type="button" className={removeClass} aria-label={`Remove filter ${title}`} onClick={onRemove}>
        <X className="size-3.5" aria-hidden />
      </button>
    </span>
  );
}
