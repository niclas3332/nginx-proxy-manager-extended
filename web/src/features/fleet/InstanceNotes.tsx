// Per-instance notes shown once per text: "<text>" with "On all instances" / "On npme, Hetzner" below it, one block
// per text (never one run-on sentence). See notes.ts.
//
//   <InstanceNotes notes={rows.map((r) => ({ name: r.name, text: r.reason }))} total={rows.length} />
import { cn } from "../../lib/cn";
import { groupNotes, onInstancesText, type InstanceNote, type NoteGroup } from "./notes";

/**
 * The notes grouped by text. total = number of instances of the selection (for "On all instances"). The "On …" line
 * is left out with one instance in the selection, and with single when there is one text that every noted instance
 * has (the line above already names them).
 */
export function InstanceNotes({
  notes,
  groups,
  total,
  single = false,
  className,
  textClassName,
}: {
  notes?: readonly InstanceNote[];
  /** Already grouped notes (instead of notes). */
  groups?: readonly NoteGroup[];
  total: number;
  /** The text above already names the instances: a single group shows no "On …" line. */
  single?: boolean;
  className?: string;
  textClassName?: string;
}) {
  const list = groups ?? groupNotes(notes ?? []);
  if (list.length === 0) return null;
  const named = new Set([...(notes ?? []).map((n) => n.name), ...list.flatMap((g) => g.names)]);
  const showNames = total > 1 && !(single && list.length === 1 && list[0].names.length === named.size);
  return (
    <div className={cn("space-y-2", className)}>
      {list.map((g) => (
        <div key={g.text}>
          <p className={cn("break-words", textClassName)}>{g.text}</p>
          {showNames && (
            <p className="mt-0.5 text-xs text-muted" title={g.names.join(", ")}>
              {onInstancesText(g.names, total)}
            </p>
          )}
        </div>
      ))}
    </div>
  );
}
