import { ChevronDown, ChevronRight } from "lucide-react";
import type { ReactNode } from "react";

/** Header row of a group inside a table body (hosts and monitors grouped by domain); a click folds the group. */
export function GroupRow({
  name,
  count,
  colSpan,
  open,
  onToggle,
  children,
}: {
  name: string;
  count: number;
  colSpan: number;
  open: boolean;
  onToggle: () => void;
  /** Extra text after the count, for example the number of down monitors. */
  children?: ReactNode;
}) {
  const Icon = open ? ChevronDown : ChevronRight;
  return (
    <tr className="bg-raised/50">
      <td colSpan={colSpan} className="px-3 py-1.5">
        <button
          type="button"
          onClick={onToggle}
          aria-expanded={open}
          className="flex max-w-full items-center gap-1.5 text-left text-[13px] font-medium text-ink hover:underline"
        >
          <Icon className="size-4 shrink-0 text-muted" aria-hidden />
          <span className="truncate">{name}</span>
          <span className="text-xs font-normal text-muted tabular-nums">{count}</span>
          {children}
        </button>
      </td>
    </tr>
  );
}
