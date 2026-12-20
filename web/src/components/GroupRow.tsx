import { ChevronDown, ChevronRight } from "lucide-react";
import type { ReactNode } from "react";

/** Header row of a group inside a table body (rows grouped by domain or instance); a click folds the group. */
export function GroupRow({
  name,
  count,
  colSpan,
  open,
  onToggle,
  depth = 0,
  children,
}: {
  name: string;
  count: number;
  colSpan: number;
  open: boolean;
  onToggle: () => void;
  /** 1 = a group inside a group (instance, then domain): indented one level. */
  depth?: 0 | 1;
  /** Extra text after the count, for example the number of down monitors. */
  children?: ReactNode;
}) {
  const Icon = open ? ChevronDown : ChevronRight;
  return (
    <tr className="bg-raised/50">
      <td colSpan={colSpan} className={depth === 1 ? "py-1.5 pr-3 pl-8" : "px-3 py-1.5"}>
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
