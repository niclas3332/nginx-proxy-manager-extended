import { ArrowDown, ArrowUp, ArrowUpDown, Search, X } from "lucide-react";
import { useState, type ComponentProps, type ReactElement, type ReactNode } from "react";
import { useSearchParams } from "react-router";
import { cn } from "../../lib/cn";
import {
  applyTable,
  emptyTableState,
  isFiltering,
  nextSort,
  readTableState,
  writeTableState,
  type FilterCount,
  type FilterDef,
  type GroupDef,
  type RowGroup,
  type SortDef,
  type TableConfig,
  type TableState,
} from "../../lib/dataTable";
import { GroupRow } from "../GroupRow";
import { Button } from "./button";
import { Input } from "./input";
import { Select } from "./select";
import { Table, TBody, TH, THead, TR, TD } from "./table";

export type { FilterDef, GroupDef, SortDef, SearchFields, Sortable } from "../../lib/dataTable";

/**
 * Search, column filters, click-to-sort and grouping for a table whose rows are loaded in the browser.
 *
 * Two ways to use it:
 * 1. <DataTable rows={list} rowKey={(r) => r.id} columns={[{ key: "name", header: "Name", cell: (r) => r.name, sort: (r) => r.name }]}
 *      search={(r) => [r.name, r.note]} filters={[…]} groups={[…]} what="certificates" />
 * 2. An existing table keeps its markup and adds the pieces:
 *      const table = useDataTable(list, { search, filters, sorts: { name: (r) => r.name }, groups });
 *      <DataTableToolbar table={table} label="Search certificates" />
 *      <Table><THead><tr><SortTH table={table} sortKey="name">Name</SortTH>…</tr></THead>
 *        <TBody><DataTableRows table={table} colSpan={5} row={(r) => <TR key={r.id}>…</TR>} /></TBody></Table>
 *      {table.empty && <NoMatch table={table} what="certificates" />}
 * State lives in the component, or with url in the URL (so it survives a detail page and the Back button). Clear
 * resets search and filters, sort and grouping stay.
 */
export type DataTableOptions<T> = TableConfig<T> & {
  /** Start state, for example a default sort { sort: { key: "created", dir: "desc" } } or a default grouping. */
  initial?: Partial<TableState>;
  /**
   * Keeps search, filters, sort and grouping in the URL (replacing the history entry, never one per keystroke): true =
   * parameters q, sort, group, f.<filter>; a text = those names with that prefix (two tables on one page, e.g. "b.").
   * Use it for the main table of a page.
   */
  url?: boolean | string;
};

export type DataTableModel<T> = {
  /** Rows after search and filters, sorted. */
  rows: T[];
  /** The groups of rows while a grouping is chosen, else null. */
  groups: RowGroup<T>[] | null;
  /** Number of rows before search and filters. */
  total: number;
  /** Choices per filter key with their counts. */
  options: Record<string, FilterCount[]>;
  state: TableState;
  config: TableConfig<T>;
  /** A search or filter hides rows. */
  filtering: boolean;
  /** There are rows, but the search and filters hide all of them. */
  empty: boolean;
  setQuery: (q: string) => void;
  setFilter: (key: string, values: string[]) => void;
  toggleFilter: (key: string, value: string) => void;
  sortBy: (key: string) => void;
  setGroup: (key: string | null) => void;
  /** Resets search and filters. */
  clear: () => void;
  /** Keys of folded groups. */
  folded: Set<string>;
  toggleFold: (key: string) => void;
};

/** State and result of a data table over rows (undefined = not loaded yet, treated as no rows). */
export function useDataTable<T>(rows: readonly T[] | undefined, options: DataTableOptions<T>): DataTableModel<T> {
  const { initial, url, ...config } = options;
  const start: TableState = { ...emptyTableState, ...initial };
  const [local, setLocal] = useState<TableState>(start);
  const [params, setParams] = useSearchParams();
  const prefix = typeof url === "string" ? url : "";
  const inUrl = url !== undefined && url !== false;
  const state = inUrl ? readTableState(params, prefix, start) : local;
  const setState = (fn: (s: TableState) => TableState) => {
    if (!inUrl) setLocal(fn);
    else setParams((p) => writeTableState(p, prefix, fn(readTableState(p, prefix, start)), start), { replace: true });
  };
  const [folded, setFolded] = useState<Set<string>>(() => new Set());
  const list = rows ?? [];
  const result = applyTable(list, config, state);
  const filtering = isFiltering(state);
  return {
    ...result,
    total: list.length,
    state,
    config,
    filtering,
    empty: list.length > 0 && result.rows.length === 0,
    setQuery: (query) => setState((s) => ({ ...s, query })),
    setFilter: (key, values) => setState((s) => ({ ...s, filters: { ...s.filters, [key]: values } })),
    toggleFilter: (key, value) =>
      setState((s) => {
        const cur = s.filters[key] ?? [];
        return { ...s, filters: { ...s.filters, [key]: cur.includes(value) ? cur.filter((v) => v !== value) : [...cur, value] } };
      }),
    sortBy: (key) => setState((s) => ({ ...s, sort: nextSort(s.sort, key, config.sorts) })),
    setGroup: (group) => setState((s) => ({ ...s, group })),
    clear: () => setState((s) => ({ ...s, query: "", filters: {} })),
    folded,
    toggleFold: (key) =>
      setFolded((f) => {
        const next = new Set(f);
        if (!next.delete(key)) next.add(key);
        return next;
      }),
  };
}

const allValue = "__all";
const noGroup = "__none";

/** One filter: a select ("Reason: All") or, for kind chips, toggle buttons. Hidden while it offers no real choice. */
function FilterControl<T>({ table, def }: { table: DataTableModel<T>; def: FilterDef<T> }) {
  const options = table.options[def.key] ?? [];
  const chosen = table.state.filters[def.key] ?? [];
  if (options.length < 2 && chosen.length === 0) return null;
  if (def.kind === "chips") {
    return (
      <div role="group" aria-label={def.label} className="flex flex-wrap items-center gap-1.5">
        <span className="text-[13px] text-muted">{def.label}:</span>
        {options.map((o) => {
          const on = chosen.includes(o.value);
          return (
            <button
              key={o.value}
              type="button"
              aria-pressed={on}
              onClick={() => table.toggleFilter(def.key, o.value)}
              className={cn(
                "inline-flex h-7 items-center gap-1.5 rounded-full border px-2.5 text-[13px] whitespace-nowrap",
                on ? "border-accent bg-accent-soft text-accent" : "border-line bg-surface text-ink hover:bg-raised",
              )}
            >
              {o.label}
              <span className="text-xs text-muted tabular-nums">{o.count}</span>
            </button>
          );
        })}
      </div>
    );
  }
  return (
    <div className="sm:w-48">
      <Select
        aria-label={`Filter by ${def.label.toLowerCase()}`}
        value={chosen[0] ?? allValue}
        onValueChange={(v) => table.setFilter(def.key, v === allValue ? [] : [v])}
        options={[
          { value: allValue, label: `${def.label}: All` },
          ...options.map((o) => ({ value: o.value, label: `${def.label}: ${o.label} (${o.count})` })),
        ]}
      />
    </div>
  );
}

/**
 * Search box, filters, grouping select and "N of M" with Clear above a data table. label names the search box for
 * screen readers ("Search blocks"); children are extra controls (for example "Show per instance").
 */
export function DataTableToolbar<T>({
  table,
  label,
  placeholder,
  children,
  className,
}: {
  table: DataTableModel<T>;
  label: string;
  placeholder?: string;
  children?: ReactNode;
  className?: string;
}) {
  const { config, state } = table;
  const groups = config.groups ?? [];
  return (
    <div className={cn("mb-3 flex flex-col gap-2", className)}>
      <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center">
        {config.search && (
          <div className="relative sm:w-64">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted" aria-hidden />
            <Input type="search" value={state.query} onChange={(e) => table.setQuery(e.target.value)} placeholder={placeholder ?? "Search"} aria-label={label} className="pl-8" />
          </div>
        )}
        {(config.filters ?? [])
          .filter((d) => d.kind !== "chips")
          .map((d) => (
            <FilterControl key={d.key} table={table} def={d} />
          ))}
        {groups.length > 0 && (
          <div className="sm:w-52">
            <Select
              aria-label="Grouping"
              value={state.group ?? noGroup}
              onValueChange={(v) => table.setGroup(v === noGroup ? null : v)}
              options={[{ value: noGroup, label: "No grouping" }, ...groups.map((g) => ({ value: g.key, label: g.label }))]}
            />
          </div>
        )}
        {children}
        {table.filtering && (
          <span className="flex items-center gap-2 text-[13px] text-muted sm:ml-auto">
            <span role="status">
              {table.rows.length} of {table.total} shown
            </span>
            <Button variant="ghost" size="sm" onClick={table.clear}>
              <X aria-hidden />
              Clear
            </Button>
          </span>
        )}
      </div>
      {(config.filters ?? [])
        .filter((d) => d.kind === "chips")
        .map((d) => (
          <FilterControl key={d.key} table={table} def={d} />
        ))}
    </div>
  );
}

/** A column header that sorts the table on click (Enter/Space on the button); aria-sort tells the direction. */
export function SortTH<T>({ table, sortKey, children, className, ...props }: ComponentProps<"th"> & { table: DataTableModel<T>; sortKey: string }) {
  const sort = table.state.sort;
  const active = sort?.key === sortKey;
  const Icon = !active ? ArrowUpDown : sort.dir === "asc" ? ArrowUp : ArrowDown;
  return (
    <TH aria-sort={active ? (sort.dir === "asc" ? "ascending" : "descending") : "none"} className={className} {...props}>
      <button type="button" onClick={() => table.sortBy(sortKey)} className="inline-flex items-center gap-1 rounded-sm font-medium hover:text-ink">
        {children}
        <Icon className={cn("size-3.5", active ? "text-ink" : "opacity-40")} aria-hidden />
      </button>
    </TH>
  );
}

/**
 * The rows of the table body: flat, or under a foldable header per group (GroupRow with the row count). row must
 * return an element with a key. groupExtra adds text after a group's count.
 */
export function DataTableRows<T>({
  table,
  colSpan,
  row,
  groupExtra,
}: {
  table: DataTableModel<T>;
  colSpan: number;
  row: (item: T) => ReactElement;
  groupExtra?: (group: RowGroup<T>) => ReactNode;
}) {
  if (!table.groups) return <>{table.rows.map(row)}</>;
  return (
    <>
      {table.groups.flatMap((g) => [
        <GroupRow key={`group:${g.key}`} name={g.name} count={g.items.length} colSpan={colSpan} open={!table.folded.has(g.key)} onToggle={() => table.toggleFold(g.key)}>
          {groupExtra?.(g)}
        </GroupRow>,
        ...(table.folded.has(g.key) ? [] : g.items.map(row)),
      ])}
    </>
  );
}

/** Shown instead of the table while the search and filters hide every row; Clear shows them again. */
export function NoMatch<T>({ table, what }: { table: DataTableModel<T>; what: string }) {
  return (
    <div className="flex flex-col items-center gap-3 rounded-xl border border-dashed border-line px-4 py-8 text-center text-sm text-muted">
      <p>No {what} match the search and filters.</p>
      <Button variant="secondary" size="sm" onClick={table.clear}>
        Clear search and filters
      </Button>
    </div>
  );
}

/** A column of DataTable. className goes on header and cells (for example "hidden md:table-cell"). */
export type Column<T> = {
  key: string;
  header: ReactNode;
  cell: (row: T) => ReactNode;
  /** Makes the header sort the table by this value. */
  sort?: SortDef<T>;
  className?: string;
  headerClassName?: string;
  cellClassName?: string;
};

/**
 * A complete data table from column definitions: toolbar, sortable headers, optional groups, "no match" text.
 * Sorts come from the columns (sorts adds more, for example a default sort by a value without a column).
 */
export function DataTable<T>({
  rows,
  rowKey,
  columns,
  search,
  filters,
  groups,
  sorts,
  initial,
  url,
  label,
  placeholder,
  what,
  toolbar,
  rowClassName,
}: {
  rows: readonly T[];
  rowKey: (row: T) => string;
  columns: Column<T>[];
  search?: TableConfig<T>["search"];
  filters?: FilterDef<T>[];
  groups?: GroupDef<T>[];
  sorts?: Record<string, SortDef<T>>;
  initial?: Partial<TableState>;
  /** Keep the state in the URL (see DataTableOptions.url). */
  url?: boolean | string;
  /** Accessible name of the search box, e.g. "Search certificates". */
  label: string;
  placeholder?: string;
  /** Plural noun of the rows for the "no match" text. */
  what: string;
  /** Extra toolbar controls. */
  toolbar?: ReactNode;
  rowClassName?: (row: T) => string | undefined;
}) {
  const columnSorts: Record<string, SortDef<T>> = { ...sorts };
  for (const c of columns) if (c.sort) columnSorts[c.key] = c.sort;
  const table = useDataTable(rows, { search, filters, groups, sorts: columnSorts, initial, url });
  return (
    <div>
      <DataTableToolbar table={table} label={label} placeholder={placeholder}>
        {toolbar}
      </DataTableToolbar>
      {table.empty ? (
        <NoMatch table={table} what={what} />
      ) : (
        <Table>
          <THead>
            <tr>
              {columns.map((c) =>
                c.sort ? (
                  <SortTH key={c.key} table={table} sortKey={c.key} className={cn(c.className, c.headerClassName)}>
                    {c.header}
                  </SortTH>
                ) : (
                  <TH key={c.key} className={cn(c.className, c.headerClassName)}>
                    {c.header}
                  </TH>
                ),
              )}
            </tr>
          </THead>
          <TBody>
            <DataTableRows
              table={table}
              colSpan={columns.length}
              row={(r) => (
                <TR key={rowKey(r)} className={rowClassName?.(r)}>
                  {columns.map((c) => (
                    <TD key={c.key} className={cn(c.className, c.cellClassName)}>
                      {c.cell(r)}
                    </TD>
                  ))}
                </TR>
              )}
            />
          </TBody>
        </Table>
      )}
    </div>
  );
}
