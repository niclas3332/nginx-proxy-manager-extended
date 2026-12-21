// Pure logic of the data tables (components/ui/data-table.tsx): search, column filters, sorting and grouping of rows
// that are already loaded in the browser. Server-side filters stay with the pages that have them.

/** A value a column sorts by. null, undefined and "" always sort last, in both directions. */
export type Sortable = string | number | boolean | Date | null | undefined;

export type SortDir = "asc" | "desc";

export type SortState = { key: string; dir: SortDir };

/** How a column sorts: the value of a row, and whether the first click sorts descending (counts, times). */
export type SortDef<T> = ((row: T) => Sortable) | { value: (row: T) => Sortable; desc?: boolean };

/** One choice of a filter. */
export type FilterOption = { value: string; label: string };

/** A filter option with the number of rows that have it (after the search and the other filters). */
export type FilterCount = FilterOption & { count: number };

/**
 * A column filter. value gives the row's value or values (a row matches when one of them is chosen; null, undefined
 * and "" = no value, such a row never matches a chosen value). options fixes the choices and their order; without it
 * the values of the rows are the choices, sorted by label. kind: select = one choice in a select, chips = toggle
 * buttons where several can be on (for a handful of values).
 */
export type FilterDef<T> = {
  key: string;
  label: string;
  value: (row: T) => string | readonly string[] | null | undefined;
  options?: FilterOption[];
  labelOf?: (value: string) => string;
  kind?: "select" | "chips";
};

/** A group of rows. key is unique over the list; name is what the group header shows. */
export type RowGroup<T> = { key: string; name: string; items: T[] };

/**
 * A grouping choice. value gives the row's group: a name (also its key) or a key with a name (two groups may have the
 * same name, for example two instances). Groups are sorted by name unless compare is given; groups named in last
 * (for example "Other") come after the rest, in that order.
 */
export type GroupDef<T> = {
  key: string;
  label: string;
  value: (row: T) => string | { key: string; name: string };
  compare?: (a: { key: string; name: string }, b: { key: string; name: string }) => number;
  last?: string[];
};

/** What the user chose: search text, filter values per filter key, sort and grouping (null = none). */
export type TableState = {
  query: string;
  filters: Record<string, string[]>;
  sort: SortState | null;
  group: string | null;
};

export const emptyTableState: TableState = { query: "", filters: {}, sort: null, group: null };

/** The search fields of a row: texts and numbers; null and undefined are skipped. */
export type SearchFields = readonly (string | number | null | undefined | readonly (string | null | undefined)[])[];

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

const isEmpty = (v: Sortable) => v === null || v === undefined || v === "" || (typeof v === "number" && Number.isNaN(v));

/** Compares two sort values ascending: numbers by value, texts naturally ("host2" < "host10"), false < true, empty last. */
export function compareValues(a: Sortable, b: Sortable): number {
  const ea = isEmpty(a);
  const eb = isEmpty(b);
  if (ea || eb) return ea === eb ? 0 : ea ? 1 : -1;
  const na = a instanceof Date ? a.getTime() : a;
  const nb = b instanceof Date ? b.getTime() : b;
  if (typeof na === "number" && typeof nb === "number") return na - nb;
  if (typeof na === "boolean" && typeof nb === "boolean") return Number(na) - Number(nb);
  return collator.compare(String(na), String(nb));
}

/** The value function and first direction of a sort definition. */
export function sortDefOf<T>(def: SortDef<T>): { value: (row: T) => Sortable; desc: boolean } {
  return typeof def === "function" ? { value: def, desc: false } : { value: def.value, desc: def.desc === true };
}

/** Rows sorted by one column (stable: equal rows keep their order); empty values last in both directions. */
export function sortRows<T>(rows: readonly T[], sort: SortState | null, sorts: Record<string, SortDef<T>> | undefined): T[] {
  const def = sort && sorts?.[sort.key];
  if (!sort || !def) return [...rows];
  const { value } = sortDefOf(def);
  const sign = sort.dir === "asc" ? 1 : -1;
  const keyed = rows.map((row, i) => ({ row, i, v: value(row) }));
  keyed.sort((a, b) => {
    const ea = isEmpty(a.v);
    const eb = isEmpty(b.v);
    if (ea || eb) return ea === eb ? a.i - b.i : ea ? 1 : -1;
    return sign * compareValues(a.v, b.v) || a.i - b.i;
  });
  return keyed.map((k) => k.row);
}

/** The next sort after a click on a column: another column starts in its first direction, the same column flips. */
export function nextSort<T>(current: SortState | null, key: string, sorts: Record<string, SortDef<T>> | undefined): SortState | null {
  const def = sorts?.[key];
  if (!def) return current;
  if (current?.key === key) return { key, dir: current.dir === "asc" ? "desc" : "asc" };
  return { key, dir: sortDefOf(def).desc ? "desc" : "asc" };
}

function flatten(fields: SearchFields): string[] {
  const out: string[] = [];
  for (const f of fields) {
    if (f === null || f === undefined) continue;
    if (Array.isArray(f)) {
      for (const x of f) if (x) out.push(x.toLowerCase());
    } else out.push(String(f).toLowerCase());
  }
  return out;
}

/** Whether a row matches the search: every word of the query is part of one of its fields (case-insensitive). */
export function matchesQuery(fields: SearchFields, query: string): boolean {
  const words = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (words.length === 0) return true;
  const texts = flatten(fields);
  return words.every((w) => texts.some((t) => t.includes(w)));
}

/** The values of a row for a filter (empty values dropped). */
export function filterValues<T>(def: FilterDef<T>, row: T): string[] {
  const v = def.value(row);
  if (v === null || v === undefined) return [];
  if (typeof v === "string") return v === "" ? [] : [v];
  return v.filter((x) => x !== "");
}

/** Whether a row passes every active filter, optionally ignoring one filter (for its own option counts). */
function passesFilters<T>(row: T, defs: readonly FilterDef<T>[], active: Record<string, string[]>, skip?: string): boolean {
  for (const def of defs) {
    if (def.key === skip) continue;
    const chosen = active[def.key];
    if (!chosen || chosen.length === 0) continue;
    const values = filterValues(def, row);
    if (!values.some((v) => chosen.includes(v))) return false;
  }
  return true;
}

/** Rows that pass every active filter (a filter with no chosen value is off). */
export function filterRows<T>(rows: readonly T[], defs: readonly FilterDef<T>[] | undefined, active: Record<string, string[]>): T[] {
  if (!defs || defs.length === 0) return [...rows];
  return rows.filter((r) => passesFilters(r, defs, active));
}

/**
 * The choices of a filter with their counts. rows = the rows after the search; the counts follow the other filters
 * (not this one), so a choice shows how many rows picking it would show. A chosen value without rows stays listed.
 */
export function filterOptions<T>(rows: readonly T[], def: FilterDef<T>, defs: readonly FilterDef<T>[], active: Record<string, string[]>): FilterCount[] {
  const counts = new Map<string, number>();
  for (const r of rows) {
    if (!passesFilters(r, defs, active, def.key)) continue;
    for (const v of new Set(filterValues(def, r))) counts.set(v, (counts.get(v) ?? 0) + 1);
  }
  const label = (v: string) => def.labelOf?.(v) ?? v;
  if (def.options) return def.options.map((o) => ({ ...o, count: counts.get(o.value) ?? 0 }));
  for (const v of active[def.key] ?? []) if (!counts.has(v)) counts.set(v, 0);
  return [...counts]
    .map(([value, count]) => ({ value, label: label(value), count }))
    .sort((a, b) => collator.compare(a.label, b.label));
}

/** Splits rows into groups (rows keep their order inside a group); see GroupDef for the group order. */
export function groupRows<T>(rows: readonly T[], def: GroupDef<T>): RowGroup<T>[] {
  const groups = new Map<string, RowGroup<T>>();
  for (const r of rows) {
    const v = def.value(r);
    const { key, name } = typeof v === "string" ? { key: v, name: v } : v;
    const g = groups.get(key);
    if (g) g.items.push(r);
    else groups.set(key, { key, name, items: [r] });
  }
  const last = def.last ?? [];
  const rank = (name: string) => {
    const i = last.indexOf(name);
    return i < 0 ? -1 : i;
  };
  const cmp = def.compare ?? ((a, b) => collator.compare(a.name, b.name) || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  return [...groups.values()].sort((a, b) => rank(a.name) - rank(b.name) || cmp(a, b));
}

/** The table configuration the pure functions need (data-table.tsx adds nothing to it). */
export type TableConfig<T> = {
  /** The texts a search looks in; without it the table has no search box. */
  search?: (row: T) => SearchFields;
  filters?: FilterDef<T>[];
  sorts?: Record<string, SortDef<T>>;
  groups?: GroupDef<T>[];
};

/** Search, filters, sort and grouping of a state over the rows: the rows to show, their groups, the filter choices. */
export function applyTable<T>(
  rows: readonly T[],
  config: TableConfig<T>,
  state: TableState,
): { rows: T[]; groups: RowGroup<T>[] | null; options: Record<string, FilterCount[]> } {
  const searched = config.search && state.query.trim() ? rows.filter((r) => matchesQuery(config.search!(r), state.query)) : [...rows];
  const defs = config.filters ?? [];
  const options: Record<string, FilterCount[]> = {};
  for (const def of defs) options[def.key] = filterOptions(searched, def, defs, state.filters);
  const sorted = sortRows(filterRows(searched, defs, state.filters), state.sort, config.sorts);
  const groupDef = state.group ? config.groups?.find((g) => g.key === state.group) : undefined;
  return { rows: sorted, groups: groupDef ? groupRows(sorted, groupDef) : null, options };
}

/** Whether the state hides rows (a search or a chosen filter value). */
export function isFiltering(state: TableState): boolean {
  return state.query.trim() !== "" || Object.values(state.filters).some((v) => v.length > 0);
}

/**
 * Reads a table state from URL parameters (prefix p): <p>q = search, <p>sort = key or -key (descending), <p>group =
 * grouping key ("none" = no grouping when the start state has one), <p>f.<filter key> = chosen values (repeated;
 * one empty value = none chosen). Absent search, sort, group or filter = the start state's.
 */
export function readTableState(params: URLSearchParams, p: string, start: TableState): TableState {
  // A filter without a parameter keeps its start values; an empty parameter (f.kind=) means "none chosen".
  const filters: Record<string, string[]> = { ...start.filters };
  const fp = `${p}f.`;
  for (const k of new Set(params.keys())) {
    if (k.startsWith(fp)) filters[k.slice(fp.length)] = params.getAll(k).filter((v) => v !== "");
  }
  const sortRaw = params.get(`${p}sort`);
  let sort = start.sort;
  if (sortRaw === "none") sort = null;
  else if (sortRaw) sort = sortRaw.startsWith("-") ? { key: sortRaw.slice(1), dir: "desc" } : { key: sortRaw, dir: "asc" };
  const groupRaw = params.get(`${p}group`);
  const group = groupRaw === null ? start.group : groupRaw === "none" ? null : groupRaw;
  return { query: params.get(`${p}q`) ?? start.query, filters, sort, group };
}

/**
 * Writes a table state into URL parameters (prefix p), leaving other parameters alone; values equal to the start
 * state are left out, so a table in its start state adds nothing to the URL.
 */
export function writeTableState(params: URLSearchParams, p: string, state: TableState, start: TableState): URLSearchParams {
  const out = new URLSearchParams(params);
  const fp = `${p}f.`;
  for (const k of new Set(out.keys())) if (k.startsWith(fp)) out.delete(k);
  const same = (a: string[] = [], b: string[] = []) => a.length === b.length && a.every((v, i) => v === b[i]);
  for (const key of new Set([...Object.keys(state.filters), ...Object.keys(start.filters)])) {
    const values = state.filters[key] ?? [];
    if (same(values, start.filters[key])) continue;
    if (values.length === 0) out.set(`${fp}${key}`, "");
    for (const v of values) out.append(`${fp}${key}`, v);
  }
  if (state.query) out.set(`${p}q`, state.query);
  else out.delete(`${p}q`);
  const sameSort = state.sort?.key === start.sort?.key && state.sort?.dir === start.sort?.dir;
  if (sameSort) out.delete(`${p}sort`);
  else out.set(`${p}sort`, state.sort ? `${state.sort.dir === "desc" ? "-" : ""}${state.sort.key}` : "none");
  if (state.group === start.group) out.delete(`${p}group`);
  else out.set(`${p}group`, state.group ?? "none");
  return out;
}
