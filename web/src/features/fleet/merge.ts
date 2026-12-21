// Pure helpers that merge the answers of several fleet instances (lists, live pages, analytics sums).
import type { components } from "../../api/schema";
import type { InstanceRef } from "./instance";

/** A row of a merged list: the instance it belongs to (null = this instance) and that instance's display name. */
export type Tagged<T> = T & { _instance: InstanceRef; _instanceName: string };

/** Key of a merged row, unique over all instances: "<instance ID or local>:<row ID>". */
export function rowKey(x: Tagged<{ id: string | number }>): string {
  return `${x._instance ?? "local"}:${x.id}`;
}

/** State of one instance in a merged list (from get-fleet-list or get-fleet-live). */
export type ListInstance = {
  ref: InstanceRef;
  /** local for this instance, else the instance ID. */
  id: string;
  name: string;
  /** pending: a live answer that has not come within the controller's budget, with nothing cached yet. */
  state: "online" | "offline" | "stale" | "version_mismatch" | "pending";
  fetchedAt?: string;
  /** Why the data is missing or old (missing_scope, instance_missing_scope, not_fetched, list_too_large, …). */
  error?: string;
  /** Live answers: the data is an older answer from the controller's cache (asOf = when the instance gave it, unix ms). */
  stale?: boolean;
  asOf?: number;
};

/**
 * True when no instance gave data yet and one of them is still on its way: a live answer that is pending (not within
 * the controller's budget, asked again in about 2 s) or a cached list not fetched yet of an instance that is
 * connected. answered = the entries with a body. The hooks then stay pending instead of showing an empty answer.
 */
export function awaitingFirstAnswer(entries: { state: string; error?: string; answered: boolean }[]): boolean {
  if (entries.some((e) => e.answered)) return false;
  return entries.some((e) => e.state === "pending" || (e.error === "not_fetched" && e.state !== "offline"));
}

/** Concatenates the items of every entry in entry order and tags each with its instance. */
export function mergeTagged<T>(entries: { ref: InstanceRef; name: string; items: T[] }[]): Tagged<T>[] {
  return entries.flatMap((e) => e.items.map((x) => ({ ...x, _instance: e.ref, _instanceName: e.name })));
}

/**
 * The rows of paged sources that can be shown now, newest first. A source with more pages may hold rows older than
 * its last one, so rows older than the newest "last row" among those sources wait for the next page (else a later
 * page would insert rows above rows already shown).
 */
export function visibleMerged<T>(
  sources: { ref: InstanceRef; name?: string; items: T[]; hasMore: boolean }[],
  time: (x: T) => number,
): Tagged<T>[] {
  let cut = -Infinity;
  for (const s of sources) {
    if (s.hasMore && s.items.length > 0) cut = Math.max(cut, time(s.items[s.items.length - 1]));
  }
  const all = mergeTagged(sources.map((s) => ({ ref: s.ref, name: s.name ?? "", items: s.items })));
  // Array.prototype.sort is stable: rows of the same time keep the source order.
  return all.filter((x) => time(x) >= cut).sort((a, b) => time(b) - time(a));
}

type Summary = Omit<components["schemas"]["AnalyticsSummaryBody"], "$schema">;
type Totals = components["schemas"]["AnalyticsTotalsBody"];
type Timeseries = Omit<components["schemas"]["AnalyticsTimeseriesBody"], "$schema">;
type Point = components["schemas"]["AnalyticsPointBody"];
type TopItem = components["schemas"]["AnalyticsTopItemBody"];
type ErrorTimeseries = Omit<components["schemas"]["GetErrorTimeseriesOutputBody"], "$schema">;

function sumTotals(list: Totals[]): Totals {
  let requests = 0;
  let bytesIn = 0;
  let bytesOut = 0;
  let errors = 0;
  let timeSum = 0;
  let visitors: number | null = 0;
  for (const s of list) {
    requests += s.requests;
    bytesIn += s.bytes_in;
    bytesOut += s.bytes_out;
    errors += s.error_rate * s.requests;
    timeSum += s.avg_response_ms * s.requests;
    visitors = visitors === null || s.visitors === null ? null : visitors + s.visitors;
  }
  return {
    requests,
    bytes_in: bytesIn,
    bytes_out: bytesOut,
    visitors,
    error_rate: requests > 0 ? errors / requests : 0,
    avg_response_ms: requests > 0 ? timeSum / requests : 0,
  };
}

/**
 * Totals of several instances: requests and bytes added, visitors added (null when one instance has none), error
 * rate and average response time weighted by requests. from/to span all ranges; previous only when every summary has
 * one.
 */
export function sumSummary(list: Summary[]): Summary {
  const out: Summary = {
    ...sumTotals(list),
    from: list.length ? Math.min(...list.map((s) => s.from)) : 0,
    to: list.length ? Math.max(...list.map((s) => s.to)) : 0,
  };
  if (list.length && list.every((s) => s.previous)) out.previous = sumTotals(list.map((s) => s.previous as Totals));
  return out;
}

// Series keys of these groupings are IDs of one instance, so they get the instance in front.
const scopedGroups = new Set(["host", "site", "app"]);

/**
 * Adds timeseries of several instances: points of the same series key and time are added (average response time
 * weighted by timed requests). With group_by host, site or app the keys become "<instance ID or local>:<key>" (the
 * IDs belong to one instance); "other" stays one series. Series are sorted by requests, "other" last.
 */
export function sumSeries(list: { ref: InstanceRef; name: string; body: Timeseries }[]): Timeseries {
  const first = list[0]?.body;
  const series = new Map<string, Map<number, Point>>();
  for (const { ref, body } of list) {
    const scoped = scopedGroups.has(body.group_by);
    for (const s of body.series ?? []) {
      const key = scoped && s.key !== "other" ? `${ref ?? "local"}:${s.key}` : s.key;
      let points = series.get(key);
      if (!points) series.set(key, (points = new Map()));
      for (const p of s.points ?? []) {
        const q = points.get(p.t);
        if (!q) {
          points.set(p.t, { ...p });
          continue;
        }
        const timed = q.timed_requests + p.timed_requests;
        q.avg_response_ms = timed > 0 ? (q.avg_response_ms * q.timed_requests + p.avg_response_ms * p.timed_requests) / timed : 0;
        q.timed_requests = timed;
        q.requests += p.requests;
        q.bytes_out += p.bytes_out;
        q.errors += p.errors;
      }
    }
  }
  const total = (m: Map<number, Point>) => [...m.values()].reduce((n, p) => n + p.requests, 0);
  const out = [...series]
    .map(([key, m]) => ({ key, points: [...m.values()].sort((a, b) => a.t - b.t), requests: total(m) }))
    .sort((a, b) => Number(a.key === "other") - Number(b.key === "other") || b.requests - a.requests)
    .map(({ key, points }) => ({ key, points }));
  return {
    from: list.length ? Math.min(...list.map((e) => e.body.from)) : 0,
    to: list.length ? Math.max(...list.map((e) => e.body.to)) : 0,
    step: first?.step ?? "",
    group_by: first?.group_by ?? "none",
    series: out,
  };
}

/** Adds error timeseries of several instances: counts of the same cause and time are added. */
export function sumErrorSeries(list: ErrorTimeseries[]): ErrorTimeseries {
  const series = new Map<string, { cause_name: string; points: Map<number, number> }>();
  for (const body of list) {
    for (const s of body.series ?? []) {
      let e = series.get(s.cause);
      if (!e) series.set(s.cause, (e = { cause_name: s.cause_name, points: new Map() }));
      for (const p of s.points ?? []) e.points.set(p.t, (e.points.get(p.t) ?? 0) + p.count);
    }
  }
  return {
    step: list[0]?.step ?? "",
    series: [...series].map(([cause, e]) => ({
      cause,
      cause_name: e.cause_name,
      points: [...e.points].sort(([a], [b]) => a - b).map(([t, count]) => ({ t, count })),
    })),
  };
}

/**
 * Adds top lists of several instances per key: requests added, visitors added (null when one of them is null),
 * average response time weighted by requests of the items that have one. Sorted by requests, most first.
 */
export function sumTop(lists: (TopItem[] | null | undefined)[]): TopItem[] {
  const byKey = new Map<string, TopItem & { timed: number; timeSum: number }>();
  for (const list of lists) {
    for (const x of list ?? []) {
      let e = byKey.get(x.key);
      if (!e) byKey.set(x.key, (e = { key: x.key, label: x.label, requests: 0, visitors: 0, avg_response_ms: null, timed: 0, timeSum: 0 }));
      e.requests += x.requests;
      e.visitors = e.visitors === null || x.visitors === null ? null : e.visitors + x.visitors;
      if (x.avg_response_ms !== null) {
        e.timed += x.requests;
        e.timeSum += x.avg_response_ms * x.requests;
      }
    }
  }
  return [...byKey.values()]
    .map(({ timed, timeSum, ...x }) => ({ ...x, avg_response_ms: timed > 0 ? timeSum / timed : null }))
    .sort((a, b) => b.requests - a.requests);
}

/** One suggestion of get-analytics-values. */
export type ValueItem = components["schemas"]["AnalyticsValueItemBody"];

/** The value suggestions of several instances: requests summed per key, the first label kept, most requests first. */
export function sumValues(lists: (ValueItem[] | null | undefined)[]): ValueItem[] {
  const byKey = new Map<string, ValueItem>();
  for (const list of lists) {
    for (const x of list ?? []) {
      const e = byKey.get(x.key);
      if (e) e.requests += x.requests;
      else byKey.set(x.key, { key: x.key, label: x.label, requests: x.requests });
    }
  }
  return [...byKey.values()].sort((a, b) => b.requests - a.requests || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
}

/** The instance of an entry ID of the fleet operations ("local" = this instance). */
export function refOf(id: string): InstanceRef {
  return id === "local" ? null : id;
}

/** One instance's part of a page of useLivePages; ok = the instance answered (items and next are its page). */
export type PageEntry<T> = {
  id: string;
  name: string;
  state: ListInstance["state"];
  error?: string;
  ok: boolean;
  items: T[];
  /** next_cursor of the instance's answer; empty = no more pages. */
  next: string;
  /** The answer says hidden: true (analytics: some traffic class was left out). */
  hidden?: boolean;
  /** The answer is an older one from the controller's cache (asOf = when the instance gave it, unix ms). */
  stale?: boolean;
  asOf?: number;
};

/** A paged source: every row loaded so far of one instance and where its next page starts. */
export type PageSource<T> = Omit<ListInstance, "fetchedAt"> & { items: T[]; hasMore: boolean; cursor: string };

/**
 * Joins the pages of useLivePages per instance. A later page in which an instance failed keeps its cursor, so the
 * next "Load more" asks it again; a failed first page has no more pages.
 */
export function pageSources<T>(pages: PageEntry<T>[][]): PageSource<T>[] {
  const byId = new Map<string, PageSource<T>>();
  for (const entries of pages) {
    for (const e of entries) {
      let s = byId.get(e.id);
      if (!s) {
        s = { ref: refOf(e.id), id: e.id, name: e.name, state: e.state, items: [], hasMore: false, cursor: "" };
        byId.set(e.id, s);
      }
      s.name = e.name;
      s.state = e.state;
      s.error = e.error;
      s.stale = e.stale;
      s.asOf = e.asOf;
      if (e.ok) {
        s.items.push(...e.items);
        s.cursor = e.next;
        s.hasMore = e.next !== "";
      }
    }
  }
  return [...byId.values()];
}

/**
 * The cursors map of the next page: only instances that have more and whose rows are all shown (their last row is
 * not older than the cut of visibleMerged). undefined = nothing more to load.
 */
export function nextCursors<T>(sources: PageSource<T>[], time: (x: T) => number): Record<string, string> | undefined {
  let cut = -Infinity;
  for (const s of sources) {
    if (s.hasMore && s.items.length > 0) cut = Math.max(cut, time(s.items[s.items.length - 1]));
  }
  const out: Record<string, string> = {};
  for (const s of sources) {
    if (s.hasMore && s.items.length > 0 && time(s.items[s.items.length - 1]) >= cut) out[s.id] = s.cursor;
  }
  return Object.keys(out).length ? out : undefined;
}

/**
 * State of the "Load more" pages of useLoadMore: the first page of every instance is shown elsewhere (a cached list)
 * and start holds each instance's next_cursor of it. sources = the rows loaded so far per instance; an instance that
 * has not answered a page yet keeps its start cursor (a failed page is asked again). next = the cursors map of the
 * next page (only instances with more whose loaded rows are all shown, see nextCursors; instances without loaded rows
 * always), undefined = nothing more to load.
 */
export function loadMoreState<T>(
  start: Record<string, string>,
  pages: PageEntry<T>[][],
  time: (x: T) => number,
): { sources: PageSource<T>[]; next: Record<string, string> | undefined } {
  const sources = pageSources(pages);
  const answered = new Set(pages.flatMap((entries) => entries.filter((e) => e.ok).map((e) => e.id)));
  const byId = new Map(sources.map((s) => [s.id, s]));
  for (const [id, cursor] of Object.entries(start)) {
    if (cursor === "" || answered.has(id)) continue;
    let s = byId.get(id);
    if (!s) {
      s = { ref: refOf(id), id, name: "", state: "online", items: [], hasMore: true, cursor };
      sources.push(s);
      byId.set(id, s);
    }
    s.hasMore = true;
    s.cursor = cursor;
  }
  let cut = -Infinity;
  for (const s of sources) {
    if (s.hasMore && s.items.length > 0) cut = Math.max(cut, time(s.items[s.items.length - 1]));
  }
  const next: Record<string, string> = {};
  for (const s of sources) {
    if (s.hasMore && (s.items.length === 0 || time(s.items[s.items.length - 1]) >= cut)) next[s.id] = s.cursor;
  }
  return { sources, next: Object.keys(next).length ? next : undefined };
}

type Split = Omit<components["schemas"]["AnalyticsSplitBody"], "$schema">;
type SplitPart = components["schemas"]["AnalyticsSplitPart"];
type SplitPoint = components["schemas"]["AnalyticsSplitPointBody"];

/** Adds nullable counts: null as soon as one of them is null (unknown on one instance = unknown in the sum). */
const addNullable = (a: number | null, b: number | null) => (a === null || b === null ? null : a + b);

function sumSplitPart(list: SplitPart[]): SplitPart {
  const points = new Map<number, SplitPoint>();
  for (const s of list) {
    for (const p of s.points ?? []) {
      const q = points.get(p.t);
      if (!q) points.set(p.t, { ...p });
      else {
        q.requests += p.requests;
        q.s2xx += p.s2xx;
        q.s3xx += p.s3xx;
        q.s4xx += p.s4xx;
        q.s5xx += p.s5xx;
      }
    }
  }
  const first = list[0];
  let visitors: number | null = 0;
  const status = { s2xx: 0, s3xx: 0, s4xx: 0, s5xx: 0, s403: 0 as number | null, s404: 0 as number | null };
  for (const s of list) {
    visitors = addNullable(visitors, s.visitors);
    status.s2xx += s.status.s2xx;
    status.s3xx += s.status.s3xx;
    status.s4xx += s.status.s4xx;
    status.s5xx += s.status.s5xx;
    status.s403 = addNullable(status.s403, s.status.s403);
    status.s404 = addNullable(status.s404, s.status.s404);
  }
  return {
    from: list.length ? Math.min(...list.map((s) => s.from)) : 0,
    to: list.length ? Math.max(...list.map((s) => s.to)) : 0,
    step: first?.step ?? "",
    source: list.some((s) => s.source === "raw") ? "raw" : (first?.source ?? "rollup"),
    requests: list.reduce((n, s) => n + s.requests, 0),
    visitors,
    status,
    points: [...points.values()].sort((a, b) => a.t - b.t),
  };
}

/**
 * Status splits of several instances (a fleet saved filter under All): counts and points of the same bucket added,
 * visitors, 403 and 404 null when one instance does not know them, previous only when every split has one.
 */
export function sumSplit(list: Split[]): Split {
  const out: Split = { ...sumSplitPart(list) };
  if (list.some((s) => s.hidden)) out.hidden = true;
  if (list.length && list.every((s) => s.previous)) out.previous = sumSplitPart(list.map((s) => s.previous as SplitPart));
  return out;
}

type DomainItem = components["schemas"]["DomainItemBody"];

/** A registrable domain over several instances: the entry with the earliest expiry and every instance that has it. */
export type DedupedDomain = DomainItem & { _instance: InstanceRef; _instanceName: string; instances: { ref: InstanceRef; name: string }[] };

/** Expiry of an entry for the comparison (unknown = latest). */
function expiryOf(d: DomainItem): number {
  if (d.expires_at) {
    const t = Date.parse(d.expires_at);
    if (!Number.isNaN(t)) return t;
  }
  return d.days_left !== undefined ? Date.now() + d.days_left * 86_400_000 : Infinity;
}

/**
 * The domain expiry lists of several instances, one entry per registrable domain (lower case): the entry with the
 * earliest expiry wins (its instance stays its link target), instances lists every instance that has the domain in
 * list order. Sorted by expiry, the soonest first.
 */
export function dedupeDomains(items: Tagged<DomainItem>[]): DedupedDomain[] {
  const byDomain = new Map<string, DedupedDomain>();
  for (const d of items) {
    const key = d.domain.toLowerCase();
    const inst = { ref: d._instance, name: d._instanceName };
    const e = byDomain.get(key);
    if (!e) {
      byDomain.set(key, { ...d, instances: [inst] });
      continue;
    }
    if (!e.instances.some((i) => i.ref === inst.ref)) e.instances.push(inst);
    if (expiryOf(d) < expiryOf(e)) byDomain.set(key, { ...d, instances: e.instances });
  }
  return [...byDomain.values()].sort((a, b) => expiryOf(a) - expiryOf(b) || (a.domain < b.domain ? -1 : a.domain > b.domain ? 1 : 0));
}
