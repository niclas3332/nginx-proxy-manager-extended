import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router";
import { qk } from "../../api/keys";
import type { InstanceRef } from "../fleet/context";
import { HINT_PARAM, SELECTION_PARAM, type Selection } from "../fleet/selection";
import { decodeCond, encodeCond, MAX_CONDS, MAX_COND_VALUES, normalizeValue, rawOnlyCond, sameCond, valueError, type Cond, type CondField } from "./conds";

// The analytics page state lives in the URL only (shareable, bookmarkable, back button). Bad or stale values fall
// back to the default of that part, so a hand-edited URL never crashes the page or sends a request the API rejects.

export type RangeKey = "1h" | "24h" | "7d" | "30d" | "90d" | "custom";
/** The single-value filter that stays a URL parameter of its own: the host (it may name its instance). */
export type FilterKey = "host";
export type Bots = "include" | "exclude" | "only";
export type GroupBy = "none" | "domain" | "host" | "country" | "status_class";
export type Metric = "requests" | "bytes_out" | "errors" | "avg_response_ms";
/** Traffic classes: "" = what the analytics settings do not hide, all, remote, or local (own, special, checks). */
export type Traffic = "" | "all" | "remote" | "local";

export type AnalyticsState = {
  range: RangeKey;
  /** Only with range "custom": unix ms, from < to. */
  from?: number;
  to?: number;
  compare: boolean;
  bots: Bots;
  group: GroupBy;
  metric: Metric;
  filters: Partial<Record<FilterKey, string>>;
  /** Filter conditions (URL and API parameter filter, repeated). */
  conds: Cond[];
  traffic: Traffic;
};

export const RANGE_KEYS: RangeKey[] = ["1h", "24h", "7d", "30d", "90d", "custom"];
export const BOTS: Bots[] = ["include", "exclude", "only"];
export const GROUPS: GroupBy[] = ["none", "domain", "host", "country", "status_class"];
export const METRICS: Metric[] = ["requests", "bytes_out", "errors", "avg_response_ms"];
export const TRAFFIC: Traffic[] = ["all", "remote", "local"];

/**
 * The single filters of older URLs. They are read as "is" conditions, and the URL is rewritten to filter= (host and
 * bots stay parameters of their own).
 */
export const LEGACY_KEYS: CondField[] = ["domain", "country", "status_class", "status", "path", "referrer_domain", "browser", "os", "device", "asn", "ip"];

export const MINUTE_MS = 60_000;
export const DAY_MS = 86_400_000;

const minuteOf = (t: number) => Math.floor(t / MINUTE_MS);

/** Length of the relative ranges. */
export const RANGE_MS: Record<Exclude<RangeKey, "custom">, number> = {
  "1h": 3_600_000,
  "24h": DAY_MS,
  "7d": 7 * DAY_MS,
  "30d": 30 * DAY_MS,
  "90d": 90 * DAY_MS,
};

/** Longest custom range: the API answers at most 5000 day buckets. */
export const MAX_CUSTOM_MS = 4999 * DAY_MS;

export const DEFAULT_STATE: AnalyticsState = { range: "24h", compare: false, bots: "include", group: "none", metric: "requests", filters: {}, conds: [], traffic: "" };

// Host filter: any text without control characters, at most 512 characters.
function text(v: string): boolean {
  if (v.length > 512) return false;
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return false;
  }
  return true;
}

/**
 * Splits a scoped ID "<instance ID or local>:<id>" (host filter value, key of a summed series) into the instance and
 * the plain ID. "local:<id>" and a plain ID belong to this instance (instance null).
 */
export function parseScopedId(v: string): { instance: InstanceRef; id: string } {
  const i = v.indexOf(":");
  if (i < 0) return { instance: null, id: v };
  const head = v.slice(0, i);
  return { instance: head === "local" ? null : head, id: v.slice(i + 1) };
}

/**
 * The selection a host filter narrows the page to: the instance the host lives on ("local" = this instance), or
 * undefined without a host filter or for "_" (the default server exists on every instance).
 */
export function filterSelection(filters: AnalyticsState["filters"]): Selection | undefined {
  const host = filters.host;
  if (!host || host === "_") return undefined;
  const { instance } = parseScopedId(host);
  return instance === null ? "local" : instance;
}

/**
 * Normalizes a single value of a field as the API does (country upper case, domains lower case); undefined when it
 * is not valid. "host" is the host filter.
 */
export function cleanFilter(k: CondField | FilterKey, v: string | null | undefined): string | undefined {
  if (v === null || v === undefined || v === "") return undefined;
  if (k === "host") return text(v) ? v : undefined;
  const n = normalizeValue(k, v);
  return valueError(k, n) === null ? n : undefined;
}

function oneOf<T extends string>(list: readonly T[], v: string | null, def: T): T {
  return v !== null && (list as readonly string[]).includes(v) ? (v as T) : def;
}

function ms(v: string | null): number | undefined {
  if (v === null || !/^\d{1,15}$/.test(v)) return undefined;
  return Number(v);
}

export function parseState(sp: URLSearchParams): AnalyticsState {
  const s: AnalyticsState = {
    range: oneOf(RANGE_KEYS, sp.get("range"), "24h"),
    compare: sp.get("compare") === "1",
    bots: oneOf(BOTS, sp.get("bots"), "include"),
    group: oneOf(GROUPS, sp.get("group"), "none"),
    metric: oneOf(METRICS, sp.get("metric"), "requests"),
    filters: {},
    conds: [],
    traffic: oneOf<Traffic>(TRAFFIC, sp.get("traffic"), ""),
  };
  if (s.range === "custom") {
    const from = ms(sp.get("from"));
    const to = ms(sp.get("to"));
    if (from !== undefined && to !== undefined && from < to && to - from <= MAX_CUSTOM_MS) {
      s.from = from;
      s.to = to;
    } else {
      s.range = "24h";
    }
  }
  const host = cleanFilter("host", sp.get("host"));
  if (host !== undefined) s.filters.host = host;
  // Conditions in URL order: legacy single filters (the first of each key) and filter=; bad ones are dropped.
  const seen = new Set<string>();
  for (const [k, v] of sp) {
    let c: Cond | null = null;
    if (k === "filter") {
      c = decodeCond(v);
    } else if ((LEGACY_KEYS as string[]).includes(k) && !seen.has(k)) {
      seen.add(k);
      const value = cleanFilter(k as CondField, v);
      if (value !== undefined) c = { field: k as CondField, op: "is", values: [value] };
    }
    if (c && s.conds.length < MAX_CONDS && !s.conds.some((x) => sameCond(x, c))) s.conds.push(c);
  }
  return s;
}

/** URL parameters of a state without the defaults, always in the same key order. */
export function toSearch(s: AnalyticsState): URLSearchParams {
  const sp = new URLSearchParams();
  if (s.range !== "24h") sp.set("range", s.range);
  if (s.range === "custom" && s.from !== undefined && s.to !== undefined) {
    sp.set("from", String(s.from));
    sp.set("to", String(s.to));
  }
  if (s.compare) sp.set("compare", "1");
  if (s.bots !== "include") sp.set("bots", s.bots);
  if (s.group !== "none") sp.set("group", s.group);
  if (s.metric !== "requests") sp.set("metric", s.metric);
  if (s.filters.host) sp.set("host", s.filters.host);
  for (const c of s.conds) sp.append("filter", encodeCond(c));
  if (s.traffic) sp.set("traffic", s.traffic);
  return sp;
}

/**
 * The range in unix ms. Relative ranges end at the start of the next minute (exclusive), so the requests of the
 * current minute are included; the last chart bucket is marked as in progress.
 */
export function resolveRange(s: AnalyticsState, now: number): { from: number; to: number } {
  if (s.range === "custom" && s.from !== undefined && s.to !== undefined) return { from: s.from, to: s.to };
  const to = minuteOf(now) * MINUTE_MS + MINUTE_MS;
  const len = s.range === "custom" ? DAY_MS : RANGE_MS[s.range];
  return { from: to - len, to };
}

/** Query parameters of an analytics request; filter is repeated. */
export type AnalyticsParams = Record<string, string | string[]>;

/**
 * Query parameters every analytics endpoint takes: from, to, bots, host, the conditions (filter, repeated) and the
 * traffic classes (never empty values).
 */
export function apiParams(s: AnalyticsState, now: number): AnalyticsParams {
  const { from, to } = resolveRange(s, now);
  const p: AnalyticsParams = { from: String(from), to: String(to), bots: s.bots };
  // The host filter may carry its instance ("<instance>:<id>"); the instance gets the plain ID.
  if (s.filters.host) p.host = parseScopedId(s.filters.host).id;
  if (s.conds.length > 0) p.filter = s.conds.map(encodeCond);
  if (s.traffic) p.traffic = s.traffic;
  return p;
}

/** The query string of params (filter repeated). */
export function queryString(p: AnalyticsParams): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(p)) {
    if (Array.isArray(v)) v.forEach((x) => sp.append(k, x));
    else sp.set(k, v);
  }
  return sp.toString();
}

export function withFilter(s: AnalyticsState, k: FilterKey, v: string): AnalyticsState {
  return { ...s, filters: { ...s.filters, [k]: v } };
}

export function withoutFilter(s: AnalyticsState, k: FilterKey): AnalyticsState {
  const filters = { ...s.filters };
  delete filters[k];
  return { ...s, filters };
}

/** Adds c; an "is" condition replaces the "is" condition of its field. */
export function withCond(s: AnalyticsState, c: Cond): AnalyticsState {
  const rest = c.op === "is" ? s.conds.filter((x) => !(x.field === c.field && x.op === "is")) : s.conds;
  if (rest.some((x) => sameCond(x, c))) return { ...s, conds: rest };
  return { ...s, conds: [...rest, c].slice(-MAX_CONDS) };
}

/** Replaces the condition at index i (null removes it). */
export function replaceCond(s: AnalyticsState, i: number, c: Cond | null): AnalyticsState {
  const conds = s.conds.slice();
  if (c) conds[i] = c;
  else conds.splice(i, 1);
  return { ...s, conds };
}

export function withoutCond(s: AnalyticsState, i: number): AnalyticsState {
  return replaceCond(s, i, null);
}

/** The value of the "is" condition of field with exactly one value, else undefined. */
export function isValue(s: AnalyticsState, field: CondField): string | undefined {
  const c = s.conds.find((x) => x.field === field && x.op === "is");
  return c && c.values.length === 1 ? c.values[0] : undefined;
}

/** Click on a table value: shows only it ("is"), or removes that condition when it is already the one shown. */
export function toggleIs(s: AnalyticsState, field: CondField, value: string): AnalyticsState {
  if (isValue(s, field) === value) return { ...s, conds: s.conds.filter((x) => !(x.field === field && x.op === "is")) };
  return withCond(s, { field, op: "is", values: [value] });
}

/** "Exclude this value": adds value to the "not" condition of field (a new one when there is none or it is full). */
export function excludeValue(s: AnalyticsState, field: CondField, value: string): AnalyticsState {
  // An "is" condition of exactly this value would leave nothing: it goes.
  const conds = s.conds.filter((x) => !(x.field === field && x.op === "is" && x.values.length === 1 && x.values[0] === value));
  const i = conds.findIndex((x) => x.field === field && x.op === "not" && x.values.length < MAX_COND_VALUES);
  if (i >= 0) {
    if (conds[i].values.includes(value)) return { ...s, conds };
    conds[i] = { ...conds[i], values: [...conds[i].values, value] };
    return { ...s, conds };
  }
  return { ...s, conds: [...conds, { field, op: "not" as const, values: [value] }].slice(-MAX_CONDS) };
}

/** True when a condition needs single (raw) requests: every answer then comes from single requests. */
export function hasRawFilter(s: AnalyticsState): boolean {
  return s.conds.some(rawOnlyCond);
}

/** True when any filter narrows the answer (host, conditions or bots). */
export function hasFilters(s: AnalyticsState): boolean {
  return !!s.filters.host || s.conds.length > 0 || s.bots !== "include";
}

/** The state without host, conditions and bots filter ("Clear all"). */
export function clearFilters(s: AnalyticsState): AnalyticsState {
  return { ...s, filters: {}, conds: [], bots: "include" };
}

/**
 * Options of a state change: instance names the instance the new state belongs to (a saved filter of one instance):
 * it becomes the hint ?on= (SelectionHint), never the selection ("all" removes the hint; absent keeps it). replace
 * replaces the history entry instead of pushing one.
 */
export type SetOpts = { instance?: Selection; replace?: boolean };

/** A state change of an analytics view (the page's setter, with the options of useAnalyticsState). */
export type ChangeState = (next: AnalyticsState, opts?: SetOpts) => void;

/** URL parameter that opens a saved filter (?segment=<id>); the saved filters menu applies it and removes it. */
export const SEGMENT_PARAM = "segment";

/**
 * The analytics state from the URL, and a setter that pushes a new history entry (back restores the previous
 * filters). A URL with bad or non-canonical parts is replaced by its cleaned form. ?segment= stays until the setter
 * runs (the saved filters menu applies it).
 */
export function useAnalyticsState(): [AnalyticsState, ChangeState] {
  const [sp, setSp] = useSearchParams();
  const raw = sp.toString();
  const state = useMemo(() => parseState(new URLSearchParams(raw)), [raw]);
  // The selection (?instance=) and the hint (?on=) are not part of the analytics state and stay in the URL.
  const instance = new URLSearchParams(raw).get(SELECTION_PARAM);
  const hint = new URLSearchParams(raw).get(HINT_PARAM);
  const segment = new URLSearchParams(raw).get(SEGMENT_PARAM);
  const search = useCallback(
    (s: AnalyticsState, inst: string | null, on: string | null) => {
      const q = toSearch(s);
      if (inst) q.set(SELECTION_PARAM, inst);
      if (on) q.set(HINT_PARAM, on);
      return q;
    },
    [],
  );
  const current = search(state, instance, hint);
  if (segment) current.set(SEGMENT_PARAM, segment);
  const canonical = current.toString();
  useEffect(() => {
    if (canonical !== raw) setSp(new URLSearchParams(canonical), { replace: true });
  }, [canonical, raw, setSp]);
  const set = useCallback(
    (next: AnalyticsState, opts: SetOpts = {}) => {
      const on = opts.instance === undefined ? hint : opts.instance === "all" ? null : opts.instance;
      setSp(search(next, instance, on), { replace: opts.replace });
    },
    [setSp, search, instance, hint],
  );
  return [state, set];
}

/**
 * The time relative ranges end at. It stays fixed within its minute while the user clicks through filters (so Back and
 * Forward hit the cache), and moves forward when a new minute has started and the filters change (freshen) or the tab
 * gets focus again. refresh loads the newest data once: in a new minute it moves now (the new query keys fetch),
 * otherwise it refetches the analytics queries. reset sets now to the current time (a new range starts now).
 */
export function useAnalyticsNow(): { now: number; refresh: () => void; freshen: () => void; reset: () => void } {
  const [now, setNow] = useState(() => Date.now());
  const qc = useQueryClient();
  const refresh = useCallback(() => {
    const t = Date.now();
    if (minuteOf(t) !== minuteOf(now)) setNow(t);
    else void qc.invalidateQueries({ queryKey: qk.analytics });
  }, [now, qc]);
  const freshen = useCallback(() => setNow((n) => (minuteOf(Date.now()) !== minuteOf(n) ? Date.now() : n)), []);
  const reset = useCallback(() => setNow(Date.now()), []);
  useEffect(() => {
    const onShow = () => {
      if (document.visibilityState === "visible") freshen();
    };
    window.addEventListener("focus", onShow);
    document.addEventListener("visibilitychange", onShow);
    return () => {
      window.removeEventListener("focus", onShow);
      document.removeEventListener("visibilitychange", onShow);
    };
  }, [freshen]);
  return { now, refresh, freshen, reset };
}
