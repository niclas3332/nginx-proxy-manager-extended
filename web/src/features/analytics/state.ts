import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router";
import { qk } from "../../api/keys";
import type { InstanceRef } from "../fleet/context";
import type { Selection } from "../fleet/lists";

// The analytics page state lives in the URL only (shareable, bookmarkable, back button). Bad or stale values fall
// back to the default of that part, so a hand-edited URL never crashes the page or sends a request the API rejects.

export type RangeKey = "1h" | "24h" | "7d" | "30d" | "custom";
export type FilterKey = "host" | "domain" | "country" | "status_class" | "status" | "path" | "referrer_domain" | "browser" | "os" | "device" | "asn" | "ip";
export type Bots = "include" | "exclude" | "only";
export type GroupBy = "none" | "domain" | "host" | "country" | "status_class";
export type Metric = "requests" | "bytes_out" | "errors" | "avg_response_ms";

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
};

export const RANGE_KEYS: RangeKey[] = ["1h", "24h", "7d", "30d", "custom"];
export const BOTS: Bots[] = ["include", "exclude", "only"];
export const GROUPS: GroupBy[] = ["none", "domain", "host", "country", "status_class"];
export const METRICS: Metric[] = ["requests", "bytes_out", "errors", "avg_response_ms"];

/** Every filter in URL and API order. */
export const FILTER_KEYS: FilterKey[] = ["host", "domain", "country", "status_class", "status", "path", "referrer_domain", "browser", "os", "device", "asn", "ip"];

/** Filters only single (raw) requests can apply: they need a range inside the raw retention. */
export const RAW_ONLY: FilterKey[] = ["status", "path", "referrer_domain", "browser", "os", "device", "asn", "ip"];

export const MINUTE_MS = 60_000;
export const DAY_MS = 86_400_000;

const minuteOf = (t: number) => Math.floor(t / MINUTE_MS);

/** Length of the relative ranges. */
export const RANGE_MS: Record<Exclude<RangeKey, "custom">, number> = {
  "1h": 3_600_000,
  "24h": DAY_MS,
  "7d": 7 * DAY_MS,
  "30d": 30 * DAY_MS,
};

/** Longest custom range: the API answers at most 5000 day buckets. */
export const MAX_CUSTOM_MS = 4999 * DAY_MS;

export const DEFAULT_STATE: AnalyticsState = { range: "24h", compare: false, bots: "include", group: "none", metric: "requests", filters: {} };

// Text filters: any text without control characters (the API rejects NUL and invalid UTF-8), at most 512 characters
// (top list keys are cut there).
function text(v: string): boolean {
  if (v.length > 512) return false;
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return false;
  }
  return true;
}

const ipv4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

/** IPv6 address syntax as the URL parser checks it (rejects "1:2", ":::", "1::2::3"). */
function ipv6(addr: string): boolean {
  if (!addr.includes(":") || !/^[0-9a-fA-F:.]+$/.test(addr) || addr.length > 45) return false;
  try {
    new URL(`http://[${addr}]/`);
    return true;
  } catch {
    return false;
  }
}

/** The address as a number (valid IPv4 or IPv6 syntax only): to check that no bit after the prefix is set. */
function addrValue(addr: string, v6: boolean): bigint {
  if (!v6) return addr.split(".").reduce((n, p) => (n << 8n) | BigInt(p), 0n);
  let a = addr;
  const tail = a.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (tail) {
    const [b0, b1, b2, b3] = tail[1].split(".").map(Number);
    a = a.slice(0, -tail[1].length) + ((b0 << 8) | b1).toString(16) + ":" + ((b2 << 8) | b3).toString(16);
  }
  const [head, rest] = a.split("::");
  const h = head ? head.split(":") : [];
  const t = rest === undefined ? [] : rest ? rest.split(":") : [];
  const groups = rest === undefined ? h : [...h, ...Array<string>(8 - h.length - t.length).fill("0"), ...t];
  return groups.reduce((n, g) => (n << 16n) | BigInt(`0x${g}`), 0n);
}

/** An IPv4 or IPv6 address, optionally with a CIDR prefix length (0..32 or 0..128) and no host bits set after it. */
function validIP(v: string): boolean {
  const [addr, bits, ...rest] = v.split("/");
  if (rest.length > 0) return false;
  let max: number;
  if (ipv4.test(addr)) max = 32;
  else if (ipv6(addr)) max = 128;
  else return false;
  if (bits === undefined) return true;
  if (!/^\d{1,3}$/.test(bits) || Number(bits) > max) return false;
  const hostBits = BigInt(max - Number(bits));
  return (addrValue(addr, max === 128) & ((1n << hostBits) - 1n)) === 0n;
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

const filterRules: Record<FilterKey, (v: string) => boolean> = {
  host: text,
  domain: text,
  country: (v) => /^[A-Z]{2}$/.test(v),
  status_class: (v) => /^[1-5]$/.test(v),
  status: (v) => /^[1-5]\d\d$/.test(v),
  path: text,
  referrer_domain: text,
  browser: text,
  os: text,
  device: text,
  asn: (v) => /^[1-9]\d{0,17}$/.test(v),
  ip: validIP,
};

/** Normalizes a filter value as the API does (country upper case, domains lower case); undefined when it is not valid. */
export function cleanFilter(k: FilterKey, v: string | null | undefined): string | undefined {
  if (v === null || v === undefined || v === "") return undefined;
  const n = k === "country" ? v.toUpperCase() : k === "domain" || k === "referrer_domain" ? v.toLowerCase() : v;
  return filterRules[k](n) ? n : undefined;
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
  for (const k of FILTER_KEYS) {
    const v = cleanFilter(k, sp.get(k));
    if (v !== undefined) s.filters[k] = v;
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
  for (const k of FILTER_KEYS) {
    const v = s.filters[k];
    if (v) sp.set(k, v);
  }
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

/** Query parameters every analytics endpoint takes: from, to, bots and the filters (never empty values). */
export function apiParams(s: AnalyticsState, now: number): Record<string, string> {
  const { from, to } = resolveRange(s, now);
  const p: Record<string, string> = { from: String(from), to: String(to), bots: s.bots };
  for (const k of FILTER_KEYS) {
    const v = s.filters[k];
    // The host filter may carry its instance ("<instance>:<id>"); the instance gets the plain ID.
    if (v) p[k] = k === "host" ? parseScopedId(v).id : v;
  }
  return p;
}

export function withFilter(s: AnalyticsState, k: FilterKey, v: string): AnalyticsState {
  return { ...s, filters: { ...s.filters, [k]: v } };
}

export function withoutFilter(s: AnalyticsState, k: FilterKey): AnalyticsState {
  const filters = { ...s.filters };
  delete filters[k];
  return { ...s, filters };
}

/** True when a raw-only filter is set: every answer then comes from single requests. */
export function hasRawFilter(s: AnalyticsState): boolean {
  return RAW_ONLY.some((k) => s.filters[k]);
}

/**
 * The analytics state from the URL, and a setter that pushes a new history entry (back restores the previous
 * filters). A URL with bad or non-canonical parts is replaced by its cleaned form.
 */
export function useAnalyticsState(): [AnalyticsState, (next: AnalyticsState) => void] {
  const [sp, setSp] = useSearchParams();
  const raw = sp.toString();
  const state = useMemo(() => parseState(new URLSearchParams(raw)), [raw]);
  // The instance selector (?instance=) is not part of the analytics state and stays in the URL.
  const instance = new URLSearchParams(raw).get("instance");
  const search = useCallback(
    (s: AnalyticsState) => {
      const q = toSearch(s);
      if (instance) q.set("instance", instance);
      return q;
    },
    [instance],
  );
  const canonical = search(state).toString();
  useEffect(() => {
    if (canonical !== raw) setSp(new URLSearchParams(canonical), { replace: true });
  }, [canonical, raw, setSp]);
  const set = useCallback((next: AnalyticsState) => setSp(search(next)), [setSp, search]);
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
