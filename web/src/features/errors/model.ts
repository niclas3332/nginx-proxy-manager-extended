import type { components } from "../../api/schema";
import { DAY_MS, MINUTE_MS, RANGE_MS } from "../analytics/state";

export type ErrorGroup = components["schemas"]["ErrorGroupBody"];
export type ErrorRow = components["schemas"]["ErrorRowBody"];
export type ErrorIncident = components["schemas"]["ErrorIncidentBody"];
export type ErrorCause = components["schemas"]["ErrorCauseBody"];
export type ErrorSettings = components["schemas"]["ErrorSettingsOutputBody"];
export type ErrorSettingsInput = components["schemas"]["ErrorSettingsBody"];

export type ErrorRange = "1h" | "24h" | "7d" | "30d";
export type ErrorSource = "request" | "stream" | "system";

// The Errors page state lives in the URL. Bad values are dropped, so a hand-edited URL never sends a request the
// API rejects with 422.
export type ErrorFilters = { range: ErrorRange; host?: string; cause?: string; status?: number; source?: ErrorSource; domain?: string; path?: string };

/** The server's default raw retention; used for the range when the analytics settings cannot be read. */
export const DEFAULT_RAW_DAYS = 30;

export const ERROR_RANGES: ErrorRange[] = ["1h", "24h", "7d", "30d"];
export const ERROR_SOURCES: ErrorSource[] = ["request", "stream", "system"];

/** Any text without control characters, at most max characters (the API caps: path 2048, the rest 512). */
function text(v: string | null, max: number): string | undefined {
  if (v === null || v === "" || v.length > max) return undefined;
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return undefined;
  }
  return v;
}

/** Control characters as %XX: a path that has some stays a usable filter (the API rejects raw control characters). */
export function encodeControl(v: string): string {
  let out = "";
  for (const ch of v) {
    const c = ch.charCodeAt(0);
    out += c < 0x20 || c === 0x7f ? `%${c.toString(16).toUpperCase().padStart(2, "0")}` : ch;
  }
  return out;
}

/** Status code 100..599, or undefined. */
export function parseStatus(v: string | null): number | undefined {
  if (v === null || !/^[1-5]\d\d$/.test(v)) return undefined;
  return Number(v);
}

export function parseErrorSearch(sp: URLSearchParams): ErrorFilters {
  const range = sp.get("range");
  const f: ErrorFilters = { range: ERROR_RANGES.includes(range as ErrorRange) ? (range as ErrorRange) : "24h" };
  const host = text(sp.get("host"), 512);
  if (host) f.host = host;
  const cause = sp.get("cause");
  if (cause && /^[a-z0-9_]{1,64}$/.test(cause)) f.cause = cause;
  const status = parseStatus(sp.get("status"));
  if (status !== undefined) f.status = status;
  const source = sp.get("source");
  if (ERROR_SOURCES.includes(source as ErrorSource)) f.source = source as ErrorSource;
  const domain = text(sp.get("domain"), 512);
  if (domain) f.domain = domain.toLowerCase();
  const rawPath = sp.get("path");
  const path = text(rawPath === null ? null : encodeControl(rawPath), 2048);
  if (path) f.path = path;
  return f;
}

/** URL parameters of the filters without the defaults, always in the same key order. */
export function errorSearch(f: ErrorFilters): URLSearchParams {
  const sp = new URLSearchParams();
  if (f.range !== "24h") sp.set("range", f.range);
  if (f.host) sp.set("host", f.host);
  if (f.cause) sp.set("cause", f.cause);
  if (f.status !== undefined) sp.set("status", String(f.status));
  if (f.source) sp.set("source", f.source);
  if (f.domain) sp.set("domain", f.domain);
  if (f.path) sp.set("path", f.path);
  return sp;
}

/** Filters for the Raw tab that show exactly the rows of one group (fields the group has). */
export function rawFiltersForGroup(g: ErrorGroup, base: ErrorFilters): ErrorFilters {
  const f: ErrorFilters = { ...base };
  if (g.host_id) f.host = g.host_id;
  if (g.domain) f.domain = g.domain;
  if (g.path) f.path = encodeControl(g.path);
  if (g.status) f.status = g.status;
  if (g.cause) f.cause = g.cause;
  return f;
}

const rate = new Intl.NumberFormat("en-GB", { maximumFractionDigits: 1 });

/** "30 %", "0.5 %", "< 0.1 %", "0 %" from a percent number. */
export function formatRate(percent: number): string {
  if (percent > 0 && percent < 0.1) return "< 0.1 %";
  return `${rate.format(percent)} %`;
}

/** Minutes a range clipped to the raw retention starts after the oldest raw row. */
const RAW_CLIP_MARGIN_MINUTES = 60;

/**
 * The range in unix ms. It ends at the start of the next minute (the current minute is included, as in the analytics).
 * With rawDays (the raw retention), from is moved forward to stay inside it: the API answers 422 for an older start.
 * The 60 minutes of margin cover the server's raw start moving on while the range stays: the Raw tab keeps its range
 * while it holds pages loaded with "Load more" (timerMayMoveRange), and the chart and the next page reuse it.
 */
export function errorRange(f: ErrorFilters, now: number, rawDays?: number): { from: number; to: number; clipped: boolean } {
  const to = (Math.floor(now / MINUTE_MS) + 1) * MINUTE_MS;
  let from = to - RANGE_MS[f.range];
  let clipped = false;
  if (rawDays !== undefined) {
    const oldest = (Math.floor((now - rawDays * DAY_MS) / MINUTE_MS) + RAW_CLIP_MARGIN_MINUTES) * MINUTE_MS;
    if (from < oldest) {
      from = oldest;
      clipped = true;
    }
  }
  return { from, to, clipped };
}

/**
 * Whether the 30 s timer may move the range into a new minute. Not while the Raw tab holds pages loaded with
 * "Load more": a new range is a new list that starts again at page 1. Filter changes, tab focus and Refresh still
 * move it.
 */
export function timerMayMoveRange(tab: "groups" | "raw" | "incidents", rawPages: number): boolean {
  return tab !== "raw" || rawPages <= 1;
}

/** Query parameters of the error queries: from, to and the filters (never empty values). */
export function errorParams(f: ErrorFilters, now: number, rawDays?: number): Record<string, string> {
  const { from, to } = errorRange(f, now, rawDays);
  const p: Record<string, string> = { from: String(from), to: String(to) };
  if (f.host) p.host = f.host;
  if (f.domain) p.domain = f.domain;
  if (f.path) p.path = encodeControl(f.path);
  if (f.status !== undefined) p.status = String(f.status);
  if (f.cause) p.cause = f.cause;
  if (f.source) p.source = f.source;
  return p;
}
