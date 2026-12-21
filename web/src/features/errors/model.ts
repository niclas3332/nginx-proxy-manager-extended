import type { components } from "../../api/schema";
import { DEFAULT_SERVER } from "../analytics/labels";
import { DAY_MS, MINUTE_MS, RANGE_MS } from "../analytics/state";
import type { InstanceRef } from "../fleet/context";
import type { Selection } from "../fleet/lists";
import type { Tagged } from "../fleet/merge";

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
export function rawFiltersForGroup(g: ErrorGroup, base: ErrorFilters, instance: InstanceRef = null): ErrorFilters {
  const f: ErrorFilters = { ...base };
  if (g.host_id) f.host = hostKey(instance, g.host_id);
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
export function timerMayMoveRange(tab: "groups" | "raw" | "incidents" | "broken", rawPages: number): boolean {
  return tab !== "raw" || rawPages <= 1;
}

/**
 * The URL search of the filters with the chosen selection kept (?instance=, absent = All) and the page's instance
 * filter (hint ?on=, see useSelection) when there is one.
 */
export function withSelection(search: URLSearchParams, selection: Selection, hint: string | null = null): URLSearchParams {
  const sp = new URLSearchParams(search);
  if (selection === "all") sp.delete("instance");
  else sp.set("instance", selection);
  if (hint) sp.set("on", hint);
  return sp;
}

/** Name of the host key "_": the default server, and system errors that belong to no host. */
export const NO_HOST = `${DEFAULT_SERVER} or no host`;

/**
 * The host filter value and the key of a host in name maps: the ID on this instance (as without a fleet), else
 * "<instance ID>:<host ID>"; "_" (no host) belongs to every instance.
 */
export function hostKey(instance: InstanceRef, id: string): string {
  return instance === null || id === "_" ? id : `${instance}:${id}`;
}

/**
 * Splits a host filter: id goes to the API, instance names the one instance the host lives on (null = this one;
 * undefined = no single instance, ask every selected instance).
 */
export function parseHostFilter(host: string | undefined): { instance: InstanceRef | undefined; id: string | undefined } {
  if (!host) return { instance: undefined, id: undefined };
  if (host === "_") return { instance: undefined, id: "_" };
  const i = host.indexOf(":");
  return i < 0 ? { instance: null, id: host } : { instance: host.slice(0, i), id: host.slice(i + 1) };
}

/** The selection of live calls: a host filter narrows the page's selection to the host's instance. */
export function hostSelection(host: string | undefined): Selection | undefined {
  const { instance } = parseHostFilter(host);
  if (instance === undefined) return undefined;
  return instance === null ? "local" : instance;
}

/** Host ID → name; "_" is the default server; the ID itself for a host that is not in the list. */
export function hostLabel(id: string, names: Map<string, string> | null): string {
  if (id === "_") return NO_HOST;
  return names?.get(id) ?? id;
}

/** An error group of one instance with the label of its host. */
export type MergedGroup = Tagged<ErrorGroup> & { host_label: string };

/**
 * The groups of several instances as one list, largest first. names holds host names by hostKey; several = more than
 * one instance answered, so the label of a host names its instance ("web · Berlin") and two hosts of the same name on
 * two instances stay two rows.
 */
export function mergeGroups(groups: Tagged<ErrorGroup>[], names: Map<string, string> | null, several: boolean): MergedGroup[] {
  return groups
    .map((g) => {
      const named = !g.host_id ? "" : g.host_id === "_" ? NO_HOST : (names?.get(hostKey(g._instance, g.host_id)) ?? g.host_id);
      return { ...g, host_label: g.host_id && several ? `${named} · ${g._instanceName}` : named };
    })
    .sort((a, b) => b.count - a.count);
}

/** Query parameters of the error queries: from, to and the filters (never empty values). */
export function errorParams(f: ErrorFilters, now: number, rawDays?: number): Record<string, string> {
  const { from, to } = errorRange(f, now, rawDays);
  const p: Record<string, string> = { from: String(from), to: String(to) };
  const host = parseHostFilter(f.host).id;
  if (host) p.host = host;
  if (f.domain) p.domain = f.domain;
  if (f.path) p.path = encodeControl(f.path);
  if (f.status !== undefined) p.status = String(f.status);
  if (f.cause) p.cause = f.cause;
  if (f.source) p.source = f.source;
  return p;
}
