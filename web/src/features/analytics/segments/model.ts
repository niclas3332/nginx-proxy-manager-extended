// Saved analytics filters (segments): the conversion between a saved filter and the analytics URL state, and the
// checks of the alert fields (the same ranges as internal/segments).
import type { components } from "../../../api/schema";
import type { InstanceRef } from "../../fleet/context";
import type { Selection } from "../../fleet/lists";
import { decodeCond, encodeCond, MAX_CONDS } from "../conds";
import { BOTS, DEFAULT_STATE, parseScopedId, TRAFFIC, type AnalyticsState, type Bots, type RangeKey, type Traffic } from "../state";

export type Segment = components["schemas"]["SegmentOutBody"];
export type SegmentInput = components["schemas"]["SegmentBody"];
export type SegmentAlert = components["schemas"]["SegmentAlertBody"];

/** A saved filter with the instance that stores it (null = this instance; on a controller fleet ones are always null). */
export type OwnedSegment = Segment & { _instance?: InstanceRef };

/** The default ranges a saved filter can have (SegmentBody.range). */
export type SegmentRange = "24h" | "7d" | "30d" | "90d";
export const SEGMENT_RANGES: SegmentRange[] = ["24h", "7d", "30d", "90d"];
export const DEFAULT_SEGMENT_RANGE: SegmentRange = "7d";

export const segmentRangeNames: Record<SegmentRange, string> = { "24h": "Last 24 hours", "7d": "Last 7 days", "30d": "Last 30 days", "90d": "Last 90 days" };

/** Longest name of a saved filter. */
export const MAX_SEGMENT_NAME = 100;

/** The default range of a saved filter for an analytics range: the same one, else 7 days. */
export function segmentRange(r: RangeKey): SegmentRange {
  return (SEGMENT_RANGES as string[]).includes(r) ? (r as SegmentRange) : DEFAULT_SEGMENT_RANGE;
}

/**
 * The host of a saved filter for the host filter of the analytics state. A fleet saved filter names a host of one
 * instance as "<instance ID>:<host ID>" ("local:<host ID>" for this controller); a local one takes a plain host ID of
 * the instance that stores it (owner, null = this instance). "_" (default server) works for both. error: the host
 * belongs to another instance and the saved filter is not a fleet one.
 */
export function segmentHost(stateHost: string | undefined, fleet: boolean, owner: InstanceRef = null): { host?: string; error?: string } {
  if (!stateHost) return {};
  if (stateHost === "_") return { host: "_" };
  const { instance, id } = parseScopedId(stateHost);
  if (fleet) return { host: `${instance ?? "local"}:${id}` };
  if (instance !== owner) return { error: "The host filter names a host of another instance. Turn on “Run on all instances” to save it." };
  return { host: id };
}

/**
 * The filter fields of a saved filter from the analytics state (conditions, host, bots, traffic, range, compare).
 * owner: the instance a local saved filter is stored on (null = this instance).
 */
export function stateToSegment(
  s: AnalyticsState,
  fleet: boolean,
  owner: InstanceRef = null,
): Pick<SegmentInput, "filters" | "host" | "bots" | "traffic" | "range" | "compare"> & { hostError?: string } {
  const h = segmentHost(s.filters.host, fleet, owner);
  return {
    filters: s.conds.map(encodeCond),
    host: h.host ?? "",
    bots: s.bots,
    traffic: s.traffic,
    range: segmentRange(s.range),
    compare: s.compare,
    ...(h.error ? { hostError: h.error } : {}),
  };
}

/**
 * The analytics state of a saved filter: its conditions (bad ones dropped), host, bots, traffic, default range and
 * comparison. group and metric come from base (the view the filter is applied on). The plain host ID of a local saved
 * filter of another instance (seg._instance) becomes "<instance ID>:<host ID>", as the analytics URL names it.
 */
export function segmentToState(
  seg: Pick<Segment, "filters" | "host" | "bots" | "traffic" | "range" | "compare"> & { fleet?: boolean; _instance?: InstanceRef },
  base: AnalyticsState = DEFAULT_STATE,
): AnalyticsState {
  const conds = [];
  for (const f of seg.filters ?? []) {
    const c = decodeCond(f);
    if (c && conds.length < MAX_CONDS) conds.push(c);
  }
  const filters: AnalyticsState["filters"] = {};
  if (seg.host) {
    // "local:<id>" is a host of this instance: the plain ID, as the analytics URL has it.
    const { instance, id } = parseScopedId(seg.host);
    const owner = seg.fleet ? null : (seg._instance ?? null);
    filters.host = seg.host === "_" ? "_" : instance !== null ? seg.host : owner !== null ? `${owner}:${id}` : id;
  }
  return {
    range: (SEGMENT_RANGES as string[]).includes(seg.range) ? (seg.range as RangeKey) : DEFAULT_SEGMENT_RANGE,
    compare: seg.compare,
    bots: (BOTS as string[]).includes(seg.bots) ? (seg.bots as Bots) : "include",
    group: base.group,
    metric: base.metric,
    filters,
    conds,
    traffic: (TRAFFIC as string[]).includes(seg.traffic) ? (seg.traffic as Traffic) : "",
  };
}

/**
 * The instance of a saved filter on a fleet controller (the hint ?on= when it is applied; the selection never
 * changes): a fleet one runs on every instance, so it has none (All adds up every instance, one selected instance
 * shows that one; its host filter narrows it on the page); a local one belongs to the instance that stores it
 * ("local" = this controller, else its ID). undefined = no instance.
 */
export function segmentSelection(seg: Pick<OwnedSegment, "fleet" | "_instance">, isController: boolean): Selection | undefined {
  if (!isController || seg.fleet) return undefined;
  return seg._instance ? seg._instance : "local";
}

// ---- Alert ----

export type AlertMetric = "requests" | "share_2xx" | "share_4xx" | "share_403" | "share_404" | "share_5xx";
export const ALERT_METRICS: AlertMetric[] = ["requests", "share_2xx", "share_4xx", "share_403", "share_404", "share_5xx"];

export const alertMetricNames: Record<AlertMetric, string> = {
  requests: "Requests",
  share_2xx: "Share of 2xx answers (%)",
  share_4xx: "Share of 4xx answers (%)",
  share_403: "Share of 403 answers (%)",
  share_404: "Share of 404 answers (%)",
  share_5xx: "Share of 5xx answers (%)",
};

export const ALERT_OPS = ["above", "below"] as const;
export type AlertOp = (typeof ALERT_OPS)[number];

/** Alert window in minutes and minimum requests of a share (SegmentAlertBody). */
export const ALERT_WINDOW = { min: 15, max: 1440, def: 60 };
export const ALERT_MIN_REQUESTS = { min: 1, max: 1_000_000, def: 20 };

export const DEFAULT_ALERT: SegmentAlert = { enabled: false, metric: "share_5xx", op: "above", threshold: 20, window_minutes: ALERT_WINDOW.def, min_requests: ALERT_MIN_REQUESTS.def };

/** True for a share metric (a percent of the requests). */
export const isShare = (metric: string) => metric.startsWith("share_");

const wholeIn = (v: number | undefined, lo: number, hi: number) => v !== undefined && Number.isInteger(v) && v >= lo && v <= hi;

/** The fields of an alert that the API would reject, with the reason (empty = valid). */
export function alertErrors(a: SegmentAlert): Partial<Record<keyof SegmentAlert, string>> {
  const out: Partial<Record<keyof SegmentAlert, string>> = {};
  if (!(ALERT_METRICS as string[]).includes(a.metric)) out.metric = "Choose what to watch.";
  if (!(ALERT_OPS as readonly string[]).includes(a.op)) out.op = "Choose above or below.";
  const t = a.threshold;
  if (typeof t !== "number" || !Number.isFinite(t)) out.threshold = "Enter a number.";
  else if (isShare(a.metric) && (t < 0 || t > 100)) out.threshold = "Enter a percent from 0 to 100.";
  else if (!isShare(a.metric) && (t < 0 || !Number.isInteger(t))) out.threshold = "Enter a whole number of requests, 0 or more.";
  if (!wholeIn(a.window_minutes, ALERT_WINDOW.min, ALERT_WINDOW.max)) out.window_minutes = `Enter a whole number of minutes from ${ALERT_WINDOW.min} to ${ALERT_WINDOW.max}.`;
  if (isShare(a.metric) && !wholeIn(a.min_requests, ALERT_MIN_REQUESTS.min, ALERT_MIN_REQUESTS.max)) {
    out.min_requests = `Enter a whole number from ${ALERT_MIN_REQUESTS.min} to ${ALERT_MIN_REQUESTS.max.toLocaleString("en-GB")}.`;
  }
  return out;
}

/** The alert as the API takes it: min_requests only for shares. */
export function alertBody(a: SegmentAlert): SegmentAlert {
  const out: SegmentAlert = { enabled: a.enabled, metric: a.metric, op: a.op, threshold: a.threshold, window_minutes: a.window_minutes };
  if (isShare(a.metric)) out.min_requests = a.min_requests;
  return out;
}

/** "Share of 5xx answers above 20 % in the last 60 minutes" (the alert line of a saved filter). */
export function alertText(a: SegmentAlert): string {
  const metric = (alertMetricNames[a.metric as AlertMetric] ?? a.metric).replace(" (%)", "");
  const value = isShare(a.metric) ? `${a.threshold} %` : a.threshold.toLocaleString("en-GB");
  return `${metric} ${a.op} ${value} in the last ${a.window_minutes ?? ALERT_WINDOW.def} minutes`;
}

// ---- Save dialog ----

/** Own traffic choice of the save dialog (Select values cannot be empty): settings = "" (Settings → Analytics decides). */
export type TrafficChoice = "settings" | "remote" | "all" | "local";

export const trafficChoices: { value: TrafficChoice; label: string; description: string }[] = [
  { value: "settings", label: "As set in Settings → Analytics", description: "Own traffic is hidden unless you changed it there" },
  { value: "remote", label: "Hide own traffic", description: "Only requests from other addresses" },
  { value: "all", label: "Show all traffic", description: "Also own addresses, private networks and npme's checks" },
  { value: "local", label: "Only own traffic", description: "Own addresses, private networks and npme's checks" },
];

export const toTrafficChoice = (t: string): TrafficChoice => (t === "remote" || t === "all" || t === "local" ? t : "settings");
export const fromTrafficChoice = (c: TrafficChoice): string => (c === "settings" ? "" : c);

/** The values of the save dialog. useCurrent (edit only): replace the stored filters by the view's filters. */
export type SegmentFormValues = {
  name: string;
  range: SegmentRange;
  traffic: TrafficChoice;
  pinned: boolean;
  compare: boolean;
  fleet: boolean;
  useCurrent: boolean;
  alert: SegmentAlert;
};
