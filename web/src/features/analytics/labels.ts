import { formatMs } from "../../lib/format";
import { refusedLabel, ruleLabel } from "../threats/labels";
import { countryName } from "./isoNumeric";
import { fieldNames, opNames, type Cond, type CondField } from "./conds";
import type { RangeKey } from "./state";

/** Name of the key "_" (domains and hosts): the nginx default server, which answers requests for domains no host has. */
export const DEFAULT_SERVER = "Default server (unknown domain)";

export function domainLabel(key: string): string {
  return key === "_" ? DEFAULT_SERVER : key;
}

const deviceNames: Record<string, string> = { desktop: "Desktop", mobile: "Mobile", tablet: "Tablet", bot: "Bot", other: "Other" };

export function deviceLabel(key: string): string {
  return deviceNames[key] ?? key;
}

/** Display value of a condition value of field. */
export function condValueLabel(field: CondField, v: string): string {
  switch (field) {
    case "domain":
      return domainLabel(v);
    case "country":
      return countryName(v);
    case "status_class":
      return `${v}xx`;
    case "device":
      return deviceLabel(v);
    case "asn":
      return `AS${v}`;
    case "bot":
      return v === "true" ? "yes" : "no";
    case "blocked":
      return v === "none" ? "not refused" : refusedLabel(v);
    case "rule":
      return v === "none" ? "no rule" : ruleLabel(v);
    default:
      return v;
  }
}

/** Chip text of a condition: "Path starts with /api", "Country is not Germany or France". */
export function condText(c: Cond): { field: string; op: string; values: string } {
  const vals = c.values.map((v) => condValueLabel(c.field, v));
  return { field: fieldNames[c.field], op: opNames[c.op], values: c.op === "between" ? vals.join(" and ") : vals.join(" or ") };
}

export const rangeNames: Record<RangeKey, string> = { "1h": "1 hour", "24h": "24 hours", "7d": "7 days", "30d": "30 days", "90d": "90 days", custom: "Custom" };

const tenths = new Intl.NumberFormat("en-GB", { maximumFractionDigits: 1 });

/** Like formatMs, but with one decimal below 10 ms (local upstreams often answer in under a millisecond). */
export function fineMs(n: number): string {
  return n > 0 && n < 10 ? `${tenths.format(n)} ms` : formatMs(n);
}

/** 42_000 → "42 s", 300_000 → "5 min", 3_780_000 → "1 h 3 min": how long a long-lived connection stayed open. */
export function openFor(ms: number): string {
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s} s`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min`;
  return m % 60 === 0 ? `${Math.floor(m / 60)} h` : `${Math.floor(m / 60)} h ${m % 60} min`;
}

/**
 * A long-lived request (WebSocket upgrade or server-sent events) has no response time: its request_ms is how long the
 * connection stayed open. "WebSocket" or "server-sent events".
 */
export function longLivedKind(status: number): string {
  return status === 101 ? "WebSocket" : "server-sent events";
}

/** The time column of a request list: the response time, or "open 5 min" for a long-lived request. */
export function durationText(r: { request_ms: number; long_lived: boolean }): string {
  return r.long_lived ? `open ${openFor(r.request_ms)}` : fineMs(r.request_ms);
}
