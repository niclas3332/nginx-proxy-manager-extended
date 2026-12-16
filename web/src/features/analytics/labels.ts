import { formatMs } from "../../lib/format";
import { countryName } from "./isoNumeric";
import type { FilterKey, RangeKey } from "./state";

/** Name of the key "_" (domains and hosts): the nginx default server, which answers requests for domains no host has. */
export const DEFAULT_SERVER = "Default server (unknown domain)";

export function domainLabel(key: string): string {
  return key === "_" ? DEFAULT_SERVER : key;
}

const deviceNames: Record<string, string> = { desktop: "Desktop", mobile: "Mobile", tablet: "Tablet", bot: "Bot", other: "Other" };

export function deviceLabel(key: string): string {
  return deviceNames[key] ?? key;
}

/** Name of a filter in chips and tooltips. */
export const filterNames: Record<FilterKey, string> = {
  host: "Host",
  domain: "Domain",
  country: "Country",
  status_class: "Status",
  status: "Status code",
  path: "Path",
  referrer_domain: "Referrer",
  browser: "Browser",
  os: "OS",
  device: "Device",
  asn: "Network",
  ip: "IP",
};

/** Display value of a filter; hostName resolves host IDs. */
export function filterValueLabel(k: FilterKey, v: string, hostName?: (id: string) => string): string {
  switch (k) {
    case "host":
      return hostName ? hostName(v) : v;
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
    default:
      return v;
  }
}

export const rangeNames: Record<RangeKey, string> = { "1h": "1 hour", "24h": "24 hours", "7d": "7 days", "30d": "30 days", custom: "Custom" };

const tenths = new Intl.NumberFormat("en-GB", { maximumFractionDigits: 1 });

/** Like formatMs, but with one decimal below 10 ms (local upstreams often answer in under a millisecond). */
export function fineMs(n: number): string {
  return n > 0 && n < 10 ? `${tenths.format(n)} ms` : formatMs(n);
}
