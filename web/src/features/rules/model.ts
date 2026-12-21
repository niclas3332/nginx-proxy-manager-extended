// Pure helpers of the Rules page, the Blocked IPs page and the host form's DoS limits.
import { formatNumber } from "../../lib/format";
import type { Cond } from "../analytics/conds";

/** Rule IDs of the API (get-scanner-rules, overrides, block reasons rule:<id>). */
export type RuleId =
  | "attack_paths"
  | "many_404s"
  | "host_sweep"
  | "default_server"
  | "no_user_agent"
  | "user_agents"
  | "honeypot"
  | "request_rate"
  | "rate_limit";

/** Names of the rules (card titles, reason labels). honeypot is the rule of the honeypot hosts. */
export const ruleTitles: Record<string, string> = {
  attack_paths: "Attack paths",
  many_404s: "Many 404s",
  host_sweep: "Host sweep",
  default_server: "Default server",
  no_user_agent: "No user agent",
  user_agents: "Blocked user agents",
  honeypot: "Honeypot hosts",
  request_rate: "Request rate per address",
  rate_limit: "Ban on flooding",
};

export function ruleTitle(id: string): string {
  return ruleTitles[id] ?? id;
}

/** At most this many own user-agent patterns (scanner.MaxCustomUA). */
export const maxCustomUA = 100;

const uaPattern = /^[a-z0-9][a-z0-9 ._/+()-]{1,63}$/;

/** The stored form of a user-agent pattern: trimmed and lowercased (the server lowercases on save). */
export function normalizeUA(p: string): string {
  return p.trim().toLowerCase();
}

/**
 * Why a user-agent pattern is invalid, or null. The same rule as scanner.ValidateUAPattern: 2 to 64 characters of
 * a-z, 0-9, space and . _ / + ( ) -, starting with a letter or digit. Pass the normalized pattern.
 */
export function uaPatternError(p: string): string | null {
  if (uaPattern.test(p)) return null;
  return "Use 2 to 64 characters of a-z, 0-9, space and . _ / + ( ) -, starting with a letter or digit.";
}

/**
 * Whether an allow-list input is a host name (else an address or CIDR): an entry with a colon (IPv6) or only digits,
 * dots and an optional /prefix is an address.
 */
export function isHostnameEntry(v: string): boolean {
  const s = v.trim();
  if (s === "") return false;
  if (s.includes(":")) return false;
  return !/^[0-9.]+(\/\d{1,3})?$/.test(s);
}

/**
 * A block reason as text: manual, auto (blocks before the rules), rule:<id>, honeypot:<domain> and the fleet copies
 * fleet:manual, fleet:<id>, fleet:honeypot:<domain>.
 */
export function reasonLabel(reason: string): string {
  if (reason === "manual") return "Manual";
  if (reason === "auto") return "Automatic";
  if (reason.startsWith("rule:")) return `Rule: ${ruleTitle(reason.slice(5))}`;
  if (reason.startsWith("honeypot:")) return `Honeypot: ${reason.slice(9)}`;
  if (reason.startsWith("fleet:")) {
    const rest = reason.slice(6);
    if (rest.startsWith("honeypot:")) return `Honeypot: ${rest.slice(9)}`;
    if (rest === "manual") return "Fleet: manual";
    return `Fleet: ${ruleTitle(rest)}`;
  }
  return reason;
}

/** A CrowdSec scenario as text: npme's own scenarios (npme/honeypot → "npme honeypot"), others unchanged. */
export function scenarioLabel(s: string): string {
  return s.startsWith("npme/") ? `npme ${s.slice(5)}` : s;
}

const honeypotPrefixes = ["vpn", "admin", "git", "backup", "mail", "dev", "staging", "db", "portal", "remote"];

/**
 * A honeypot name under one of domains: "<prefix>-<6 random lowercase letters>.<domain>", for example
 * vpn-qhxkzt.example.com. null when there is no domain (the user picks a name). rand returns [0, 1).
 */
export function suggestHoneypotName(domains: string[], rand: () => number = Math.random): string | null {
  const list = [...new Set(domains.map((d) => d.trim().toLowerCase().replace(/^\*\./, "")).filter((d) => d.includes(".")))];
  if (list.length === 0) return null;
  const pick = <T>(a: T[]) => a[Math.min(a.length - 1, Math.floor(rand() * a.length))];
  let letters = "";
  for (let i = 0; i < 6; i++) letters += String.fromCharCode(97 + Math.min(25, Math.floor(rand() * 26)));
  return `${pick(honeypotPrefixes)}-${letters}.${pick(list)}`;
}

const plural = (n: number, one: string, many: string) => `${formatNumber(n)} ${n === 1 ? one : many}`;

/**
 * "N hits · M blocks in the last 24 h"; "since start" while the counters are younger than 24 hours (npme started less
 * than a day ago). since is the start of the counters (get-scanner-rules since).
 */
export function countText(hits: number, blocks: number, since: string, now: number = Date.now()): string {
  const p = countParts(hits, blocks, since, now);
  return `${p.hits} · ${p.blocks} ${p.when}`;
}

/** The parts of countText: "N hits", "M blocks" and "in the last 24 h" or "since start". */
export function countParts(hits: number, blocks: number, since: string, now: number = Date.now()): { hits: string; blocks: string; when: string } {
  const young = now - Date.parse(since) < 24 * 3600_000 - 60_000;
  return { hits: plural(hits, "hit", "hits"), blocks: plural(blocks, "block", "blocks"), when: young ? "since start" : "in the last 24 h" };
}

/**
 * The analytics condition of a rule's hits (the requests list of the rule): the request rules by rule, the request
 * rate by the requests nginx limited (429 and 503). null for the rules counted from blocks (many 404s, host sweep,
 * ban on flooding).
 */
export function ruleHitCond(id: RuleId): Cond | null {
  switch (id) {
    case "attack_paths":
    case "default_server":
    case "no_user_agent":
    case "user_agents":
    case "honeypot":
      return { field: "rule", op: "is", values: [id] };
    case "request_rate":
      return { field: "blocked", op: "is", values: ["rate", "conn"] };
    default:
      return null;
  }
}

/** The plain-English sentence of a rule; values are the rule's numbers (host sweep, many 404s). */
export function ruleSentence(id: RuleId, v: { hosts?: number; window?: number; notFound?: number; fleet?: boolean }): string {
  switch (id) {
    case "host_sweep":
      return `Blocks an address that requests ${v.hosts ?? 0} different domains within ${v.window ?? 0} minutes.${v.fleet ? " Counted across all instances." : ""}`;
    case "default_server":
      return "A request for an unknown domain or a bare IP address counts as a scanner hit.";
    case "no_user_agent":
      return "A request without a User-Agent header counts as a scanner hit.";
    case "user_agents":
      return "Refuses requests from known scanner tools before they reach your app; each one counts as a scanner hit.";
    case "honeypot":
      return "Any request to a honeypot domain bans the address at once on all instances. Requests from addresses that are never blocked are only logged.";
    case "attack_paths":
      return "Requests for well-known attack paths that answer 401, 403 or 404 count as scanner hits.";
    case "many_404s":
      return `An address with ${v.notFound ?? 0} 404 answers in the window is blocked.`;
    case "request_rate":
      return "";
    case "rate_limit":
      return "";
  }
}

export function requestRateText(rate: number, burst: number): string {
  return `Each address may send ${formatNumber(rate)} requests per second per host, with bursts up to ${formatNumber(burst)}. More get 429 Too Many Requests. Addresses that are never blocked are never limited.`;
}

export function floodText(n: number): string {
  return `An address that gets ${formatNumber(n)} or more 429 answers within one minute is blocked like other rule hits.`;
}

/** The global DoS defaults a host inherits (get-scanner-rules settings.request_rate). */
export type RateDefaults = { enabled: boolean; rate: number; burst: number; upstream_concurrency: number; conn_per_address: number };

/** Text of the Inherit choice of one host limit: "Inherit (50 r/s, burst 1000)", "Inherit (20)", "Inherit (off)". */
export function inheritText(limit: "rate" | "upstream_concurrency" | "conn_per_address", d: RateDefaults | undefined): string {
  if (!d) return "Inherit";
  if (!d.enabled) return "Inherit (off)";
  if (limit === "rate") return `Inherit (${formatNumber(d.rate)} r/s, burst ${formatNumber(d.burst)})`;
  const n = limit === "upstream_concurrency" ? d.upstream_concurrency : d.conn_per_address;
  return n > 0 ? `Inherit (${formatNumber(n)})` : "Inherit (off)";
}

/** The badge of a request a DoS limit refused (analytics field blocked rate/conn), else null. */
export function limitBadge(blocked: string): string | null {
  if (blocked === "rate") return "Rate limited";
  if (blocked === "conn") return "Upstream full";
  return null;
}
