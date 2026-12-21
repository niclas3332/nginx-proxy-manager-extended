import type { components } from "../../api/schema";
import { formatDateTime, formatRelative } from "../../lib/format";
import type { InstanceRef } from "../fleet/context";
import { instanceSetText } from "../fleet/notes";

export type Monitor = components["schemas"]["UptimeMonitorBody"];
export type MonitorInput = components["schemas"]["UptimeMonitorInputBody"];
export type MonitorType = Monitor["type"];
export type UptimeState = "pending" | "up" | "down" | "unknown" | "paused";

export const monitorTypes: MonitorType[] = ["http", "tcp", "ping", "cert", "passive", "traffic"];

export type CheckFromMode = "local" | "selected" | "all";
export type DownRule = Monitor["down_rule"];
export type MonitorLocation = components["schemas"]["UptimeLocationBody"];

/** Types that can check from other instances of the fleet (never passive, traffic or default checks). */
export function canCheckFrom(t: MonitorType): boolean {
  return t === "http" || t === "tcp" || t === "ping" || t === "cert";
}

/** At most 20 instances plus this one (local). */
export const maxLocations = 21;

/**
 * One request header row of an HTTP monitor. For a stored secret header `value` is empty and `stored` is true: an
 * empty value keeps the stored one.
 */
export type HeaderRow = { name: string; value: string; secret: boolean; stored: boolean };

export type MonitorFormValues = {
  name: string;
  type: MonitorType;
  /** "" = not bound to a host. */
  hostId: string;
  interval: number;
  timeout: number;
  threshold: number;
  severity: "warning" | "critical";
  enabled: boolean;
  http: {
    url: string;
    method: "GET" | "HEAD";
    expectedStatus: string;
    keyword: string;
    keywordMode: "present" | "absent";
    hostHeader: string;
    maxResponseMs: number;
    followRedirects: boolean;
    verifyTls: boolean;
    headers: HeaderRow[];
    basicUser: string;
    /** "" keeps a stored password (basicStored). */
    basicPassword: string;
    basicStored: boolean;
  };
  /** port null = not entered yet. */
  tcp: { host: string; port: number | null };
  ping: { host: string };
  cert: { host: string; port: number; serverName: string; days: number; verify: boolean };
  passive: { errorRatePercent: number; minRequests: number; windowMinutes: number };
  traffic: { minPercent: number; minBaseline: number };
  /** Where the checks run; instances (with selected) are instance IDs, local = this instance (the controller). */
  checkFrom: { mode: CheckFromMode; instances: string[] };
  downRule: DownRule;
};

/** Interval, timeout and failure threshold the server uses for a type when they are left out (Ruling 3). */
export function typeDefaults(t: MonitorType): { interval: number; timeout: number; threshold: number } {
  if (t === "cert") return { interval: 21600, timeout: 15, threshold: 3 };
  if (t === "passive") return { interval: 60, timeout: 10, threshold: 2 };
  if (t === "traffic") return { interval: 300, timeout: 10, threshold: 1 };
  return { interval: 60, timeout: 10, threshold: 3 };
}

/** Header names the server refuses (npme sets them). */
const reservedHeaders = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "upgrade",
  "te",
  "trailer",
  "keep-alive",
  "proxy-connection",
  "proxy-authorization",
]);

/** Error text for the header rows, or null when valid (same rules as the server). */
export function headersError(rows: HeaderRow[], basicUser: string): string | null {
  if (rows.length > 20) return "Use at most 20 headers.";
  const seen = new Set<string>();
  for (const r of rows) {
    const name = r.name.trim();
    if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,100}$/.test(name)) return `"${name}" is not a header name.`;
    const key = name.toLowerCase();
    if (reservedHeaders.has(key)) return `${name} is set by npme.`;
    if (key === "authorization" && basicUser.trim() !== "") return "Authorization cannot be set together with basic auth.";
    if (seen.has(key)) return `${name} is listed twice.`;
    seen.add(key);
    if (r.secret && !r.stored && r.value === "") return `Enter the value of ${name}.`;
  }
  return null;
}

/** Values of a new monitor: the server defaults, with the booleans that default to true shown as on. */
export function defaultValues(t: MonitorType = "http"): MonitorFormValues {
  const d = typeDefaults(t);
  return {
    name: "",
    type: t,
    hostId: "",
    interval: d.interval,
    timeout: d.timeout,
    threshold: d.threshold,
    severity: "warning",
    enabled: true,
    http: {
      url: "",
      method: "GET",
      expectedStatus: "200-399",
      keyword: "",
      keywordMode: "present",
      hostHeader: "",
      maxResponseMs: 0,
      followRedirects: true,
      verifyTls: true,
      headers: [],
      basicUser: "",
      basicPassword: "",
      basicStored: false,
    },
    tcp: { host: "", port: null },
    ping: { host: "" },
    cert: { host: "", port: 443, serverName: "", days: 14, verify: true },
    passive: { errorRatePercent: 50, minRequests: 10, windowMinutes: 5 },
    traffic: { minPercent: 20, minBaseline: 100 },
    checkFrom: { mode: "local", instances: [] },
    downRule: "all",
  };
}

/** Form values of a stored monitor; the blocks of other types keep their defaults. */
export function toForm(m: Monitor): MonitorFormValues {
  const v = defaultValues(m.type);
  v.name = m.name;
  v.hostId = m.host_id;
  v.interval = m.interval_seconds;
  v.timeout = m.timeout_seconds;
  v.threshold = m.failure_threshold;
  v.severity = m.severity;
  v.enabled = m.enabled;
  if (m.http) {
    v.http = {
      url: m.http.url,
      method: m.http.method === "HEAD" ? "HEAD" : "GET",
      expectedStatus: m.http.expected_status,
      keyword: m.http.keyword,
      keywordMode: m.http.keyword_mode === "absent" ? "absent" : "present",
      hostHeader: m.http.host_header,
      maxResponseMs: m.http.max_response_ms,
      followRedirects: m.http.follow_redirects,
      verifyTls: m.http.verify_tls,
      headers: (m.http.headers ?? []).map((h) => ({ name: h.name, value: h.value ?? "", secret: h.secret, stored: h.secret })),
      basicUser: m.http.basic_auth_user,
      basicPassword: "",
      basicStored: m.http.basic_auth_password_set,
    };
  }
  if (m.tcp) v.tcp = { host: m.tcp.host, port: m.tcp.port };
  if (m.ping) v.ping = { host: m.ping.host };
  if (m.cert) v.cert = { host: m.cert.host, port: m.cert.port, serverName: m.cert.server_name, days: m.cert.days, verify: m.cert.verify };
  if (m.passive) {
    v.passive = { errorRatePercent: m.passive.error_rate_percent, minRequests: m.passive.min_requests, windowMinutes: m.passive.window_minutes };
  }
  if (m.traffic) v.traffic = { minPercent: m.traffic.min_percent ?? 20, minBaseline: m.traffic.min_baseline ?? 100 };
  v.checkFrom = { mode: m.check_from?.mode ?? "local", instances: m.check_from?.instances ?? [] };
  v.downRule = m.down_rule ?? "all";
  return v;
}

/** check_from and down_rule of the body: only for types that can check from other instances and not this instance only. */
function locationsInput(v: MonitorFormValues): Pick<MonitorInput, "check_from" | "down_rule"> {
  if (!canCheckFrom(v.type) || v.checkFrom.mode === "local") return {};
  const { mode, instances } = v.checkFrom;
  return { check_from: mode === "selected" ? { mode, instances } : { mode }, down_rule: v.downRule };
}

/**
 * Request body: only the block of the selected type. Managed monitors keep their derived fields (name, host, type,
 * URL, Host header, TLS and redirect options, TCP target) as loaded: the form shows them read-only.
 */
export function monitorInput(v: MonitorFormValues): MonitorInput {
  const base: MonitorInput = {
    name: v.name.trim(),
    type: v.type,
    host_id: v.hostId,
    interval_seconds: v.type === "passive" ? 60 : v.type === "traffic" ? 300 : v.interval,
    timeout_seconds: v.timeout,
    failure_threshold: v.threshold,
    severity: v.severity,
    enabled: v.enabled,
    ...locationsInput(v),
  };
  switch (v.type) {
    case "http": {
      const h = v.http;
      const keyword = h.method === "HEAD" ? "" : h.keyword;
      return {
        ...base,
        http: {
          url: h.url.trim(),
          method: h.method,
          expected_status: h.expectedStatus.trim(),
          keyword,
          keyword_mode: keyword ? h.keywordMode : "",
          host_header: h.hostHeader.trim(),
          max_response_ms: h.maxResponseMs,
          follow_redirects: h.followRedirects,
          verify_tls: h.verifyTls,
          headers: h.headers.map((r) => {
            const row: { name: string; secret: boolean; value?: string } = { name: r.name.trim(), secret: r.secret };
            // an empty value of a stored secret header keeps the stored value
            if (!(r.secret && r.stored && r.value === "")) row.value = r.value;
            return row;
          }),
          basic_auth_user: h.basicUser.trim(),
          // an empty password field keeps the stored password
          ...(h.basicUser.trim() !== "" && !(h.basicStored && h.basicPassword === "") ? { basic_auth_password: h.basicPassword } : {}),
        },
      };
    }
    case "tcp":
      return { ...base, tcp: { host: v.tcp.host.trim(), port: v.tcp.port ?? 0 } };
    case "ping":
      return { ...base, ping: { host: v.ping.host.trim() } };
    case "cert": {
      const c = v.cert;
      return { ...base, cert: { host: c.host.trim(), port: c.port, server_name: c.serverName.trim(), days: c.days, verify: c.verify } };
    }
    case "passive": {
      const p = v.passive;
      return { ...base, passive: { error_rate_percent: p.errorRatePercent, min_requests: p.minRequests, window_minutes: p.windowMinutes } };
    }
    case "traffic":
      return { ...base, traffic: { min_percent: v.traffic.minPercent, min_baseline: v.traffic.minBaseline } };
  }
}

/** One status code: 1 to 3 digits, 100 to 599 (same rule as the server). */
function statusCodeError(t: string): string | null {
  const s = t.trim();
  if (s === "" || s.length > 3 || !/^\d+$/.test(s)) return `"${s}" is not a status code.`;
  const n = Number(s);
  if (n < 100 || n > 599) return "Status codes are 100 to 599.";
  return null;
}

/** Error text for an expected-status list like "200-399,418", or null when valid (same rules as the server). */
export function expectedStatusError(s: string): string | null {
  // Empty means the default 200-399.
  if (s.trim() === "") return null;
  const parts = s.split(",");
  if (parts.length > 10) return "Use at most 10 parts.";
  for (const p of parts) {
    const dash = p.indexOf("-");
    const lo = dash < 0 ? p : p.slice(0, dash);
    const err = statusCodeError(lo);
    if (err) return err;
    if (dash >= 0) {
      const hi = p.slice(dash + 1);
      const herr = statusCodeError(hi);
      if (herr) return herr;
      if (Number(hi) < Number(lo)) return `The range ${lo.trim()}-${hi.trim()} is backwards.`;
    }
  }
  return null;
}

/** Paused by a user or by its disabled host. */
export function isPaused(m: Monitor): boolean {
  return m.state === "paused" || m.paused_reason !== "";
}

const severity: Record<UptimeState, number> = { down: 4, unknown: 3, pending: 2, up: 1, paused: 0 };

/** Worst state of a host's monitors: down > unknown > pending > up; paused only when all are paused; null for none. */
export function worstState(states: UptimeState[]): UptimeState | null {
  let worst: UptimeState | null = null;
  for (const s of states) {
    if (worst === null || severity[s] > severity[worst]) worst = s;
  }
  return worst;
}

/**
 * "99.95 %", "100 %", "—" for null. Two decimals, trailing zeros dropped. Rounded down like the status page, so
 * a monitor with any down time never shows 100 %.
 */
export function formatUptime(p: number | null | undefined): string {
  if (p === null || p === undefined || Number.isNaN(p)) return "—";
  const v = Math.floor(p * 100 + 1e-9) / 100;
  return `${v.toFixed(2).replace(/\.?0+$/, "")} %`;
}

export const typeLabels: Record<MonitorType, string> = {
  http: "HTTP",
  tcp: "TCP port",
  ping: "Ping",
  cert: "Certificate",
  passive: "Traffic",
  traffic: "Traffic drop",
};

/** Short target text of a monitor for lists ("https://…", "192.0.2.10:5432", "errors of the host's traffic"). */
export function targetOf(m: Monitor): string {
  if (m.http) return m.http.url;
  if (m.tcp) return `${m.tcp.host.includes(":") ? `[${m.tcp.host}]` : m.tcp.host}:${m.tcp.port}`;
  if (m.ping) return m.ping.host;
  if (m.cert) return `${m.cert.host.includes(":") ? `[${m.cert.host}]` : m.cert.host}:${m.cert.port}`;
  if (m.traffic) return "Requests of the host against the previous 7 days";
  return "Upstream errors of the host's traffic";
}

/** The docker run option that allows unprivileged ping sockets. */
export const icmpSysctl = '--sysctl net.ipv4.ping_group_range="0 2147483647"';

/** Ruling 9: shown when ping monitors cannot run (settings icmp_available false). */
export const icmpNote = `Ping is not available in this container: start it with ${icmpSysctl}`;

/**
 * The ICMP note under All on a controller: names every instance with ping monitors that cannot ping ("all instances"
 * when they are every instance of the selection, total).
 */
export function icmpNoteFor(names: string[], total = 0): string {
  if (names.length === 1) return `Ping is not available on ${names[0]}: start its container with ${icmpSysctl}`;
  return `Ping is not available on ${instanceSetText(names, total)}: start their containers with ${icmpSysctl}`;
}

/** 45 → "45 s", 3720 → "1 h 2 min", 190000 → "2 d 4 h". */
export function formatDuration(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60);
  if (h < 24) return m % 60 ? `${h} h ${m % 60} min` : `${h} h`;
  const d = Math.floor(h / 24);
  return h % 24 ? `${d} d ${h % 24} h` : `${d} d`;
}

/** Down rule choices of a monitor that checks from several locations. */
export const downRules: { value: DownRule; title: string; description: string }[] = [
  { value: "all", title: "All locations fail", description: "Down only when every location fails." },
  { value: "majority", title: "Most locations fail", description: "Down when more than half of the locations fail." },
  { value: "any", title: "Any location fails", description: "Down as soon as one location fails." },
];

/** One sentence for a down rule, for the Locations card. */
export function downRuleText(r: DownRule): string {
  return downRules.find((d) => d.value === r)?.description ?? downRules[0].description;
}

/** "3 locations", "1 location". */
export function locationCount(n: number): string {
  return n === 1 ? "1 location" : `${n} locations`;
}

/**
 * Why an instance does not run a check (the server's skip texts, internal/fleet/probes.go) in short plain words; other
 * errors (timeout, HTTP 503, …) stay as they are.
 */
const locationReasons: Record<string, string> = {
  "The controller's rights on this instance do not include uptime:write.":
    "Not checked here: the controller's rights on this instance do not include uptime:write.",
  "This instance runs an npme version that does not check for other instances.":
    "Not checked here: this instance runs an older npme version.",
  "The controller's rights on this instance could not be read; trying again at the next sync.":
    "Not checked yet: the controller could not read its rights on this instance and tries again at the next sync.",
  "This instance has not taken the check yet.": "Not checked yet: the instance has not taken the check.",
};

/** The error text of a location; an unknown location without one gets the reason in words. */
export function locationError(l: Pick<MonitorLocation, "state" | "last_error">): string {
  if (l.last_error) return locationReasons[l.last_error] ?? l.last_error;
  if (l.state === "unknown") return "No recent result: the instance is offline, runs another version or has not reported yet.";
  return "";
}

/**
 * The instance value of a status page entry: relative to the page's instance (refs as on the controller: null = the
 * controller). A monitor of the page's own instance is a local entry (undefined); the controller's monitor on a page of
 * another instance is "controller"; any other instance is its ID.
 */
export function entryInstance(page: InstanceRef, monitor: InstanceRef): string | undefined {
  if (page === monitor) return undefined;
  return monitor === null ? "controller" : monitor;
}

/** The reverse of entryInstance: the controller's ref of the instance that holds an entry's monitor. */
export function entryMonitorInstance(page: InstanceRef, instance: string | undefined): InstanceRef {
  if (!instance) return page;
  return instance === "controller" ? null : instance;
}

const clockFmt = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" });

/** "12:03" on the same local day as now, else "16 Dec 2026, 12:03". */
function clock(iso: string, now: number): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "–";
  return d.toDateString() === new Date(now).toDateString() ? clockFmt.format(d) : formatDateTime(d.getTime());
}

/**
 * State of a remote status page entry in plain words: the fleet controller's last problem with it (error codes of
 * internal/fleet/statusfeed.go) and how old its data is. problem false = fed fine (or not fed yet).
 */
export function remoteEntryNote(
  e: { error?: string; fetched_at?: string },
  instanceName: string,
  now: number = Date.now(),
): { text: string; problem: boolean } {
  const name = instanceName || "the instance";
  const from = e.fetched_at ? `data from ${clock(e.fetched_at, now)}` : "";
  let text: string;
  switch (e.error ?? "") {
    case "":
      return e.fetched_at
        ? { text: `Data from ${formatRelative(e.fetched_at, now)}`, problem: false }
        : { text: "Waiting for the fleet controller to fetch its data", problem: false };
    case "instance_offline":
      return { text: `Instance offline: ${from || "no data yet"}`, problem: true };
    case "instance_outdated":
      text = `${name} runs an older npme version that cannot send status data`;
      break;
    case "instance_not_found":
      text = `${name} is not an instance of the fleet`;
      break;
    case "missing_scope":
      text = `The controller's rights on ${name} do not include uptime:read`;
      break;
    case "monitor_not_found":
      text = `Monitor not found on ${name}`;
      break;
    case "ambiguous_name":
      text = "Several instances or monitors have this name: rename one, or pick the monitor again";
      break;
    case "same_instance":
      text = "This monitor is on the page's own instance: remove it and add it again from that instance's list";
      break;
    case "snapshot_failed":
      text = `${name} could not send the monitor's data`;
      break;
    default:
      text = `The controller could not fetch this monitor (${e.error})`;
  }
  return { text: from ? `${text} · ${from}` : text, problem: true };
}
