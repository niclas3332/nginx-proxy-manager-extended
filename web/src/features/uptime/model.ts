import type { components } from "../../api/schema";

export type Monitor = components["schemas"]["UptimeMonitorBody"];
export type MonitorInput = components["schemas"]["UptimeMonitorInputBody"];
export type MonitorType = Monitor["type"];
export type UptimeState = "pending" | "up" | "down" | "unknown" | "paused";

export const monitorTypes: MonitorType[] = ["http", "tcp", "ping", "cert", "passive"];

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
  };
  /** port null = not entered yet. */
  tcp: { host: string; port: number | null };
  ping: { host: string };
  cert: { host: string; port: number; serverName: string; days: number; verify: boolean };
  passive: { errorRatePercent: number; minRequests: number; windowMinutes: number };
};

/** Interval, timeout and failure threshold the server uses for a type when they are left out (Ruling 3). */
export function typeDefaults(t: MonitorType): { interval: number; timeout: number; threshold: number } {
  if (t === "cert") return { interval: 21600, timeout: 15, threshold: 3 };
  if (t === "passive") return { interval: 60, timeout: 10, threshold: 2 };
  return { interval: 60, timeout: 10, threshold: 3 };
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
    },
    tcp: { host: "", port: null },
    ping: { host: "" },
    cert: { host: "", port: 443, serverName: "", days: 14, verify: true },
    passive: { errorRatePercent: 50, minRequests: 10, windowMinutes: 5 },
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
    };
  }
  if (m.tcp) v.tcp = { host: m.tcp.host, port: m.tcp.port };
  if (m.ping) v.ping = { host: m.ping.host };
  if (m.cert) v.cert = { host: m.cert.host, port: m.cert.port, serverName: m.cert.server_name, days: m.cert.days, verify: m.cert.verify };
  if (m.passive) {
    v.passive = { errorRatePercent: m.passive.error_rate_percent, minRequests: m.passive.min_requests, windowMinutes: m.passive.window_minutes };
  }
  return v;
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
    interval_seconds: v.type === "passive" ? 60 : v.interval,
    timeout_seconds: v.timeout,
    failure_threshold: v.threshold,
    severity: v.severity,
    enabled: v.enabled,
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
};

/** Short target text of a monitor for lists ("https://…", "192.0.2.10:5432", "errors of the host's traffic"). */
export function targetOf(m: Monitor): string {
  if (m.http) return m.http.url;
  if (m.tcp) return `${m.tcp.host.includes(":") ? `[${m.tcp.host}]` : m.tcp.host}:${m.tcp.port}`;
  if (m.ping) return m.ping.host;
  if (m.cert) return `${m.cert.host.includes(":") ? `[${m.cert.host}]` : m.cert.host}:${m.cert.port}`;
  return "Upstream errors of the host's traffic";
}

/** The docker run option that allows unprivileged ping sockets. */
export const icmpSysctl = '--sysctl net.ipv4.ping_group_range="0 2147483647"';

/** Ruling 9: shown when ping monitors cannot run (settings icmp_available false). */
export const icmpNote = `Ping is not available in this container: start it with ${icmpSysctl}`;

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
