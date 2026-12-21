// Names of the blocking checks, rules and block reasons, shared by the analytics badges and the Threats page.

/** The check that refused a request (analytics row field blocked). */
export const refusedNames: Record<string, string> = {
  scanner: "blocked IP",
  crowdsec: "CrowdSec",
  ua: "blocked user agent",
  rate: "request rate",
  conn: "connection limit",
  appsec: "AppSec",
  captcha: "captcha",
  deny: "access rule",
  misdirected: "unknown domain",
  honeypot: "honeypot",
};

/** What the check of a refused request means (tooltip). */
export const refusedHelp: Record<string, string> = {
  scanner: "The address is blocked (scanner blocker or a fleet block); nginx closed the connection.",
  crowdsec: "A CrowdSec decision blocks the address; nginx closed the connection.",
  ua: "The user agent is on the blocked list (Rules → Blocked user agents).",
  rate: "The address sent more requests than the host's rate limit allows (429).",
  conn: "The address or upstream had too many open connections.",
  appsec: "The CrowdSec AppSec component refused the request (403).",
  captcha: "CrowdSec asks this address to solve a captcha first.",
  deny: "The host's network or access list refused the request (403).",
  misdirected: "No host serves this domain (default server or 421).",
  honeypot: "The request went to a honeypot host.",
};

/** The block classes of the Threats page in chart order (analytics.BlockedValues without none). */
export const REJECTION_CLASSES = ["scanner", "crowdsec", "ua", "rate", "conn", "appsec", "captcha", "deny", "misdirected", "honeypot"];

/** Series names of the rejections over time (Threats page). */
export const rejectionNames: Record<string, string> = {
  scanner: "Scanner block",
  crowdsec: "CrowdSec ban",
  ua: "User-agent block",
  rate: "Rate limit",
  conn: "Upstream full",
  honeypot: "Honeypot",
  appsec: "AppSec block",
  captcha: "Captcha shown",
  deny: "Network / access-list deny",
  misdirected: "Misdirected / unknown host",
};

export function rejectionLabel(cls: string): string {
  return rejectionNames[cls] ?? cls;
}

/** Classes the block checks refuse: closed without an answer (status 444) or answered with the block response (Rules → Responses). */
export const CLOSED_CLASSES = ["scanner", "crowdsec", "ua"];

/** Tooltip of a block class on the Threats page. */
export function rejectionHelp(cls: string): string {
  const h = refusedHelp[cls] ?? "";
  return CLOSED_CLASSES.includes(cls) ? `${h} Logged as status 444, or with the status of the chosen block response.` : h;
}

/** The rules a request can hit (filter rule:is:<rule>); the others (many_404s, host_sweep, rate_limit) come from blocks. */
export const REQUEST_RULES = ["attack_paths", "default_server", "no_user_agent", "user_agents", "honeypot"];

/** "Refused: <reason>" text of a row's blocked value. */
export function refusedLabel(blocked: string): string {
  return refusedNames[blocked] ?? blocked;
}

/** Names of the blocking rules (rule IDs of the API). */
export const ruleNames: Record<string, string> = {
  attack_paths: "Attack paths",
  many_404s: "Many 404s",
  host_sweep: "Host sweep",
  default_server: "Default server",
  no_user_agent: "No user agent",
  user_agents: "Blocked user agents",
  honeypot: "Honeypot",
  request_rate: "Request rate",
  rate_limit: "Rate limit",
};

export function ruleLabel(id: string): string {
  return ruleNames[id] ?? id;
}

/** Where an address block comes from (check-ip-blocks sources). */
export const sourceNames: Record<string, string> = { scanner: "Scanner", fleet: "Fleet", crowdsec: "CrowdSec" };

/** A block reason (scanner_blocks.reason, CrowdSec origin) as text: manual, auto, rule:<id>, honeypot:<domain>, fleet:<…>. */
export function blockReasonLabel(reason: string): string {
  if (reason === "" || reason === "manual") return reason === "" ? "" : "Manual";
  if (reason === "auto") return "Automatic";
  if (reason.startsWith("rule:")) return `Rule: ${ruleLabel(reason.slice(5))}`;
  if (reason.startsWith("honeypot:")) return `Honeypot: ${reason.slice(9)}`;
  if (reason.startsWith("fleet:")) {
    const rest = reason.slice(6);
    if (rest === "manual") return "Fleet: manual";
    // Same form as Rules and Blocked IPs (rules/model.ts reasonLabel): the source already says Fleet.
    if (rest.startsWith("honeypot:")) return `Honeypot: ${rest.slice(9)}`;
    return `Fleet: ${ruleLabel(rest)}`;
  }
  return reason;
}
