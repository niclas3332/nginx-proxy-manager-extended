// Filter conditions of the analytics queries: field:op:values, the wire form of internal/analytics/conds.go
// (ParseCond / Cond.String). The values of one condition are alternatives (OR); several conditions all apply (AND).

export type CondField =
  | "domain"
  | "path"
  | "ip"
  | "country"
  | "status"
  | "status_class"
  | "method"
  | "browser"
  | "os"
  | "device"
  | "referrer_domain"
  | "asn"
  | "user_agent"
  | "bot"
  | "blocked"
  | "rule";

export type CondOp = "is" | "not" | "contains" | "prefix" | "between";

export type Cond = { field: CondField; op: CondOp; values: string[] };

/** Every field of a condition, in the order of the API (analytics.CondFields). */
export const COND_FIELDS: CondField[] = ["domain", "path", "ip", "country", "status", "status_class", "method", "browser", "os", "device", "referrer_domain", "asn", "user_agent", "bot", "blocked", "rule"];

/**
 * Values of a blocked condition (analytics.BlockedValues): the check that refused a request; none = not refused. And
 * those of a rule condition (analytics.RuleValues): the per-request blocking rule a request hit; none = no rule hit.
 */
export const BLOCKED_VALUES = ["none", "scanner", "crowdsec", "ua", "rate", "conn", "appsec", "captcha", "deny", "misdirected", "honeypot"];
export const RULE_VALUES = ["none", "attack_paths", "default_server", "no_user_agent", "user_agents", "honeypot"];

/** Most conditions in one request, most values in one condition (analytics.MaxConds, MaxCondValues). */
export const MAX_CONDS = 20;
export const MAX_COND_VALUES = 20;

const textOps: CondOp[] = ["is", "not", "contains", "prefix"];
const numberOps: CondOp[] = ["is", "not", "between"];
const exactOps: CondOp[] = ["is", "not"];

/** The operators a field takes (analytics condOps). */
export function opsFor(field: CondField): CondOp[] {
  switch (field) {
    case "domain":
    case "path":
    case "referrer_domain":
    case "browser":
    case "os":
    case "method":
    case "user_agent":
      return textOps;
    case "status":
    case "asn":
      return numberOps;
    default:
      return exactOps;
  }
}

/** Longest value of a field in characters (analytics condMaxLen). */
export function condMaxLen(field: CondField): number {
  return field === "path" || field === "referrer_domain" || field === "user_agent" ? 2048 : 512;
}

/**
 * True when only single stored requests can apply c (the same rule as analytics Filter.NeedsRaw): every field except
 * domain, country, status_class, bot, blocked and rule. Such a condition needs a range inside the raw retention.
 */
export function rawOnlyCond(c: Cond): boolean {
  return !(c.field === "domain" || c.field === "country" || c.field === "status_class" || c.field === "bot" || c.field === "blocked" || c.field === "rule");
}

/** The wire form field:op:v1,v2; "\" becomes "\\" and "," becomes "\," inside a value. */
export function encodeCond(c: Cond): string {
  return `${c.field}:${c.op}:${c.values.map((v) => v.replace(/\\/g, "\\\\").replace(/,/g, "\\,")).join(",")}`;
}

/** Splits at "," that is not escaped; "\," and "\\" are unescaped, any other "\" stays (analytics splitCondValues). */
function splitValues(s: string): string[] {
  const out: string[] = [];
  let cur = "";
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === "\\" && i + 1 < s.length && (s[i + 1] === "," || s[i + 1] === "\\")) {
      cur += s[i + 1];
      i++;
    } else if (ch === ",") {
      out.push(cur);
      cur = "";
    } else {
      cur += ch;
    }
  }
  out.push(cur);
  return out;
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
export function validIP(v: string): boolean {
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

/** A single address (no range): what the block lookup takes. */
export function validAddress(v: string): boolean {
  return !v.includes("/") && validIP(v);
}

const deviceNames = ["desktop", "mobile", "tablet", "bot", "other"];

/** The value in the form the API stores (analytics Cond.normalize): upper/lower case, numbers without padding. */
export function normalizeValue(field: CondField, v: string): string {
  switch (field) {
    case "country":
    case "method":
      return v.toUpperCase();
    case "domain":
    case "referrer_domain":
    case "device":
    case "bot":
    case "blocked":
    case "rule":
      return v.toLowerCase();
    case "status":
    case "status_class":
    case "asn": {
      const t = v.trim();
      return /^\d{1,18}$/.test(t) ? String(Number(t)) : v;
    }
    case "ip": {
      const t = v.trim();
      return t.includes(":") ? t.toLowerCase() : t;
    }
    default:
      return v;
  }
}

/** Why a (normalized) value cannot go into a condition of field, or null when it can (analytics Cond.Validate). */
export function valueError(field: CondField, v: string): string | null {
  if (v === "") return "Enter a value.";
  if (v.includes("\u0000")) return "The value must not contain NUL characters.";
  if ([...v].length > condMaxLen(field)) return `At most ${condMaxLen(field)} characters.`;
  const num = (lo: number, hi: number) => (/^\d{1,18}$/.test(v) && Number(v) >= lo && Number(v) <= hi && String(Number(v)) === v ? null : `A number from ${lo} to ${hi}.`);
  switch (field) {
    case "country":
      return /^[A-Z]{2}$/.test(v) ? null : "A two-letter country code such as DE.";
    case "device":
      return deviceNames.includes(v) ? null : `One of ${deviceNames.join(", ")}.`;
    case "bot":
      return v === "true" || v === "false" ? null : "true or false.";
    case "blocked":
      return BLOCKED_VALUES.includes(v) ? null : `One of ${BLOCKED_VALUES.join(", ")}.`;
    case "rule":
      return RULE_VALUES.includes(v) ? null : `One of ${RULE_VALUES.join(", ")}.`;
    case "ip":
      return validIP(v) ? null : "An IP address or a CIDR range without host bits, such as 203.0.113.0/24.";
    case "status":
      return num(100, 599);
    case "status_class":
      return num(1, 5);
    case "asn":
      return num(1, 4_294_967_295);
    default:
      return null;
  }
}

/** True when c is a condition the API accepts. */
export function validCond(c: Cond): boolean {
  if (!COND_FIELDS.includes(c.field) || !opsFor(c.field).includes(c.op)) return false;
  if (c.values.length === 0 || c.values.length > MAX_COND_VALUES) return false;
  if (c.op === "between" && (c.values.length !== 2 || Number(c.values[0]) > Number(c.values[1]))) return false;
  return c.values.every((v) => valueError(c.field, v) === null);
}

/** The condition of a wire form (normalized), or null when it is not valid. */
export function decodeCond(s: string): Cond | null {
  const a = s.indexOf(":");
  if (a < 0) return null;
  const b = s.indexOf(":", a + 1);
  if (b < 0) return null;
  const field = s.slice(0, a) as CondField;
  const op = s.slice(a + 1, b) as CondOp;
  if (!COND_FIELDS.includes(field)) return null;
  const c: Cond = { field, op, values: splitValues(s.slice(b + 1)).map((v) => normalizeValue(field, v)) };
  return validCond(c) ? c : null;
}

/** Two conditions with the same field, operator and values. */
export function sameCond(a: Cond, b: Cond): boolean {
  return encodeCond(a) === encodeCond(b);
}

/** Name of a field in the builder and in chips. */
export const fieldNames: Record<CondField, string> = {
  domain: "Domain",
  path: "Path",
  ip: "IP address",
  country: "Country",
  status: "Status code",
  status_class: "Status class",
  method: "Method",
  browser: "Browser",
  os: "OS",
  device: "Device",
  referrer_domain: "Referrer",
  asn: "Network",
  user_agent: "User agent",
  bot: "Bot",
  blocked: "Refused by",
  rule: "Blocking rule",
};

/** Name of an operator in the builder and in chips. */
export const opNames: Record<CondOp, string> = { is: "is", not: "is not", contains: "contains", prefix: "starts with", between: "between" };

/** The get-analytics-values dimension of a field; undefined = no suggestions (fixed values or a number range). */
export const valueDimension: Partial<Record<CondField, string>> = {
  domain: "domains",
  path: "paths",
  ip: "ips",
  country: "countries",
  status: "status",
  method: "methods",
  browser: "browsers",
  os: "os",
  device: "devices",
  referrer_domain: "referrers",
  asn: "asns",
  user_agent: "user_agents",
};

/** Fixed values of a field (offered instead of suggestions). */
export const fixedValues: Partial<Record<CondField, string[]>> = {
  status_class: ["1", "2", "3", "4", "5"],
  device: deviceNames,
  blocked: BLOCKED_VALUES,
  rule: RULE_VALUES,
};
