// The answers to blocked addresses and limited requests (REST ResponseBody): form values, texts and checks, shared by
// Rules → Responses, the host form and the honeypot fields.
import type { components } from "../../api/schema";

export type ResponseBody = components["schemas"]["ResponseBody"];
export type ResponseSettings = components["schemas"]["ResponseSettingsOutputBody"];
export type ResponseKind = ResponseBody["kind"];

/** Form values of one answer. status is input text. */
export type ResponseValues = { kind: ResponseKind; status: string; body: "page" | "empty"; site_id: string };

export const BLOCKED_DEFAULT_STATUS = 403;
export const LIMITED_DEFAULT_STATUS = 429;

export const CLOUDFLARE_NOTE = "Cloudflare shows its own 520 error page for close; choose a page so visitors behind Cloudflare see yours.";

/** The form values of an answer; nothing (a host without its own) is inherit, or close for the instance setting. */
export function responseValues(r: ResponseBody | undefined, limited: boolean, inherit: boolean): ResponseValues {
  const def = limited ? LIMITED_DEFAULT_STATUS : BLOCKED_DEFAULT_STATUS;
  const kind: ResponseKind = r?.kind ?? (inherit ? "inherit" : limited ? "status" : "close");
  return { kind, status: String(r?.status || def), body: r?.body === "empty" ? "empty" : "page", site_id: r?.site_id ?? "" };
}

/** The REST body of the form values; undefined for inherit (a host field left out means inherit). */
export function responseBody(v: ResponseValues): ResponseBody | undefined {
  switch (v.kind) {
    case "inherit":
      return undefined;
    case "close":
      return { kind: "close" };
    case "status":
      return { kind: "status", status: Number(v.status), body: v.body };
    case "site":
      return { kind: "site", status: Number(v.status), site_id: v.site_id };
  }
}

/** The error of the status input ("" kinds without a status: none). */
export function statusError(v: ResponseValues, limited: boolean): string | undefined {
  if (v.kind !== "status" && v.kind !== "site") return undefined;
  const n = Number(v.status);
  if (limited) return n === 429 || n === 503 ? undefined : "Choose 429 or 503.";
  if (!/^\d+$/.test(v.status.trim()) || n < 400 || n > 599 || n === 444 || n === 499) return "Enter a status from 400 to 599 (not 444 or 499).";
  return undefined;
}

/** "Close the connection (444)", "403 with npme's page", "403, empty", "site shop with 451". */
export function responseText(r: ResponseBody | undefined, siteName?: string): string {
  if (!r) return "–";
  switch (r.kind) {
    case "inherit":
      return "Inherit";
    case "close":
      return "Close the connection (444)";
    case "status":
      return r.body === "empty" ? `${r.status}, empty body` : `${r.status} with npme's page`;
    case "site": {
      const name = siteName || r.site_name;
      return `${name ? `site ${name}` : "a site"} with ${r.status}`;
    }
  }
}

/** A copy that names its site only by name ("Apply to all instances": site IDs differ between instances). */
export function byName(r: ResponseBody): ResponseBody {
  if (r.kind !== "site") return { kind: r.kind, status: r.status, body: r.body };
  return { kind: "site", status: r.status, site_name: r.site_name };
}

/** The settings rows of the fleet overview: source, blocked and limited (the answers in use). */
export function inUseText(s: ResponseSettings, limited: boolean): string {
  const r = limited ? s.in_use.limited : s.in_use.blocked;
  const fallback = limited ? s.limited_fallback : s.blocked_fallback;
  const chosen = limited ? (s.source === "fleet" ? s.fleet?.limited : s.limited) : s.source === "fleet" ? s.fleet?.blocked : s.blocked;
  if (fallback && chosen) return `${responseText(r)} (site ${chosen.site_name || "?"} missing here)`;
  return responseText(r);
}
