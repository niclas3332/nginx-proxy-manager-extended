// Tabs of the Rules page: which tab a URL hash opens and which tab holds a form field.
import { formatNumber } from "../../lib/format";
import type { RulesView } from "./api";
import { ruleTitle, type RuleId } from "./model";

export type RulesTab = "blocking" | "user_agents" | "dos" | "honeypot" | "responses" | "appsec" | "instances" | "sharing";

export const rulesTabNames: Record<RulesTab, string> = {
  blocking: "Blocking rules",
  user_agents: "User agents",
  dos: "DoS limits",
  honeypot: "Honeypot",
  responses: "Responses",
  appsec: "AppSec",
  instances: "Instances",
  sharing: "Sharing",
};

/** Tabs that are part of the rules form (one Save for all of them). */
export const FORM_TABS: RulesTab[] = ["blocking", "user_agents", "dos", "honeypot"];

/** Tabs that exist only under All on a controller. */
export const FLEET_TABS: RulesTab[] = ["instances", "sharing"];

/** The tab of each rule (rule IDs are also accepted as hashes: /rules#host_sweep opens Blocking rules). */
export const ruleTab: Record<RuleId, RulesTab> = {
  attack_paths: "blocking",
  many_404s: "blocking",
  host_sweep: "blocking",
  default_server: "blocking",
  no_user_agent: "blocking",
  user_agents: "user_agents",
  honeypot: "honeypot",
  request_rate: "dos",
  rate_limit: "dos",
};

/** The tab a URL hash opens (with or without #); fleet false hides the fleet tabs. Unknown = Blocking rules. */
export function tabOfHash(hash: string, fleet: boolean): RulesTab {
  const h = hash.replace(/^#/, "");
  if (Object.hasOwn(rulesTabNames, h)) {
    const t = h as RulesTab;
    return !fleet && FLEET_TABS.includes(t) ? "blocking" : t;
  }
  if (Object.hasOwn(ruleTab, h)) return ruleTab[h as RuleId];
  return "blocking";
}

/** The form tab of a form field name (Values of the rules form); unknown fields belong to Blocking rules. */
export function tabOfField(name: string): RulesTab {
  if (name.startsWith("ua_")) return "user_agents";
  if (name.startsWith("rr_") || name.startsWith("tot_") || name.startsWith("rl_")) return "dos";
  if (name === "hp_on") return "honeypot";
  return "blocking";
}

/** The first form tab (in tab order) that holds one of the fields, or null. */
export function firstErrorTab(fields: string[]): RulesTab | null {
  const tabs = new Set(fields.map(tabOfField));
  return FORM_TABS.find((t) => tabs.has(t)) ?? null;
}

/** Whether a rule is in force on an instance: on in its rules and not turned off there. */
function inForce(v: RulesView, id: string): boolean | undefined {
  const r = (v.rules ?? []).find((x) => x.id === id);
  return r ? r.enabled && !r.off_here : undefined;
}

/**
 * The fleet scope of one rule under All: on everywhere, off everywhere, or on some instances (with the names of the
 * instances where it differs from the majority).
 */
export type RuleScope = { state: "on" | "off" | "mixed"; on: string[]; off: string[]; total: number };

export function ruleScope(views: (RulesView & { _instanceName: string })[], id: string): RuleScope {
  const on: string[] = [];
  const off: string[] = [];
  for (const v of views) {
    const f = inForce(v, id);
    if (f === undefined) continue;
    (f ? on : off).push(v._instanceName);
  }
  const total = on.length + off.length;
  return { state: off.length === 0 ? "on" : on.length === 0 ? "off" : "mixed", on, off, total };
}

/** Text of a rule scope badge: "On · all 4 instances", "Off · all instances", "On on 3 of 4 instances". */
export function scopeText(s: RuleScope): string {
  const all = s.total > 2 ? `all ${formatNumber(s.total)} instances` : "both instances";
  if (s.state === "on") return `On · ${all}`;
  if (s.state === "off") return `Off · ${all}`;
  return `On on ${formatNumber(s.on.length)} of ${formatNumber(s.total)} instances`;
}

/** Tooltip of a mixed scope: where the rule is off. */
export function scopeHelp(s: RuleScope, id: string): string {
  if (s.state !== "mixed") return `${ruleTitle(id)} is ${s.state} on every instance.`;
  return `${ruleTitle(id)} is off on ${s.off.join(", ")}.`;
}
