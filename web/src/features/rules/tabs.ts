// Tabs of the Rules page: which tab a URL hash opens and which tab holds a form field.
import type { RuleId } from "./model";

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
