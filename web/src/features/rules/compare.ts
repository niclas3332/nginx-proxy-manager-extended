// The rules of every instance side by side (Rules → Instances under All): one comparison field per setting, built
// from the settings each instance uses (its own rules, or the shared ones with its overrides applied).
import type { components } from "../../api/schema";
import { formatNumber } from "../../lib/format";
import type { SettingField } from "../fleet/settingsOverview";
import type { RulesView } from "./api";
import { ruleTitle } from "./model";

type InUse = components["schemas"]["ScannerSettingsBody"];
type RulesBody = components["schemas"]["ScannerRulesBody"];

const onOff = (on: boolean | undefined, detail?: string) => (on ? (detail ? `On: ${detail}` : "On") : "Off");
const n = formatNumber;

function uaText(s: InUse): string {
  const u = s.user_agents;
  if (!u) return "Off";
  const parts: string[] = [];
  const off = u.builtin_off?.length ?? 0;
  const ban = u.builtin_ban?.length ?? 0;
  const own = u.custom?.length ?? 0;
  if (off > 0) parts.push(`${n(off)} built-in off`);
  if (ban > 0) parts.push(`${n(ban)} built-in ban at once`);
  if (own > 0) parts.push(`${n(own)} own ${own === 1 ? "entry" : "entries"}`);
  return onOff(u.enabled, parts.join(", ") || "built-in list");
}

function rateText(s: InUse): string {
  const r = s.request_rate;
  if (!r) return "Off";
  const parts = [`${n(r.rate)} r/s, burst ${n(r.burst)}`];
  if (r.upstream_concurrency > 0) parts.push(`upstream ${n(r.upstream_concurrency)}`);
  if (r.conn_per_address > 0) parts.push(`${n(r.conn_per_address)} connections per address`);
  if (r.total.enabled) parts.push(`total ${n(r.total.rate)} r/s, burst ${n(r.total.burst)}`);
  return onOff(r.enabled, parts.join(", "));
}

/** The fields of the comparison; shared = copied by "Apply to all instances" (never_block_private and the source stay). */
export const rulesCompareFields: SettingField<RulesView>[] = [
  { label: "Rules in use", text: (v) => (v.source === "fleet" ? `Shared by ${v.controller || "the controller"}` : "Own rules") },
  { label: "Block scanners automatically", text: (v) => onOff(v.settings.enabled), shared: true },
  {
    label: "Thresholds",
    text: (v) => `${n(v.settings.threshold)} hits in ${n(v.settings.window_minutes)} min → block for ${n(v.settings.block_minutes)} min`,
    shared: true,
  },
  { label: "Longer blocks for repeat offenders", text: (v) => onOff(v.settings.escalate), shared: true },
  { label: "Block the whole IPv6 /64", text: (v) => onOff(v.settings.ipv6_prefix_block === "64"), shared: true },
  { label: "Never block private addresses", text: (v) => onOff(v.settings.never_block_private) },
  {
    label: ruleTitle("host_sweep"),
    text: (v) => onOff(v.settings.host_sweep?.enabled, v.settings.host_sweep && `${n(v.settings.host_sweep.hosts)} domains in ${n(v.settings.host_sweep.window_minutes)} min`),
    shared: true,
  },
  { label: ruleTitle("default_server"), text: (v) => onOff(v.settings.default_server?.enabled), shared: true },
  { label: ruleTitle("no_user_agent"), text: (v) => onOff(v.settings.no_user_agent?.enabled), shared: true },
  { label: ruleTitle("user_agents"), text: (v) => uaText(v.settings), shared: true },
  { label: ruleTitle("honeypot"), text: (v) => onOff(v.settings.honeypot?.enabled), shared: true },
  {
    label: ruleTitle("attack_paths"),
    text: (v) => {
      const own = v.settings.custom_patterns?.length ?? 0;
      const ownText = own > 0 ? `${n(own)} own ${own === 1 ? "path" : "paths"}` : "";
      if (v.settings.builtin_patterns) return `On: built-in paths${ownText ? ` + ${ownText}` : ""}`;
      return ownText ? `Built-in off, ${ownText}` : "Off";
    },
    shared: true,
  },
  { label: ruleTitle("many_404s"), text: (v) => onOff(v.settings.not_found_threshold > 0, `${n(v.settings.not_found_threshold)} answers 404`), shared: true },
  { label: ruleTitle("request_rate"), text: (v) => rateText(v.settings), shared: true },
  { label: ruleTitle("rate_limit"), text: (v) => onOff(v.settings.rate_limit?.enabled, v.settings.rate_limit && `${n(v.settings.rate_limit.threshold)} answers 429 per minute`), shared: true },
];

/** The rule defaults of the server, used when a stored rule object is missing. */
export const ruleDefaults: Pick<RulesBody, "host_sweep" | "default_server" | "no_user_agent" | "user_agents" | "honeypot" | "request_rate" | "rate_limit"> = {
  host_sweep: { enabled: true, hosts: 8, window_minutes: 10 },
  default_server: { enabled: true },
  no_user_agent: { enabled: false },
  user_agents: { enabled: true, builtin_off: [], builtin_ban: [], custom: [] },
  request_rate: { enabled: true, rate: 50, burst: 1000, upstream_concurrency: 0, conn_per_address: 0, total: { enabled: false, rate: 200, burst: 2000 } },
  honeypot: { enabled: true },
  rate_limit: { enabled: true, threshold: 500 },
};

/** The rule part of the settings in use (what "Apply to all instances" copies; never_block_private and the allow list stay). */
export function rulesOf(s: InUse): RulesBody {
  return {
    enabled: s.enabled,
    threshold: s.threshold,
    window_minutes: s.window_minutes,
    block_minutes: s.block_minutes,
    escalate: s.escalate,
    not_found_threshold: s.not_found_threshold,
    builtin_patterns: s.builtin_patterns,
    custom_patterns: s.custom_patterns ?? [],
    ipv6_prefix_block: s.ipv6_prefix_block === "64" ? "64" : "off",
    host_sweep: s.host_sweep ?? ruleDefaults.host_sweep,
    default_server: s.default_server ?? ruleDefaults.default_server,
    no_user_agent: s.no_user_agent ?? ruleDefaults.no_user_agent,
    user_agents: s.user_agents ?? ruleDefaults.user_agents,
    honeypot: s.honeypot ?? ruleDefaults.honeypot,
    request_rate: s.request_rate ?? ruleDefaults.request_rate,
    rate_limit: s.rate_limit ?? ruleDefaults.rate_limit,
  };
}
