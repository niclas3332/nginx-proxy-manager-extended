// The rule defaults of the server (a stored settings document without a rule object uses them).
import type { components } from "../../api/schema";

type RulesBody = components["schemas"]["ScannerRulesBody"];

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
