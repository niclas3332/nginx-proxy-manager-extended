import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { problemCode } from "../../lib/problem";
import { useLiveFleet, useLivePages } from "../fleet/lists";
import type { CSAnalytics, CSHistoryItem } from "./merge";

export type CrowdSecStatus = components["schemas"]["CrowdSecStatusBody"];
export type CrowdSecDecision = components["schemas"]["CrowdsecDecisionBody"];
export type CSRange = "24h" | "7d" | "30d";
export const RANGES: CSRange[] = ["24h", "7d", "30d"];

const pickOne = <T>(b: unknown): T[] => [b as T];

/** CrowdSec status of the selected instances (live). Used by the nav item and the page. */
export function useCrowdSecStates(enabled: boolean) {
  return useLiveFleet<CrowdSecStatus>(
    "get-crowdsec-status",
    {},
    pickOne<CrowdSecStatus>,
    {
      key: qk.crowdsecStatus,
      refetchInterval: 60_000,
      enabled,
    },
  );
}

export function useCrowdSecAnalytics(range: CSRange, enabled: boolean) {
  return useLiveFleet<CSAnalytics>(
    "get-crowdsec-analytics",
    { range },
    pickOne<CSAnalytics>,
    {
      key: qk.crowdsecAnalytics(range),
      refetchInterval: 60_000,
      enabled,
      keepPrevious: true,
      retry: (n, e) => problemCode(e) !== "analytics_unavailable" && n < 1,
    },
  );
}

export type HistoryFilter = {
  country: string;
  scenario: string;
  origin_class: string;
  type: string;
  q: string;
  active: boolean;
};

export function useCrowdSecHistory(f: HistoryFilter, enabled: boolean) {
  const query: Record<string, string> = { limit: "100" };
  if (f.country) query.country = f.country;
  if (f.scenario) query.scenario = f.scenario;
  if (f.origin_class) query.origin_class = f.origin_class;
  if (f.type) query.type = f.type;
  if (f.q) query.q = f.q;
  if (f.active) query.active = "true";
  return useLivePages<CSHistoryItem>(
    "list-crowdsec-history",
    query,
    (b) => (b as { items?: CSHistoryItem[] | null }).items ?? [],
    (r) => r.first_seen,
    {
      key: qk.crowdsecHistory(JSON.stringify(query)),
      enabled,
      retry: (n, e) => problemCode(e) !== "analytics_unavailable" && n < 1,
    },
  );
}

/** Active decisions of instances without analytics storage (their history is not kept). */
export function useCrowdSecActiveDecisions(enabled: boolean) {
  return useLivePages<CrowdSecDecision>(
    "list-crowdsec-decisions",
    { limit: "200" },
    (b) => (b as { decisions?: CrowdSecDecision[] | null }).decisions ?? [],
    (d) => d.id,
    {
      key: [...qk.crowdsecDecisions(""), "page"],
      enabled,
    },
  );
}
