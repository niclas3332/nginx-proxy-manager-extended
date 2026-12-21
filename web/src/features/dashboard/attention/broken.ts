// Broken endpoints in "Needs attention" and on the Errors page: the text of an entry and the link to its requests.
import { Unlink } from "lucide-react";
import type { components } from "../../../api/schema";
import { listPath } from "../../fleet/instance";
import type { Tagged } from "../../fleet/merge";
import { DEFAULT_STATE, MINUTE_MS, toSearch } from "../../analytics/state";
import type { Attention } from "./types";

export type BrokenEndpoint = components["schemas"]["BrokenEndpointBody"];

const hm = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" });
const dayHm = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

/** "14:02" today, "15 Dec, 14:02" on another day. */
function clock(iso: string, now: number): string {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return "–";
  return new Date(t).toDateString() === new Date(now).toDateString() ? hm.format(t) : dayHm.format(t);
}

/** The failing status codes, the most frequent first: "404", "404 and 500". */
export function brokenStatuses(b: Pick<BrokenEndpoint, "statuses">): string {
  const codes = Object.entries(b.statuses ?? {})
    .sort((x, y) => y[1] - x[1] || Number(x[0]) - Number(y[0]))
    .map(([code]) => code);
  return codes.length === 0 ? "failing" : codes.join(" and ");
}

/** "shop.example.com/cart — was working until 14:02, now 404 for 7 visitors". */
export function brokenText(b: BrokenEndpoint, now: number = Date.now()): string {
  const who = `${b.visitors} ${b.visitors === 1 ? "visitor" : "visitors"}`;
  return `${b.domain}${b.path} — was working until ${clock(b.last_good_at, now)}, now ${brokenStatuses(b)} for ${who}`;
}

/**
 * The request list of a broken endpoint: its path and domain with a 4xx or 5xx status, in the hour after it started
 * failing, on its instance (the hint ?on=; the selection stays). controller: a row of this instance names it
 * (?on=local).
 */
export function brokenRequestsPath(b: BrokenEndpoint & { _instance?: string | null }, controller = false): string {
  const since = Date.parse(b.since);
  const from = Number.isNaN(since) ? Math.floor(Date.now() / MINUTE_MS) * MINUTE_MS - 3_600_000 : Math.floor(since / MINUTE_MS) * MINUTE_MS;
  const state = {
    ...DEFAULT_STATE,
    range: "custom" as const,
    from,
    to: from + 3_600_000,
    conds: [
      { field: "path" as const, op: "is" as const, values: [b.path] },
      { field: "status" as const, op: "between" as const, values: ["400", "599"] },
      { field: "domain" as const, op: "is" as const, values: [b.domain.toLowerCase()] },
    ],
  };
  return listPath(b._instance ?? (controller ? "local" : null), `/analytics/requests?${toSearch(state).toString()}`);
}

/** The open broken endpoints as attention rows (warning), with the instance under All. */
export function brokenItems(list: Tagged<BrokenEndpoint>[], several: boolean, now: number = Date.now(), controller = several): Attention[] {
  return list.map((b) => ({
    key: `broken-${b._instance ?? "local"}-${b.host_id}-${b.domain}-${b.path}`,
    tone: "warn",
    icon: Unlink,
    title: `${brokenText(b, now)}${several ? ` on ${b._instanceName}` : ""}`,
    detail: `${b.failures} failed ${b.failures === 1 ? "answer" : "answers"} in the last hour in which it failed. It worked for real visitors before.`,
    to: brokenRequestsPath(b, controller),
    action: "Show the requests",
  }));
}
