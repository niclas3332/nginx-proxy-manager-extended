import { ApiError, type Problem } from "../api/client";

/** "body.proxy.locations[0].path" → "proxy.locations.0.path" (the name react-hook-form uses for the field). */
function fieldName(location: string): string {
  return location.replace(/^body\.?/, "").replace(/\[(\d+)\]/g, ".$1");
}

/**
 * Maps the field errors of a problem to form field names. Two shapes: schema errors with errors[].location
 * ("body.name"), and invalid_input problems whose detail is "<field>: <reason>". Anything else gives {}.
 */
export function fieldErrors(p: Problem): Record<string, string> {
  const out: Record<string, string> = {};
  for (const e of p.errors ?? []) {
    const name = e.location ? fieldName(e.location) : "";
    if (name && !(name in out)) out[name] = e.message;
  }
  if (p.code === "invalid_input" && p.detail) {
    const m = /^([A-Za-z_][\w.[\]]*): (.+)$/s.exec(p.detail);
    if (m) out[fieldName(m[1])] = m[2];
  }
  return out;
}

/** Turns any thrown value into a Problem for display: ApiError keeps its problem, other errors become network errors. */
export function toProblem(e: unknown): Problem {
  if (e instanceof ApiError) return e.problem;
  return {
    status: 0,
    code: "network_error",
    detail: e instanceof Error ? e.message : String(e),
    hint: "Check that npme is running and reachable, then try again.",
  };
}

/** Code of an ApiError, or undefined for other errors. */
export function problemCode(e: unknown): string | undefined {
  return e instanceof ApiError ? e.problem.code : undefined;
}

/** Analytics answers a retry rarely changes: storage off, or a query that ran into the 15 s limit. */
const analyticsFinalCodes = new Set(["analytics_unavailable", "analytics_query_timeout"]);

/**
 * Retry rule of analytics queries: like the default (no retry on 4xx, two on other errors), but at most one retry on
 * analytics_unavailable and analytics_query_timeout.
 */
export function analyticsRetry(failureCount: number, error: Error): boolean {
  if (error instanceof ApiError && analyticsFinalCodes.has(error.problem.code)) return failureCount < 1;
  return !(error instanceof ApiError && error.status < 500) && failureCount < 2;
}
