import createClient, { type Client, type Middleware } from "openapi-fetch";
import type { InstanceRef } from "../features/fleet/instance";
import type { paths } from "./schema";

/** RFC 9457 problem details as the API sends them (application/problem+json). */
export type Problem = {
  status: number;
  code: string;
  title?: string;
  detail?: string;
  hint?: string;
  errors?: { message: string; location?: string }[];
};

/** Thrown by unwrap for every non-2xx answer. */
export class ApiError extends Error {
  readonly status: number;
  readonly problem: Problem;

  constructor(problem: Problem) {
    super(problem.detail || problem.title || problem.code);
    this.name = "ApiError";
    this.status = problem.status;
    this.problem = problem;
  }
}

// 401 on these paths means wrong credentials or an unclaimed instance, not an expired session.
const noRedirectOn401 = new Set(["/api/v1/auth/login", "/api/v1/auth/passkey-login", "/api/v1/setup/claim", "/api/v1/setup/status"]);

let onUnauthorized: () => void = () => {};

/** Sets the function called when the API answers 401 (session expired or logged out elsewhere). */
export function setUnauthorizedHandler(fn: () => void): void {
  onUnauthorized = fn;
}

/**
 * Header the fleet proxy of this controller sets on every answer that came from another instance (never copied from
 * the instance). A 401 with it means the instance refused the controller, not that the session here ended.
 */
export const fleetForwardedHeader = "X-NPME-Fleet-Forwarded";

/** Problem of a 401 an instance sent through the fleet proxy. */
export const instanceRefused: Problem = {
  status: 401,
  code: "instance_refused",
  detail: "The instance refused the controller's access — check the Fleet page.",
  hint: "Open the Fleet page: reconnect the instance, or remove it and pair it again.",
};

/** Whether an answer of the API client ends the session here: a 401 of this instance outside login/setup. */
export function endsSession(response: Response, schemaPath: string): boolean {
  return response.status === 401 && response.headers.get(fleetForwardedHeader) !== "1" && !noRedirectOn401.has(schemaPath);
}

/** Middleware of every API client (also the per-instance clients of clientFor). Exported for its test. */
export const apiMiddleware: Middleware = {
  onRequest({ request }) {
    // The API rejects state-changing cookie requests without this header (CSRF protection).
    if (request.method !== "GET" && request.method !== "HEAD") {
      request.headers.set("X-NPME-Request", "1");
    }
    return request;
  },
  onResponse({ response, schemaPath }) {
    if (response.status === 401 && response.headers.get(fleetForwardedHeader) === "1") {
      // The controller session is fine: show the instance's refusal as an error of that instance only.
      return new Response(JSON.stringify(instanceRefused), {
        status: 401,
        headers: { "Content-Type": "application/problem+json", [fleetForwardedHeader]: "1" },
      });
    }
    if (endsSession(response, schemaPath)) onUnauthorized();
    return undefined;
  },
};

export const api: Client<paths> = createClient<paths>({ baseUrl: "", credentials: "same-origin" });
api.use(apiMiddleware);

/** Path prefix of the fleet proxy to another instance: its API paths (/api/v1/…) follow it. */
export function instanceBase(id: string): string {
  return `/api/v1/fleet/instances/${encodeURIComponent(id)}`;
}

const instanceClients = new Map<string, Client<paths>>();

/**
 * The API client of an instance: null = this instance (api), else a client whose requests go through the fleet proxy
 * of this controller (same typed paths, same CSRF header and 401 handling). One client per instance ID.
 */
export function clientFor(instance: InstanceRef): Client<paths> {
  if (instance === null) return api;
  let c = instanceClients.get(instance);
  if (!c) {
    c = createClient<paths>({ baseUrl: instanceBase(instance), credentials: "same-origin" });
    c.use(apiMiddleware);
    instanceClients.set(instance, c);
  }
  return c;
}

function isProblem(v: unknown): v is Problem {
  return typeof v === "object" && v !== null && typeof (v as { code?: unknown }).code === "string";
}

/** Returns the data of an openapi-fetch result or throws an ApiError with the problem details. */
export function unwrap<T>(r: { data?: T; error?: unknown; response: Response }): T {
  if (!r.response.ok) {
    const { status, statusText } = r.response;
    const problem: Problem = isProblem(r.error)
      ? { ...r.error, status: typeof r.error.status === "number" ? r.error.status : status }
      : { status, code: `http_${status}`, detail: statusText || `HTTP ${status}` }; // HTTP/2 has no status text
    throw new ApiError(problem);
  }
  return r.data as T;
}
