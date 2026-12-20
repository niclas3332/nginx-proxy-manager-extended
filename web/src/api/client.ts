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

const middleware: Middleware = {
  onRequest({ request }) {
    // The API rejects state-changing cookie requests without this header (CSRF protection).
    if (request.method !== "GET" && request.method !== "HEAD") {
      request.headers.set("X-NPME-Request", "1");
    }
    return request;
  },
  onResponse({ response, schemaPath }) {
    if (response.status === 401 && !noRedirectOn401.has(schemaPath)) {
      onUnauthorized();
    }
    return undefined;
  },
};

export const api: Client<paths> = createClient<paths>({ baseUrl: "", credentials: "same-origin" });
api.use(middleware);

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
    c.use(middleware);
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
