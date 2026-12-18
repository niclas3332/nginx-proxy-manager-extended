/** One permission of the caller, as GET /auth/me returns it. kind "*" covers every resource kind. */
export type Grant = { scope: string; kind: string; id: string };

export type ResourceKind = "host" | "site" | "app";

/**
 * Reports whether one of the grants allows scope on the resource (same rule as authz grantCovers in Go).
 * kind "any" asks whether the caller holds the scope on anything (the server then filters per host).
 * kind "*" asks for every resource: only a grant with kind "*" covers that (a host:* grant does not).
 */
export function can(grants: Grant[], scope: string, kind: ResourceKind | "*" | "any" = "host", id = "*"): boolean {
  if (kind === "any") return grants.some((g) => g.scope === scope);
  return grants.some((g) => g.scope === scope && (g.kind === "*" || (g.kind === kind && (g.id === "*" || g.id === id))));
}
