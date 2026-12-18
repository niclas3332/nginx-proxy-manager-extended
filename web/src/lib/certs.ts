import type { components } from "../api/schema";

export type Certificate = components["schemas"]["CertificateBody"];
export type CertState = "valid" | "expiring" | "expired" | "pending" | "failed";

/** A valid certificate counts as expiring when it ends within this time. */
export const expiringWithinMs = 21 * 24 * 3600 * 1000;

/**
 * Whether a certificate for certDomains serves domain without a name error, as the server checks it: an exact match
 * (case insensitive), or a wildcard *.a.b for a name with exactly one more label. A host wildcard *.a.b is covered only
 * by the same wildcard.
 */
export function covers(certDomains: string[], domain: string): boolean {
  const d = domain.trim().toLowerCase().replace(/\.$/, "");
  return certDomains.some((raw) => {
    const c = raw.toLowerCase().replace(/\.$/, "");
    if (c === d) return true;
    if (!c.startsWith("*.") || d.startsWith("*.")) return false;
    const dot = d.indexOf(".");
    return dot > 0 && d.slice(dot + 1) === c.slice(2);
  });
}

/** The domains that a certificate for certDomains does not cover, in input order; empty entries are skipped. */
export function uncoveredDomains(certDomains: string[], domains: string[]): string[] {
  return domains.filter((d) => d.trim() !== "" && !covers(certDomains, d));
}

/** State for badges and warnings: the order status first, then the validity period of the issued certificate. */
export function certState(c: Certificate, now: number): CertState {
  if (c.status === "pending") return "pending";
  if (c.status === "failed") return "failed";
  const end = c.not_after ? Date.parse(c.not_after) : NaN;
  if (Number.isNaN(end)) return "pending";
  if (end <= now) return "expired";
  if (end - now <= expiringWithinMs) return "expiring";
  return "valid";
}
