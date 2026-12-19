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

const norm = (d: string) => d.trim().toLowerCase().replace(/\.$/, "");

/** States a host can use: expired and failed certificates are never suggested. Lower = better. */
const usableRank: Partial<Record<CertState, number>> = { valid: 0, expiring: 1, pending: 2 };

/**
 * The certificates that cover every one of domains (see covers) and are not expired or failed, best first: trusted
 * before test (staging) certificates, then valid before expiring before pending, then the one that names more of the
 * domains exactly (a wildcard is shared with other names), then by name. Empty when domains holds no name.
 */
export function matchingCertificates(certs: Certificate[], domains: string[], now: number): Certificate[] {
  const names = domains.filter((d) => d.trim() !== "");
  if (names.length === 0) return [];
  return certs
    .map((c) => {
      const own = new Set((c.domains ?? []).map(norm));
      return { c, rank: usableRank[certState(c, now)], exact: names.filter((d) => own.has(norm(d))).length };
    })
    .filter((x) => x.rank !== undefined && uncoveredDomains(x.c.domains ?? [], names).length === 0)
    .sort(
      (a, b) =>
        Number(a.c.staging) - Number(b.c.staging) || (a.rank ?? 9) - (b.rank ?? 9) || b.exact - a.exact || a.c.name.localeCompare(b.c.name),
    )
    .map((x) => x.c);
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
