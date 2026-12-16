import type { components } from "../api/schema";

export type Certificate = components["schemas"]["CertificateBody"];
export type CertState = "valid" | "expiring" | "expired" | "pending" | "failed";

/** A valid certificate counts as expiring when it ends within this time. */
export const expiringWithinMs = 21 * 24 * 3600 * 1000;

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
