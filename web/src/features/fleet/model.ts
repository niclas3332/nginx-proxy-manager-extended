import type { components } from "../../api/schema";

export type FleetState = components["schemas"]["FleetInstanceBody"]["state"];
export type FleetHealth = components["schemas"]["Health"];

const stateLabels: Record<FleetState, string> = {
  online: "Online",
  offline: "Offline",
  connecting: "Connecting",
  version_mismatch: "Version mismatch",
};

export function stateLabel(s: FleetState): string {
  return stateLabels[s] ?? s;
}

/** Badge tone of a state. */
export function stateTone(s: FleetState): "ok" | "danger" | "warn" | "neutral" {
  switch (s) {
    case "online":
      return "ok";
    case "offline":
      return "danger";
    case "version_mismatch":
      return "warn";
    default:
      return "neutral";
  }
}

const GiB = 1024 ** 3;

/**
 * The server sends 2^64-1 when it could not read the free disk space. As a JSON number that is 1.8e19 in JS, far
 * above the safe integer range; nothing real is that large.
 */
export function diskUnknown(bytes: number): boolean {
  return bytes >= Number.MAX_SAFE_INTEGER;
}

/** Short problem texts of a health report; empty = nothing to show. */
export function healthProblems(h: FleetHealth | undefined): string[] {
  if (!h) return [];
  const out: string[] = [];
  if (!h.nginx_running) out.push("nginx is not running");
  if (h.last_reload_error) out.push("Last nginx reload failed");
  if (!diskUnknown(h.data_free_bytes) && h.data_free_bytes < GiB) out.push("Less than 1 GiB disk space left");
  if (h.certs_expiring_14d > 0) {
    out.push(h.certs_expiring_14d === 1 ? "1 certificate expires within 14 days" : `${h.certs_expiring_14d} certificates expire within 14 days`);
  }
  return out;
}
