import type { components } from "../../api/schema";
import { can, type Grant } from "../../lib/grants";

export type RestoreStatus = components["schemas"]["RestoreStatusBody"];
export type RestoreStep = "idle" | "prepare" | "summary" | "restart" | "failed";

/** A backup file holds every secret of the instance, so download needs config:export-secrets on all resources. */
export function canDownload(grants: Grant[] | null | undefined): boolean {
  return can(grants ?? [], "config:export-secrets", "*");
}

/** Which view the restore dialog shows for the server's restore status. */
export function restoreStep(status: Pick<RestoreStatus, "state"> | null | undefined): RestoreStep {
  switch (status?.state) {
    case "preparing":
      return "prepare";
    case "ready":
      return "summary";
    case "restarting":
      return "restart";
    case "failed":
      return "failed";
    default:
      return "idle";
  }
}
