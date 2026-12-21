// One refresh for every view of the block state of addresses, run after each Block, Unblock, Allow, allow-list
// removal and CrowdSec decision removal (owner UX round 2026-12-21, item 18): the Blocked IPs lists and counts, the
// address check, the allow lists, the CrowdSec status, decisions and history, the Threats page and address profile,
// and the block badges of the analytics views and the live view. The controller's live cache needs nothing extra:
// every write through the fleet proxy marks the instance's cached answers old (fleet.Service.AfterWrite), a write on
// the controller itself its own (the live middleware).
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import { BLOCK_STATE_KEY } from "../analytics/blockState";
import { invalidateFor, type InstanceRef } from "../fleet/instance";

/** Keys of one instance that hold block state (also the merged lists of every instance under the plain key). */
const perInstance: readonly (readonly unknown[])[] = [qk.scanner, ["crowdsec"], qk.scannerSettings];

/** Keys of the fleet-wide views (one query for every instance): block badges, Threats page and address profile. */
const fleetWide: readonly (readonly unknown[])[] = [
  BLOCK_STATE_KEY,
  ["analytics", "threat-address"],
  ["analytics", "threat-addresses"],
  ["analytics", "threats"],
];

/**
 * Refetches every query that shows the block state of addresses on the instances (null = this one; an empty list =
 * this one). Resolves when the active queries have refetched.
 */
export async function invalidateBlockState(instances: readonly InstanceRef[] = [null]): Promise<void> {
  const refs = instances.length > 0 ? [...new Set(instances)] : [null];
  await Promise.all([
    ...refs.flatMap((ref) => perInstance.map((key) => invalidateFor(ref, key))),
    ...fleetWide.map((key) => queryClient.invalidateQueries({ queryKey: key })),
  ]);
}
