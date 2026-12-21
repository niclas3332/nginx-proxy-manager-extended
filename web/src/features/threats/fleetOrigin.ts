// The instance that made a fleet block (owner UX round 2026-12-21): every fleet copy carries the origin as the fleet
// controller knows it (origin.instance_id: "local" = the controller, an instance ID, or "" when only the name is
// known). Traffic and evidence of a fleet block go to that instance. Copies made before npme carried the origin have
// none; the callers then fall back to their old guess.
import type { InstanceRef } from "../fleet/instance";

/** The origin of a fleet copy (scanner block body or threat profile block body). */
export type FleetOrigin = { instance_id: string; instance_name: string; blocked_at?: string | number };

/** What originRef needs of useFleetInstances(). */
export type OriginFleet = {
  isController: boolean;
  localName: string;
  instances: readonly { id: string; name: string }[];
  nameOf: (ref: InstanceRef) => string;
};

/**
 * The instance reference of an origin on this controller: null = the controller, an instance ID; undefined when this
 * UI is not the controller or the instance is not (or no longer) in the fleet. An origin with only a name matches the
 * controller's name or exactly one instance of that name.
 */
export function originRef(o: FleetOrigin, fleet: OriginFleet): InstanceRef | undefined {
  if (!fleet.isController) return undefined;
  if (o.instance_id === "local") return null;
  if (o.instance_id) return fleet.instances.some((i) => i.id === o.instance_id) ? o.instance_id : undefined;
  if (o.instance_name === fleet.localName) return null;
  const named = fleet.instances.filter((i) => i.name === o.instance_name);
  return named.length === 1 ? named[0].id : undefined;
}

/** The display name of an origin: the fleet's name of the instance (names two instances share are told apart), else the stored name. */
export function originName(o: FleetOrigin, fleet: OriginFleet): string {
  const ref = originRef(o, fleet);
  return ref === undefined ? o.instance_name : fleet.nameOf(ref);
}

/** "Blocked by <origin> for the fleet". */
export function originText(o: FleetOrigin, fleet: OriginFleet): string {
  return `Blocked by ${originName(o, fleet)} for the fleet`;
}

/** When the origin's block started (unix ms), 0 when not known. */
export function originAt(o: FleetOrigin | undefined): number {
  const v = o?.blocked_at;
  if (typeof v === "number") return v;
  if (typeof v === "string") return Date.parse(v) || 0;
  return 0;
}
