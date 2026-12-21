// Pickers of shareable objects on another fleet instance (seen through the controller) also offer the controller's
// objects that the instance has no copy of yet. Such a choice is kept in the form as "fleet:<controller ID>"; the save
// first shares the object with the instance (update-fleet-share), waits until its copy arrives there and then saves
// with the copy's ID. Pure logic here (tested), the hooks are in useFleetPick.ts.
import { ApiError, type Problem } from "../../api/client";
import type { SelectOption } from "../../components/ui/select";
import { fieldErrors } from "../../lib/problem";
import type { FleetShare, ShareMode } from "./api";

/** The kinds a picker can share. */
export type PickKind = "certificate" | "dns_credential" | "access_list" | "notify_channel";

const prefix = "fleet:";

/** Form value of a controller object that is shared on save. */
export const fleetValue = (originId: string): string => prefix + originId;

/** The controller ID of a form value made by fleetValue; null for every other value. */
export function fleetIdOf(value: string): string | null {
  return value.startsWith(prefix) ? value.slice(prefix.length) : null;
}

/** Text of a kind in messages ("Sharing DNS credential …"). */
export const pickKindText: Record<PickKind, string> = {
  certificate: "certificate",
  dns_credential: "DNS credential",
  access_list: "access list",
  notify_channel: "channel",
};

/** The write scope the share needs on the controller next to settings:write (as update-fleet-share). */
export const pickShareScope: Record<PickKind, string> = {
  certificate: "certs:write",
  dns_credential: "certs:write",
  access_list: "hosts:write",
  notify_channel: "notifications:write",
};

/** A controller object in a picker of an instance: item carries id = fleetValue(origin); reason = why it is disabled. */
export type FleetOffer<T> = { item: T; originId: string; reason?: string; shared?: boolean };

/**
 * The controller's objects of kind to offer on the instance: every item the instance holds no copy of, by name. With
 * shares (list-fleet-shares) an item whose copy the instance reported is left out (the copy is in the instance's own
 * list); an item that is shared but not copied yet is offered (the save only waits), an item the instance skipped,
 * an unshareable certificate or an offline instance is disabled with the reason. Without shares (no right to read
 * them) items named like a copy on the instance are left out and all others are disabled with denied. denied (no
 * share right) disables every item that would need a share change.
 */
export function fleetOffers<T extends { id: string; name: string }>(o: {
  kind: PickKind;
  items: T[];
  shares: FleetShare[] | undefined;
  instanceId: string;
  instanceName: string;
  /** The instance's own objects of the kind (copies have fleet_managed). */
  copies: { name: string; fleet_managed?: boolean }[];
  denied?: string;
}): FleetOffer<T>[] {
  const copyNames = new Set(o.copies.filter((c) => c.fleet_managed).map((c) => c.name));
  const out: FleetOffer<T>[] = [];
  for (const item of o.items) {
    const offer = (reason?: string, shared?: boolean) =>
      out.push({ item: { ...item, id: fleetValue(item.id) }, originId: item.id, reason, shared });
    if (!o.shares) {
      if (!copyNames.has(item.name)) offer(o.denied ?? "Sharing needs settings:write on the controller.");
      continue;
    }
    const share = o.shares.find((s) => s.kind === o.kind && s.id === item.id);
    if (!share) continue; // not listed for the caller
    const st = share.status?.find((s) => s.instance_id === o.instanceId);
    const included = share.mode === "all" || (share.mode === "selected" && (share.instances ?? []).includes(o.instanceId));
    switch (st?.status) {
      case "copied":
        continue;
      case "skipped":
        offer(`${o.instanceName} could not take it${st.reason ? `: ${st.reason}` : "."}`);
        continue;
      case "offline":
        offer(`${o.instanceName} is offline or runs another npme version.`);
        continue;
    }
    if (!share.shareable) offer("Only DNS-01 or uploaded certificates can be shared.");
    else if (included) offer(undefined, true);
    else offer(o.denied);
  }
  return out.sort((a, b) => Number(Boolean(a.reason)) - Number(Boolean(b.reason)) || a.item.name.localeCompare(b.item.name));
}

/**
 * Select option of a controller object under the heading group: a disabled one says why, an enabled one describe(item)
 * (plus a note when it is shared already and only its copy is missing).
 */
export function offerOption<T extends { id: string; name: string }>(
  o: FleetOffer<T>,
  group: string,
  describe: (item: T) => string,
): SelectOption {
  return {
    value: o.item.id,
    label: o.item.name,
    group,
    disabled: Boolean(o.reason),
    description: o.reason ?? [describe(o.item), o.shared ? "already shared, its copy is on the way" : ""].filter(Boolean).join(" · "),
  };
}

/**
 * Whether a dry-run problem only says that the DNS credential is unknown: the dry run of an order with a controller
 * credential (not shared yet) sends the controller's ID, which the instance does not know; everything else passed
 * (the check of the credential runs after the other validation).
 */
export function onlyUnknownCredential(p: Problem): boolean {
  const keys = Object.keys(fieldErrors(p));
  return p.code === "invalid_input" && keys.length === 1 && keys[0] === "dns_credential_id";
}

/** The share choice that adds the instance; null when the object is already shared with it. */
export function widenShare(
  share: Pick<FleetShare, "mode" | "instances">,
  instanceId: string,
): { mode: ShareMode; instances: string[] } | null {
  if (share.mode === "all") return null;
  const cur = share.mode === "selected" ? (share.instances ?? []) : [];
  if (cur.includes(instanceId)) return null;
  return { mode: "selected", instances: [...cur, instanceId] };
}

/** failed with offline is final at once; a skip may come from an earlier sync (see settleMs). */
export type CopyState = { state: "done"; id: string } | { state: "wait" } | { state: "failed"; reason: string; offline?: boolean };

/** Where the copy of a shared object stands on the instance. */
export function copyState(share: FleetShare, instanceId: string, instanceName: string): CopyState {
  const st = share.status?.find((s) => s.instance_id === instanceId);
  if (st?.status === "copied" && st.copy_id) return { state: "done", id: st.copy_id };
  if (st?.status === "skipped") return { state: "failed", reason: `${instanceName} could not take it${st.reason ? `: ${st.reason}` : "."}` };
  if (st?.status === "offline") return { state: "failed", reason: `${instanceName} is offline or runs another npme version.`, offline: true };
  return { state: "wait" };
}

export type ShareDeps = {
  getShare: (kind: PickKind, id: string) => Promise<FleetShare>;
  putShare: (kind: PickKind, id: string, body: { mode: ShareMode; instances: string[] }) => Promise<FleetShare>;
  sleep: (ms: number) => Promise<void>;
  now: () => number;
};

/** Longest wait for the copy. */
export const copyTimeoutMs = 30_000;
/** A "skipped" state of an earlier sync counts as failed only after this long (the new sync may still take it). */
const settleMs = 5_000;

/**
 * Shares the controller object (kind, originId) with the instance unless it already is, waits (≤ 30 s, polling every
 * second) until the instance reports its copy and returns the copy's ID. onProgress gets the text to show. Throws an
 * ApiError: fleet_share_failed (the instance skipped the object or is offline), fleet_share_timeout (no copy in time;
 * the share stays saved, so saving again later uses the copy).
 */
export async function shareAndUse(
  kind: PickKind,
  originId: string,
  instance: { id: string; name: string },
  deps: ShareDeps,
  onProgress?: (text: string) => void,
): Promise<string> {
  let share = await deps.getShare(kind, originId);
  const what = `${pickKindText[kind]} "${share.name}"`;
  const first = copyState(share, instance.id, instance.name);
  if (first.state === "done") return first.id;
  const next = widenShare(share, instance.id);
  if (next) {
    onProgress?.(`Sharing ${what} with ${instance.name}…`);
    share = await deps.putShare(kind, originId, next);
  }
  onProgress?.(`Waiting for the copy of ${what} on ${instance.name}…`);
  const start = deps.now();
  for (;;) {
    const s = copyState(share, instance.id, instance.name);
    if (s.state === "done") return s.id;
    const waited = deps.now() - start;
    if (s.state === "failed" && (s.offline || waited >= settleMs)) {
      throw new ApiError({
        status: 409,
        code: "fleet_share_failed",
        detail: `The ${what} is shared with ${instance.name}, but there is no copy: ${s.reason}`,
        hint: "Fix the reason on the controller or choose another one.",
      });
    }
    if (waited >= copyTimeoutMs) {
      throw new ApiError({
        status: 504,
        code: "fleet_share_timeout",
        detail: `The ${what} is shared with ${instance.name}, but its copy did not arrive within ${copyTimeoutMs / 1000} seconds.`,
        hint: "Save again in a moment: the copy is then used. The Fleet page shows the sync state.",
      });
    }
    await deps.sleep(1000);
    share = await deps.getShare(kind, originId);
  }
}
