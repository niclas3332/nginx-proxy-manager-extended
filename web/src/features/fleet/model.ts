import type { components } from "../../api/schema";
import { formatRelative, formatTimeOfDay } from "../../lib/format";
import type { ListInstance } from "./merge";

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

/**
 * Banner lines above a merged list: one per instance whose data is missing, old or read-only. what names the data
 * ("hosts", "certificates"). missing_scope means the signed-in user lacks the read right on all resources (one line
 * for all instances); instance_missing_scope means the instance's rights preset does not allow the list. Live answers
 * from the controller's cache: pending = still loading, stale = an older answer shown "as of" its time.
 */
export function bannerLines(instances: ListInstance[], what: string, now: number = Date.now()): string[] {
  // Each problem is a key (same key = same text) and a text for one or several instances (plural); instances with the
  // same text get one line ("alpha, beta are offline.", "All instances: loading…").
  type Line = { key: string; names: string[]; text: (who: string, plural: boolean) => string };
  const lines: Line[] = [];
  const add = (name: string, key: string, text: Line["text"]) => {
    const l = lines.find((x) => x.key === key);
    if (l) l.names.push(name);
    else lines.push({ key, names: [name], text });
  };
  const fixed = (key: string, text: string) => lines.push({ key, names: [], text: () => text });
  let missingScope = false;
  const age = (i: ListInstance) => (i.fetchedAt ? formatRelative(i.fetchedAt, now) : "");
  for (const i of instances) {
    const from = i.asOf ? ` Data as of ${formatTimeOfDay(i.asOf)}.` : age(i) ? ` Data from ${age(i)}.` : "";
    switch (i.error) {
      case "missing_scope":
        if (i.ref === null) fixed(`own_scope`, `You cannot see ${what} of ${i.name}.`);
        else if (!missingScope) {
          missingScope = true;
          fixed("missing_scope", `You cannot see ${what} of other instances (needs the read right on all resources).`);
        }
        continue;
      case "instance_missing_scope":
        add(i.name, "instance_missing_scope", (w, p) => `${w} ${p ? "do" : "does"} not give this controller the right to read ${what}.`);
        continue;
      case "not_fetched":
        add(i.name, "not_fetched", (w) => `${w}: no data yet.`);
        continue;
      case "list_too_large":
      case "response_too_large":
        add(i.name, `too_large${from}`, (w) => `${w}: ${what} could not be fetched (larger than 8 MiB).${from}`);
        continue;
      case "unauthenticated":
      case "instance_refused":
        add(i.name, "refused", (w) => `${w} refused the controller's access — check the Fleet page.`);
        continue;
      case "instance_timeout":
        add(i.name, `timeout${from}`, (w) => `${w} did not answer in time.${from}`);
        continue;
    }
    if (i.state === "offline") add(i.name, `offline${from}`, (w, p) => `${w} ${p ? "are" : "is"} offline.${from}`);
    else if (i.state === "version_mismatch") {
      add(i.name, "version_mismatch", (w, p) => `${w} ${p ? "run" : "runs"} another npme version: read-only from here until both run the same version.`);
    } else if (i.state === "stale") {
      const a = age(i);
      add(i.name, `stale${a}`, (w) => (a ? `${w}: data from ${a}.` : `${w}: no data yet.`));
    } else if (i.state === "pending") add(i.name, "pending", (w) => `${w}: loading…`);
    else if (i.error) {
      const err = i.error;
      add(i.name, `error${err}${from}`, (w) => `${w}: ${what} could not be loaded (${err}).${from}`);
    } else if (i.stale && i.asOf) {
      const at = formatTimeOfDay(i.asOf);
      add(i.name, `as_of${at}`, (w) => `${w}: ${what} as of ${at}, updating.`);
    }
  }
  const total = instances.length;
  return lines.map((l) => {
    if (l.names.length === 0) return l.text("", false);
    const who = l.names.length > 1 && l.names.length >= total ? "All instances" : l.names.join(", ");
    return l.text(who, l.names.length > 1);
  });
}
