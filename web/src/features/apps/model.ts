// Pure helpers of the apps pages (no DOM, no API calls).

export { formatBytes } from "../../lib/format";

/** One row of the environment editor. stored = a secret already saved: its value stays empty and is kept on save. */
export type EnvRow = { name: string; value: string; secret: boolean; stored: boolean };

/**
 * Body of put-app-env. A secret row with stored && value === "" is sent without value, so the server keeps the
 * stored value. Throws on duplicate names (the server would store only one).
 */
export function envBody(rows: EnvRow[]): { vars: { name: string; value?: string; secret: boolean }[] } {
  const seen = new Set<string>();
  const vars = rows.map((r) => {
    const name = r.name.trim();
    if (seen.has(name)) throw new Error(`${name} is listed twice.`);
    seen.add(name);
    if (r.secret && r.stored && r.value === "") return { name, secret: true };
    return { name, value: r.value, secret: r.secret };
  });
  return { vars };
}

/**
 * Rows of the stored environment. get-app lists names and the secret flag; a non-secret value is taken when the
 * response carries it. A non-secret row without a known value has stored = true and must be entered again before a
 * save (sending "" would replace the stored value).
 */
export function envRows(env: { name: string; secret: boolean; value?: string }[]): EnvRow[] {
  return env.map((e) =>
    e.secret ? { name: e.name, value: "", secret: true, stored: true } : { name: e.name, value: e.value ?? "", secret: false, stored: e.value === undefined },
  );
}

export type StateTone = "ok" | "warn" | "bad" | "muted";

/** Color of an app state: running ok; starting, backoff and unhealthy warn; crashed bad; stopped and stopping muted. */
export function stateTone(state: string): StateTone {
  switch (state) {
    case "running":
      return "ok";
    case "starting":
    case "backoff":
    case "unhealthy":
      return "warn";
    case "crashed":
      return "bad";
    default:
      return "muted";
  }
}

/** Badge tone of a StateTone. */
export function badgeTone(t: StateTone): "ok" | "warn" | "danger" | "neutral" {
  return t === "bad" ? "danger" : t === "muted" ? "neutral" : t;
}

const stateLabels: Record<string, string> = {
  running: "Running",
  starting: "Starting",
  unhealthy: "Unhealthy",
  backoff: "Waiting to restart",
  crashed: "Crashed",
  stopping: "Stopping",
  stopped: "Stopped",
};

/** "Running", "Waiting to restart", … (unknown states as sent). */
export function stateLabel(state: string): string {
  return stateLabels[state] ?? state;
}

/** "Node.js 24.11.0", "PHP 8.4.23". */
export function runtimeLabel(r: { kind: string; version: string }): string {
  return `${r.kind === "node" ? "Node.js" : r.kind === "php" ? "PHP" : r.kind} ${r.version}`;
}

/** Steps of a deploy in their order (stage of get-app deploy); failed is not a step. */
export const deploySteps = [
  { stage: "queued", label: "Queued" },
  { stage: "building", label: "Build" },
  { stage: "starting", label: "Start" },
  { stage: "health", label: "Health check" },
  { stage: "switching", label: "Switch" },
  { stage: "done", label: "Done" },
] as const;

/** A log line of get-app-logs and stream-app-logs. */
export type LogLine = { time: string; stream: string; instance: string; text: string };

const lineKey = (l: LogLine) => `${l.time}\u0000${l.instance}\u0000${l.stream}\u0000${l.text}`;

/**
 * Merges lines from a second source (history, a gap after a reconnect, older lines) into the shown lines, oldest
 * first, and keeps the newest max. Lines have no ID: a line counts as already shown when the same time, instance,
 * stream and text is shown as often (so a line printed twice in the same millisecond stays twice).
 */
export function mergeLines(shown: LogLine[], incoming: LogLine[], max: number): LogLine[] {
  const have = new Map<string, number>();
  for (const l of shown) {
    const k = lineKey(l);
    have.set(k, (have.get(k) ?? 0) + 1);
  }
  const added: LogLine[] = [];
  const used = new Map<string, number>();
  for (const l of incoming) {
    const k = lineKey(l);
    const n = (used.get(k) ?? 0) + 1;
    used.set(k, n);
    if (n > (have.get(k) ?? 0)) added.push(l);
  }
  if (added.length === 0) return shown;
  // Stable sort by time: lines of the same time keep their order.
  const all = [...shown, ...added].sort((a, b) => Date.parse(a.time) - Date.parse(b.time));
  return all.length > max ? all.slice(all.length - max) : all;
}

/** Appends live lines and keeps the newest max. */
export function appendLines(shown: LogLine[], added: LogLine[], max: number): LogLine[] {
  if (added.length === 0) return shown;
  const all = shown.concat(added);
  return all.length > max ? all.slice(all.length - max) : all;
}
