// Pure helpers of the apps pages (no DOM, no API calls).

export { formatBytes } from "../../lib/format";

/** One row of the environment editor. stored = a secret already saved: its value stays empty and is kept on save. */
export type EnvRow = { name: string; value: string; secret: boolean; stored: boolean; preview?: boolean };

/**
 * Body of put-app-env. A secret row with stored && value === "" is sent without value, so the server keeps the
 * stored value. Throws on duplicate names (the server would store only one) and on a secret without a value that
 * cannot keep a stored one (the server would store an empty secret).
 */
export function envBody(rows: EnvRow[]): { vars: { name: string; value?: string; secret: boolean; preview?: boolean }[] } {
  const seen = new Set<string>();
  const vars = rows.map((r) => {
    const name = r.name.trim();
    if (seen.has(name)) throw new Error(`${name} is listed twice.`);
    seen.add(name);
    const preview = r.preview ? { preview: true } : {};
    if (r.secret && r.stored && r.value === "") return { name, secret: true, ...preview };
    if (r.secret && r.value === "") throw new Error(`${name}: enter a value for this secret.`);
    return { name, value: r.value, secret: r.secret, ...preview };
  });
  return { vars };
}

/**
 * Sets stored from the secrets that were stored when the form loaded: a row keeps a stored value when it has the
 * name of such a secret and is still secret (the server keeps values by name, and only for secrets). So renaming a
 * secret and renaming it back, or turning Secret off and on again, keeps the value.
 */
export function markStored(rows: EnvRow[], storedSecrets: ReadonlySet<string>): EnvRow[] {
  return rows.map((r) => ({ ...r, stored: r.secret && storedSecrets.has(r.name.trim()) }));
}

/** Error of a row's value: a secret that cannot keep a stored value needs one. */
export function envValueError(row: EnvRow, storedSecrets: ReadonlySet<string>): string | null {
  if (!row.secret || row.value !== "" || storedSecrets.has(row.name.trim())) return null;
  return "Enter a value for this secret.";
}

/** Rows of the stored environment: plain values as get-app returns them, secrets stored (empty value = keep). */
export function envRows(env: { name: string; secret: boolean; value: string; preview?: boolean }[]): EnvRow[] {
  return env.map((e) => (e.secret ? { name: e.name, value: "", secret: true, stored: true, preview: !!e.preview } : { name: e.name, value: e.value, secret: false, stored: false, preview: !!e.preview }));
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
