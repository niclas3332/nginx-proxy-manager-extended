import { formatBytes } from "../../lib/format";

export { formatBytes };

export type Level = "ok" | "warn" | "danger";

/** Share of used in limit, 0 to 100. Without a limit (0, negative or unknown) the share is null. */
export function percentOf(used: number, limit: number): number | null {
  if (!Number.isFinite(used) || !Number.isFinite(limit) || limit <= 0) return null;
  return Math.min(100, Math.max(0, (used / limit) * 100));
}

/** RAM share: working set of the container limit; without a limit of the host total. */
export function ramPercent(workingSet: number, limit: number, hostTotal: number): number | null {
  return percentOf(workingSet, limit > 0 ? limit : hostTotal);
}

/** Amber from 80 %, red from 90 %. */
export function levelOf(percent: number | null): Level {
  if (percent === null) return "ok";
  if (percent >= 90) return "danger";
  if (percent >= 80) return "warn";
  return "ok";
}

/** 42.349 → "42%". null → "—". */
export function formatPct(percent: number | null): string {
  return percent === null ? "—" : `${Math.round(percent)}%`;
}

/** The server sends 2^64-1 for an unknown free size. */
export function bytesOrDash(n: number): string {
  return n < 0 || n >= Number.MAX_SAFE_INTEGER ? "—" : formatBytes(n);
}

export function formatUptime(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d} d ${h} h`;
  if (h > 0) return `${h} h ${m} min`;
  return `${m} min`;
}

export const levelText: Record<Level, string> = { ok: "text-ink", warn: "text-warn", danger: "text-danger" };
export const levelBar: Record<Level, string> = { ok: "bg-accent", warn: "bg-warn", danger: "bg-danger" };
