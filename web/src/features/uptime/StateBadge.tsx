import { Badge, type BadgeTone } from "../../components/ui/badge";
import { Tooltip } from "../../components/ui/tooltip";
import { cn } from "../../lib/cn";
import type { UptimeState } from "./model";

const meta: Record<UptimeState, { label: string; tone: BadgeTone }> = {
  up: { label: "Up", tone: "ok" },
  down: { label: "Down", tone: "danger" },
  pending: { label: "Pending", tone: "neutral" },
  unknown: { label: "Unknown", tone: "neutral" },
  paused: { label: "Paused", tone: "neutral" },
};

const dotClass: Record<UptimeState, string> = {
  up: "bg-ok",
  down: "bg-danger",
  pending: "bg-muted/60",
  unknown: "bg-muted/60",
  paused: "border border-muted bg-transparent",
};

/**
 * A small dot for tight columns (hosts list): the state, with the state and the last error in a tooltip (as text).
 * <StateDot state={worst.state} lastError={worst.last_error} />
 */
export function StateDot({ state, lastError }: { state: UptimeState; lastError?: string }) {
  const m = meta[state] ?? meta.unknown;
  const text = lastError && state !== "up" && state !== "paused" ? `${m.label}: ${lastError}` : m.label;
  return (
    <Tooltip content={text}>
      <span tabIndex={0} role="img" aria-label={`Uptime: ${text}`} className="relative z-10 grid size-5 cursor-help place-items-center rounded-full">
        <span className={cn("size-2.5 rounded-full", dotClass[state] ?? dotClass.unknown)} />
      </span>
    </Tooltip>
  );
}

export function stateLabel(s: string): string {
  return meta[s as UptimeState]?.label ?? s;
}

/**
 * State of a monitor: up green, down red, pending/unknown grey, paused outlined. With lastError, pending, unknown
 * and down show the error of the last check in a tooltip (as text).
 * <StateBadge state={m.state} lastError={m.last_error} />
 */
export function StateBadge({ state, lastError }: { state: UptimeState; lastError?: string }) {
  const m = meta[state] ?? meta.unknown;
  const badge = (
    <Badge tone={m.tone} dot className={state === "paused" ? "border border-line bg-transparent" : undefined}>
      {m.label}
    </Badge>
  );
  if (!lastError || state === "up" || state === "paused") return badge;
  return (
    <Tooltip content={lastError}>
      <span tabIndex={0} className="relative z-10 inline-flex cursor-help rounded-full" aria-label={`${m.label}: ${lastError}`}>
        {badge}
      </span>
    </Tooltip>
  );
}
