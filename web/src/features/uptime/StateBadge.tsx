import { Badge, type BadgeTone } from "../../components/ui/badge";
import { Tooltip } from "../../components/ui/tooltip";
import type { UptimeState } from "./model";

const meta: Record<UptimeState, { label: string; tone: BadgeTone }> = {
  up: { label: "Up", tone: "ok" },
  down: { label: "Down", tone: "danger" },
  pending: { label: "Pending", tone: "neutral" },
  unknown: { label: "Unknown", tone: "neutral" },
  paused: { label: "Paused", tone: "neutral" },
};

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
