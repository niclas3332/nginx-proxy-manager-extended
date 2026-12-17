import { cn } from "../../lib/cn";
import type { Monitor } from "./model";
import { formatUptime } from "./model";

type Hour = NonNullable<Monitor["last_24h"]>[number];

const hourFmt = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" });

function barClass(h: Hour): string {
  if (h.checks === 0) return "bg-line";
  if (h.down === 0) return "bg-ok";
  if (h.down >= h.checks) return "bg-danger";
  return "bg-warn";
}

function barTitle(h: Hour): string {
  const at = hourFmt.format(new Date(h.start));
  if (h.checks === 0) return `${at}: no checks`;
  return `${at}: ${h.checks} ${h.checks === 1 ? "check" : "checks"}, ${h.down} down`;
}

/**
 * One bar per hour of the last 24 hours (oldest first): green all up, red all down, yellow partly down, grey
 * without checks. <UptimeBars hours={m.last_24h} />
 */
export function UptimeBars({ hours, className }: { hours: Monitor["last_24h"]; className?: string }) {
  const list = hours ?? [];
  const checks = list.reduce((s, h) => s + h.checks, 0);
  const down = list.reduce((s, h) => s + h.down, 0);
  const label = checks === 0 ? "Last 24 hours: no checks" : `Last 24 hours: ${formatUptime(((checks - down) * 100) / checks)} up`;
  return (
    <div role="img" aria-label={label} className={cn("flex h-6 items-stretch gap-px", className)}>
      {list.map((h) => (
        <span key={h.start} title={barTitle(h)} className={cn("w-1 shrink-0 rounded-[1px]", barClass(h))} />
      ))}
    </div>
  );
}
