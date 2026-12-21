import type { ReactNode } from "react";
import { Link } from "react-router";
import { formatNumber } from "../../lib/format";
import type { MergedFunnel } from "./merge";

/** 42 → "42 s", 300 → "5 min", 3780 → "1 h 3 min", 97200 → "1 d 3 h". */
export function durationText(seconds: number): string {
  if (seconds < 60) return `${seconds} s`;
  const m = Math.round(seconds / 60);
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60);
  if (h < 24) return m % 60 === 0 ? `${h} h` : `${h} h ${m % 60} min`;
  const d = Math.floor(h / 24);
  return h % 24 === 0 ? `${d} d` : `${d} d ${h % 24} h`;
}

type Step = { label: string; help: string; value: number; href?: string };

/**
 * The block conversion at address level as horizontal bars: detected → watched now → blocked by npme → pushed to
 * CrowdSec → banned by CrowdSec → came back, with the extra numbers below. links: where the counts lead (request list,
 * Blocked IPs, CrowdSec). several: the numbers are sums over several instances.
 */
export function Funnel({ funnel, sampled, several, links }: { funnel: MergedFunnel; sampled: boolean; several: boolean; links: { detected: string; blocked: string; crowdsec?: string } }) {
  const steps: Step[] = [
    { label: "Detected", help: "Addresses with a rule hit, or a many-404s, host-sweep or rate-limit block", value: funnel.detected, href: links.detected },
    { label: "Watched now", help: "Detected addresses that are on the scanner's watch list now", value: funnel.watched },
    { label: "Blocked by npme", help: "Addresses npme blocked in the range (rules, honeypots, fleet blocks; single addresses only)", value: funnel.blocked, href: links.blocked },
    { label: "Pushed to CrowdSec", help: "Blocked addresses with a CrowdSec decision that npme sent and that lasted until the block or later", value: funnel.pushed, href: links.crowdsec },
    { label: "Banned by CrowdSec", help: "Blocked addresses with any CrowdSec decision that lasted until the block or later", value: funnel.banned, href: links.crowdsec },
    { label: "Came back", help: "Blocked addresses that sent a request after one of their blocks ended", value: funnel.came_back },
  ];
  const max = Math.max(1, ...steps.map((s) => s.value));
  const extra: { label: string; value: ReactNode; help: string }[] = [
    {
      label: "Known to CrowdSec before",
      value: formatNumber(funnel.known_to_crowdsec_before),
      help: "Blocked addresses with a CrowdSec decision that started before their first block in the range",
    },
    {
      label: "Median first hit → block",
      value: several ? (
        funnel.medians.length === 0 ? (
          "–"
        ) : (
          funnel.medians.map((m) => `${m.name}: ${durationText(m.seconds)}`).join(", ")
        )
      ) : funnel.median === null ? (
        "–"
      ) : (
        durationText(funnel.median)
      ),
      help: several ? "Medians cannot be summed, so each instance's median is listed" : "Median time from the first rule hit in the range to the first block",
    },
    { label: "Repeat offenders", value: formatNumber(funnel.repeat_offenders), help: "Addresses blocked at least twice in the range" },
  ];
  return (
    <div className="space-y-4">
      <ol className="space-y-2" aria-label="Block conversion">
        {steps.map((s) => (
          <li key={s.label} className="grid grid-cols-[9.5rem_minmax(0,1fr)_4rem] items-center gap-3 text-[13px]">
            <span className="truncate" title={s.help}>
              {s.label}
            </span>
            <span className="h-5 rounded bg-raised/70" aria-hidden>
              <span className="block h-full rounded bg-accent/70" style={{ width: `${(s.value / max) * 100}%` }} />
            </span>
            <span className="text-right font-medium tabular-nums">
              {s.href ? (
                <Link to={s.href} className="text-accent hover:underline" title={s.help}>
                  {formatNumber(s.value)}
                </Link>
              ) : (
                formatNumber(s.value)
              )}
            </span>
          </li>
        ))}
      </ol>
      <dl className="grid gap-x-6 gap-y-2 text-[13px] sm:grid-cols-3">
        {extra.map((x) => (
          <div key={x.label} title={x.help}>
            <dt className="text-muted">{x.label}</dt>
            <dd className="font-medium tabular-nums">{x.value}</dd>
          </div>
        ))}
      </dl>
      {sampled && <p className="text-xs text-muted">More than 10,000 blocks were created in this range: the newest 10,000 were joined.</p>}
    </div>
  );
}
