import { Activity, ArrowUpRight, BarChart3, Ban, Bug, HeartPulse, List, ShieldAlert, ShieldCheck, type LucideIcon } from "lucide-react";
import { Link } from "react-router";
import { cn } from "../../lib/cn";
import { useCan } from "../auth/useMe";
import { useInstance } from "../fleet/instance";
import { useFleetInstances } from "../fleet/lists";
import { hostLinks, hostPageOfKey, type HostLink, type HostLinkKey, type LinkedHost } from "./links";

export const hostLinkIcons: Record<HostLinkKey, LucideIcon> = {
  analytics: BarChart3,
  requests: List,
  refused: Ban,
  errors: Bug,
  threats: ShieldAlert,
  uptime: HeartPulse,
  certificate: ShieldCheck,
};

/** The links of a host the user may open, on the instance of the surrounding provider (the host's instance). */
export function useHostLinks(host: LinkedHost): HostLink[] {
  const can = useCan();
  const instance = useInstance();
  const controller = useFleetInstances().isController;
  const allowed: Record<HostLinkKey, boolean> = {
    analytics: can("analytics:read", "host", host.id),
    requests: can("analytics:read", "host", host.id),
    refused: can("analytics:read", "host", host.id),
    errors: can("logs:read", "host", host.id),
    threats: can("logs:read", "*") && can("analytics:read", "*"),
    uptime: can("uptime:read", "host", host.id),
    certificate: can("certs:read"),
  };
  return hostLinks(host, instance, controller).filter((l) => allowed[l.key]);
}

/**
 * "Related" bar of a host page: its analytics, requests, refused requests, errors, threats, uptime checks and
 * certificate, each opened already filtered to this host (on its instance).
 */
export function HostLinks({ host, className }: { host: LinkedHost; className?: string }) {
  const links = useHostLinks(host);
  if (links.length === 0) return null;
  return (
    <nav aria-label="Related to this host" className={cn("flex flex-wrap items-center gap-1.5", className)}>
      <Activity className="size-4 text-muted" aria-hidden />
      <span className="mr-1 text-[13px] text-muted">Related:</span>
      {links.map((l) => {
        const Icon = hostLinkIcons[l.key];
        return (
          <Link
            key={l.key}
            to={l.to}
            className="inline-flex h-7 items-center gap-1.5 rounded-md border border-line bg-surface px-2.5 text-[13px] text-ink hover:border-accent hover:bg-accent-soft/40"
          >
            <Icon className="size-3.5 text-muted" aria-hidden />
            {l.label}
          </Link>
        );
      })}
    </nav>
  );
}

/**
 * "Open host" next to a host filter (analytics, requests, errors, threats, uptime): the page of the host of a scoped
 * host key on its instance. Nothing for "_" (no host) or without hosts:read.
 */
export function OpenHostLink({ hostKey, className }: { hostKey: string | undefined; className?: string }) {
  const can = useCan();
  const to = hostPageOfKey(hostKey);
  if (!to || !can("hosts:read", "any")) return null;
  return (
    <Link to={to} className={cn("inline-flex items-center gap-1 text-[13px] text-accent hover:underline", className)}>
      Open host
      <ArrowUpRight className="size-3.5" aria-hidden />
    </Link>
  );
}
