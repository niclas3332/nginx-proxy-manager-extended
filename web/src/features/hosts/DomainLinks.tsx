// Domains of a host as links that open the site in a new tab (owner UX round 2026-12-21, item 26): https when the
// host has a certificate, else http; wildcard domains, stream ports and honeypot domains stay plain text.
import { ExternalLink, Globe } from "lucide-react";
import type { MouseEvent } from "react";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuTrigger } from "../../components/ui/dropdown-menu";
import { cn } from "../../lib/cn";
import { hasSiteLinks, siteUrl } from "./links";

/** What the links need of a host: kind, domains and whether it has a certificate. */
export type LinkableHost = { kind: string; domains?: string[] | null; certificate_id?: string };

// A link inside a table row must not also open the row's host (the row link covers the row).
const stop = (e: MouseEvent) => e.stopPropagation();

/**
 * One domain: the text is the link plus a small external-link icon. Inside a row link (after:inset-0) the link sits
 * above it (relative z-10). Plain text when the domain cannot be opened (wildcard, linkable false).
 */
export function DomainLink({ domain, https, linkable = true, className }: { domain: string; https: boolean; linkable?: boolean; className?: string }) {
  const url = linkable ? siteUrl(domain, https) : null;
  if (!url) return <span className={cn("block truncate font-mono", className)}>{domain}</span>;
  return (
    <a
      href={url}
      target="_blank"
      rel="noopener noreferrer"
      onClick={stop}
      title={`Open ${url} in a new tab`}
      className={cn("relative z-10 inline-flex max-w-full items-center gap-1 font-mono hover:text-accent hover:underline", className)}
    >
      <span className="truncate">{domain}</span>
      <ExternalLink className="size-3 shrink-0 text-muted" aria-hidden />
    </a>
  );
}

/** "+N more" of a table cell: a menu with every further domain, each opening its site in a new tab. */
export function MoreDomains({ domains, https, linkable }: { domains: string[]; https: boolean; linkable: boolean }) {
  if (domains.length === 0) return null;
  const label = `+${domains.length} more`;
  if (!linkable) return <span className="text-xs text-muted">{label}</span>;
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button type="button" onClick={stop} className="relative z-10 rounded text-xs text-muted hover:text-ink hover:underline" aria-label={`${label} domains`}>
          {label}
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" className="max-w-96">
        <DropdownMenuLabel>Open in a new tab</DropdownMenuLabel>
        {domains.map((d) => {
          const url = siteUrl(d, https);
          return url ? (
            <DropdownMenuItem key={d} asChild>
              <a href={url} target="_blank" rel="noopener noreferrer" onClick={stop}>
                <ExternalLink aria-hidden />
                <span className="truncate font-mono text-[13px]">{d}</span>
              </a>
            </DropdownMenuItem>
          ) : (
            <DropdownMenuItem key={d} disabled>
              <Globe aria-hidden />
              <span className="truncate font-mono text-[13px]">{d}</span>
            </DropdownMenuItem>
          );
        })}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

/** "Open:" line of a host page or the edit dialog: every domain of the host as a link; nothing for streams and honeypots. */
export function HostDomainLinks({ host, className }: { host: LinkableHost; className?: string }) {
  const domains = host.domains ?? [];
  if (!hasSiteLinks(host.kind) || domains.length === 0) return null;
  const https = !!host.certificate_id;
  return (
    <div className={cn("flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px]", className)}>
      <span className="inline-flex items-center gap-1.5 text-muted">
        <Globe className="size-4" aria-hidden />
        Open:
      </span>
      {domains.map((d) => (
        <DomainLink key={d} domain={d} https={https} className="text-ink" />
      ))}
    </div>
  );
}
