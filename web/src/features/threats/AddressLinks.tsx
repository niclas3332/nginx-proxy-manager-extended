import { Link2 } from "lucide-react";
import { Link } from "react-router";
import { Button } from "../../components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuTrigger } from "../../components/ui/dropdown-menu";
import { cn } from "../../lib/cn";
import { validAddress } from "../analytics/conds";
import { ipLinks, type IPLinkOptions, type IPLinks } from "./ipLinks";

const labels: [keyof IPLinks, string][] = [
  ["profile", "Address profile"],
  ["requests", "Requests in Analytics"],
  ["live", "Live view"],
  ["blocked", "Blocked IPs"],
  ["crowdsec", "CrowdSec decisions"],
];

/**
 * The views of one address as a row of links (profile header): profile, requests, live, Blocked IPs, CrowdSec.
 * skip leaves out the view the page is (for example the profile on the profile page).
 */
export function AddressLinks({ ip, skip, className, ...opts }: IPLinkOptions & { ip: string; skip?: keyof IPLinks; className?: string }) {
  if (!validAddress(ip)) return null;
  const links = ipLinks(ip, opts);
  return (
    <nav aria-label={`Views of ${ip}`} className={cn("flex flex-wrap items-center gap-x-4 gap-y-1 text-[13px]", className)}>
      {labels
        .filter(([k]) => k !== skip)
        .map(([k, label]) => (
          <Link key={k} to={links[k]} className="font-medium text-accent hover:underline">
            {label}
          </Link>
        ))}
    </nav>
  );
}

/** The same links in a small menu of a table row ("Views of <ip>"). */
export function AddressLinksMenu({ ip, ...opts }: IPLinkOptions & { ip: string }) {
  if (!validAddress(ip)) return null;
  const links = ipLinks(ip, opts);
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon" className="size-7" aria-label={`Views of ${ip}`} title="Profile, requests, live view, Blocked IPs, CrowdSec">
          <Link2 aria-hidden />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuLabel className="font-mono">{ip}</DropdownMenuLabel>
        {labels.map(([k, label]) => (
          <DropdownMenuItem key={k} asChild>
            <Link to={links[k]}>{label}</Link>
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
