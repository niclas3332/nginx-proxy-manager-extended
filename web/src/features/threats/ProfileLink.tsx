import { lazy, Suspense, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { cn } from "../../lib/cn";
import { validAddress } from "../analytics/conds";
import type { InstanceRef } from "../fleet/context";
import { profileHref } from "./api";

// The sheet (charts and tables) loads only when a profile is opened, so pages with address links stay small.
const Sheet = lazy(() => import("./AddressProfile").then((m) => ({ default: m.AddressProfileSheet })));

/**
 * An address that opens its profile: a click opens the side panel, a middle or modifier click the profile page
 * (profileHref) in a new tab; both show the address on every instance (All). instance: the instance the row comes
 * from, kept for the callers; the profile never narrows to it (it may hold only a fleet copy of a block). Anything
 * that is not a single address (a range, an empty value) is shown as plain children.
 */
export function ProfileLink({ ip, children, className, title }: { ip: string; instance?: InstanceRef; children?: ReactNode; className?: string; title?: string }) {
  const [open, setOpen] = useState(false);
  if (!validAddress(ip)) return <span className={className}>{children ?? ip}</span>;
  const href = profileHref(ip);
  return (
    <>
      <Link
        to={href}
        className={cn("hover:text-accent hover:underline", className)}
        title={title ?? `Address profile of ${ip}`}
        onClick={(e) => {
          if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
          e.preventDefault();
          e.stopPropagation();
          setOpen(true);
        }}
      >
        {children ?? ip}
      </Link>
      {open && (
        <Suspense fallback={null}>
          <Sheet ip={ip} selection="all" href={href} onClose={() => setOpen(false)} />
        </Suspense>
      )}
    </>
  );
}
