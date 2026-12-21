import { useMutation } from "@tanstack/react-query";
import {
  Activity,
  BookOpen,
  Bell,
  Boxes,
  Hammer,
  ChevronsUpDown,
  FileKey2,
  FolderUp,
  Globe,
  Heart,
  HeartPulse,
  Import,
  ArchiveRestore,
  FileCode,
  KeyRound,
  LayoutDashboard,
  ListChecks,
  LogOut,
  Menu,
  Network,
  Globe2,
  ScrollText,
  Settings,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  ShieldHalf,
  Radar,
  SlidersHorizontal,
  TriangleAlert,
  UserRound,
  UsersRound,
  Waypoints,
  Gauge,
  type LucideIcon,
} from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link, NavLink, useLocation, useNavigate } from "react-router";
import { api } from "../api/client";
import { queryClient } from "../api/queryClient";
import type { Me } from "../features/auth/useMe";
import { useCan } from "../features/auth/useMe";
import { useCrowdSecStates } from "../features/crowdsec/api";
import { useFleet } from "../features/fleet/api";
import { InstanceSelector } from "../features/fleet/InstanceSelector";
import { useSelection } from "../features/fleet/lists";
import { withSelectionParam } from "../features/fleet/selection";
import { SelectionHint, SelectionSync } from "../features/fleet/SelectionHint";
import { cn } from "../lib/cn";
import { setTheme, themeOptions, useTheme, type Theme } from "./ThemeToggle";
import { Button } from "./ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "./ui/dropdown-menu";
import { Sheet, SheetContent, SheetTrigger } from "./ui/sheet";

type NavItem = {
  to: string;
  label: string;
  icon: LucideIcon;
  external?: boolean;
  needs?: "crowdsec";
};

const nav: { group: string; items: NavItem[] }[] = [
  {
    group: "Traffic",
    items: [
      { to: "/", label: "Dashboard", icon: LayoutDashboard },
      { to: "/analytics", label: "Analytics", icon: Activity },
      { to: "/uptime", label: "Uptime", icon: HeartPulse },
      { to: "/errors", label: "Errors", icon: TriangleAlert },
    ],
  },
  {
    group: "Routing",
    items: [
      { to: "/hosts", label: "Hosts", icon: Globe },
      { to: "/access-lists", label: "Access lists", icon: UsersRound },
      { to: "/networks", label: "Networks", icon: Network },
      { to: "/dns", label: "DNS", icon: Globe2 },
      {
        to: "/proxy-profiles",
        label: "Proxy profiles",
        icon: SlidersHorizontal,
      },
    ],
  },
  {
    group: "Security",
    items: [
      {
        to: "/crowdsec",
        label: "CrowdSec",
        icon: ShieldHalf,
        needs: "crowdsec",
      },
      { to: "/threats", label: "Threats", icon: Radar },
      { to: "/rules", label: "Rules", icon: ListChecks },
      { to: "/blocked-ips", label: "Blocked IPs", icon: ShieldBan },
      { to: "/security", label: "Security", icon: ShieldAlert },
    ],
  },
  {
    group: "Hosting",
    items: [
      { to: "/sites", label: "Sites", icon: FolderUp },
      { to: "/apps", label: "Apps", icon: Boxes },
      { to: "/builds", label: "Builds", icon: Hammer },
    ],
  },
  {
    group: "HTTPS",
    items: [
      { to: "/certificates", label: "Certificates", icon: ShieldCheck },
      { to: "/dns-credentials", label: "DNS credentials", icon: FileKey2 },
    ],
  },
  {
    group: "Administration",
    items: [
      { to: "/tokens", label: "Tokens", icon: KeyRound },
      { to: "/audit", label: "Audit log", icon: ScrollText },
      { to: "/notifications", label: "Notifications", icon: Bell },
      { to: "/fleet", label: "Fleet", icon: Waypoints },
      { to: "/system", label: "System", icon: Gauge },
      { to: "/backups", label: "Backups", icon: ArchiveRestore },
      { to: "/config", label: "Export / import", icon: FileCode },
      { to: "/import", label: "Import", icon: Import },
      { to: "/settings", label: "Settings", icon: Settings },
      { to: "/api/docs", label: "API docs", icon: BookOpen, external: true },
    ],
  },
];

// Each nav group is drawn as a route: a thin line on the left, the current page is the lit segment with a node.
const itemClass = cn(
  "relative flex h-8 items-center gap-2.5 rounded-md pr-2 pl-3 text-[13.5px] text-muted transition-colors",
  "hover:bg-raised hover:text-ink [&_svg]:size-4 [&_svg]:shrink-0",
  "before:absolute before:inset-y-1 before:-left-px before:w-0.5 before:rounded-full",
  "after:absolute after:top-1/2 after:-left-[4.5px] after:size-2 after:-translate-y-1/2 after:rounded-full",
  "aria-[current=page]:font-medium aria-[current=page]:text-ink aria-[current=page]:before:bg-accent",
  "aria-[current=page]:after:bg-accent aria-[current=page]:after:ring-2 aria-[current=page]:after:ring-surface",
  "aria-[current=page]:[&_svg]:text-accent",
);

function Brand() {
  return (
    <Link
      to="/"
      className="flex items-center gap-2.5 rounded-md px-1 py-1"
      aria-label="npme dashboard"
    >
      {/* Mark: a request passing through the proxy node to a service. */}
      <svg viewBox="0 0 28 28" className="size-7 shrink-0" aria-hidden>
        <rect width="28" height="28" rx="7" className="fill-accent" />
        <path
          d="M6 14h16"
          className="stroke-accent-ink"
          strokeWidth="1.6"
          strokeLinecap="round"
          opacity=".55"
        />
        <circle
          cx="6.5"
          cy="14"
          r="2"
          className="fill-accent-ink"
          opacity=".7"
        />
        <circle cx="14" cy="14" r="3.6" className="fill-accent-ink" />
        <circle
          cx="21.5"
          cy="14"
          r="2"
          className="fill-accent-ink"
          opacity=".7"
        />
      </svg>
      <span className="leading-tight">
        <span className="block text-[15px] font-semibold tracking-tight">
          npme
        </span>
        <span className="block text-[11.5px] text-muted">
          nginx proxy manager
        </span>
      </span>
    </Link>
  );
}

function Nav({ onNavigate }: { onNavigate?: () => void }) {
  // The links carry the user's selection; never the instance of the page shown (a /i/<id>/… page).
  const selection = useSelection().chosen;
  const withInstance = (to: string) => withSelectionParam(to, selection);
  // The CrowdSec page shows when CrowdSec is on for the selected instance (All: on at least one).
  const crowdsec = useCrowdSecStates(useCan()("logs:read", "*"));
  const crowdsecOn =
    crowdsec.query.data?.some((s) => s.state !== "off") ?? false;
  return (
    <nav
      aria-label="Main"
      className="flex-1 space-y-5 overflow-y-auto px-3 py-4"
    >
      {nav.map(({ group, items: all }) => {
        const items = all.filter((i) => i.needs !== "crowdsec" || crowdsecOn);
        return (
          <div key={group}>
            <h2 className="mb-1.5 px-1 text-xs font-medium text-muted">
              {group}
            </h2>
            <ul className="ml-2 border-l border-line">
              {items.map(({ to, label, icon: Icon, external }) => (
                <li key={to}>
                  {external ? (
                    <a
                      href={to}
                      target="_blank"
                      rel="noreferrer noopener"
                      className={itemClass}
                      onClick={onNavigate}
                    >
                      <Icon aria-hidden />
                      {label}
                      <span className="sr-only"> (opens in a new tab)</span>
                    </a>
                  ) : (
                    <NavLink
                      to={withInstance(to)}
                      end={to === "/"}
                      className={itemClass}
                      onClick={onNavigate}
                    >
                      <Icon aria-hidden />
                      {label}
                    </NavLink>
                  )}
                </li>
              ))}
            </ul>
          </div>
        );
      })}
    </nav>
  );
}

const sponsorLinks = [
  { href: "https://github.com/sponsors/niclas3332", label: "GitHub Sponsors" },
  { href: "https://www.paypal.com/paypalme/niclas3332", label: "PayPal" },
];

function UserMenu({ me, compact }: { me: Me; compact?: boolean }) {
  const navigate = useNavigate();
  const theme = useTheme();
  const name = me.username ?? me.label;
  const logout = useMutation({
    mutationFn: () => api.POST("/api/v1/auth/logout"),
    // Even when the session was already gone, the user ends up logged out on /login with an empty cache.
    onSettled: () => {
      queryClient.clear();
      navigate("/login", { replace: true });
    },
  });
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button
          type="button"
          className={cn(
            "flex items-center gap-2.5 rounded-md text-left hover:bg-raised",
            compact ? "p-1" : "w-full px-2 py-1.5",
          )}
          aria-label={`Account menu for ${name}`}
        >
          <span className="grid size-7 shrink-0 place-items-center rounded-full bg-accent-soft text-[13px] font-semibold text-accent uppercase">
            {name.slice(0, 1)}
          </span>
          {!compact && (
            <>
              <span className="min-w-0 flex-1 truncate text-sm font-medium">
                {name}
              </span>
              <ChevronsUpDown className="size-4 text-muted" aria-hidden />
            </>
          )}
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent
        align={compact ? "end" : "start"}
        side={compact ? "bottom" : "top"}
        className="w-56"
      >
        <DropdownMenuLabel>Signed in as {name}</DropdownMenuLabel>
        <DropdownMenuItem onSelect={() => navigate("/account")}>
          <UserRound aria-hidden />
          Account
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuLabel>Theme</DropdownMenuLabel>
        <DropdownMenuRadioGroup
          value={theme}
          onValueChange={(v) => setTheme(v as Theme)}
        >
          {themeOptions.map(({ value, label, icon: Icon }) => (
            <DropdownMenuRadioItem
              key={value}
              value={value}
              onSelect={(e) => e.preventDefault()}
            >
              <Icon aria-hidden />
              {label}
            </DropdownMenuRadioItem>
          ))}
        </DropdownMenuRadioGroup>
        <DropdownMenuSeparator />
        <DropdownMenuLabel>Support npme</DropdownMenuLabel>
        {sponsorLinks.map(({ href, label }) => (
          <DropdownMenuItem key={href} asChild>
            <a href={href} target="_blank" rel="noreferrer noopener">
              <Heart aria-hidden />
              {label}
              <span className="sr-only"> (opens in a new tab)</span>
            </a>
          </DropdownMenuItem>
        ))}
        <DropdownMenuSeparator />
        <DropdownMenuItem
          onSelect={() => logout.mutate()}
          disabled={logout.isPending}
        >
          <LogOut aria-hidden />
          Log out
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

/** A thin line on every page of a managed instance. Only asked for with settings:write (the API needs it too). */
function ManagedBanner() {
  const can = useCan();
  const fleet = useFleet(can("settings:write"), true);
  const name = fleet.data?.managed?.controller_name;
  if (fleet.data?.role !== "managed" || !name) return null;
  return (
    <p className="mb-4 text-[13px] text-muted">
      Managed by{" "}
      <Link
        to="/fleet"
        className="font-medium text-ink underline underline-offset-2"
      >
        {name}
      </Link>
    </p>
  );
}

/** Sidebar navigation (top bar + slide-in menu below lg) around every page behind the login. */
export function AppShell({ me, children }: { me: Me; children: ReactNode }) {
  const [menuOpen, setMenuOpen] = useState(false);
  // After a client-side page change, screen readers and keyboard users start at the new page (not on the first load,
  // and not when only the query string changes, e.g. analytics filters).
  const { pathname } = useLocation();
  const mainRef = useRef<HTMLElement>(null);
  const shownPath = useRef(pathname);
  useEffect(() => {
    if (shownPath.current === pathname) return;
    shownPath.current = pathname;
    mainRef.current?.focus({ preventScroll: true });
  }, [pathname]);
  return (
    <div className="min-h-dvh lg:grid lg:grid-cols-[15rem_1fr]">
      <SelectionSync />
      <a
        href="#main"
        className="sr-only z-50 rounded-md bg-surface px-3 py-2 text-sm focus:not-sr-only focus:fixed focus:top-2 focus:left-2"
      >
        Skip to content
      </a>

      <aside className="sticky top-0 hidden h-dvh flex-col border-r border-line bg-surface lg:flex">
        <div className="px-3 pt-4">
          <Brand />
        </div>
        <InstanceSelector className="px-3 pt-3" />
        <Nav />
        <div className="border-t border-line p-2">
          <UserMenu me={me} />
        </div>
      </aside>

      <header className="sticky top-0 z-30 flex h-13 items-center gap-2 border-b border-line bg-surface/95 px-3 backdrop-blur lg:hidden">
        <Sheet open={menuOpen} onOpenChange={setMenuOpen}>
          <SheetTrigger asChild>
            <Button variant="ghost" size="icon" aria-label="Open menu">
              <Menu aria-hidden />
            </Button>
          </SheetTrigger>
          <SheetContent title="Menu">
            <div className="px-3 pt-4">
              <Brand />
            </div>
            <Nav onNavigate={() => setMenuOpen(false)} />
          </SheetContent>
        </Sheet>
        <div className="min-w-0 flex-1">
          <Brand />
        </div>
        <InstanceSelector className="w-36 shrink-0" />
        <UserMenu me={me} compact />
      </header>

      <main
        ref={mainRef}
        id="main"
        tabIndex={-1}
        className="min-w-0 px-4 py-6 outline-none sm:px-6 lg:px-10 lg:py-8"
      >
        <div className="mx-auto max-w-6xl">
          <ManagedBanner />
          <SelectionHint />
          {children}
        </div>
      </main>
    </div>
  );
}
