import { Navigate, Outlet, useLocation } from "react-router";
import { ApiError } from "../../api/client";
import { AppShell } from "../../components/AppShell";
import { QueryState } from "../../components/QueryState";
import { Skeleton } from "../../components/ui/skeleton";
import { useMe } from "./useMe";

/** Shown while the user or the first lazy page loads. */
export function AppLoading() {
  return (
    <div className="grid min-h-dvh place-items-center" role="status" aria-label="Loading">
      <Skeleton className="h-2 w-40" />
    </div>
  );
}

/**
 * Layout of every page behind the login: loads the user, sends a 401 to /login?next=<this page> and, while the setup
 * wizard is in progress, every other page (except /account and the OAuth consent page) to /wizard.
 */
export function RequireAuth() {
  const me = useMe();
  const loc = useLocation();
  if (me.error instanceof ApiError && me.error.status === 401) {
    return <Navigate to={`/login?next=${encodeURIComponent(loc.pathname + loc.search)}`} replace />;
  }
  if (me.isPending) return <AppLoading />;
  if (me.isError) {
    return (
      <div className="mx-auto max-w-md px-4 py-16">
        <QueryState query={me}>{() => null}</QueryState>
      </div>
    );
  }
  // The OAuth consent page is a standalone page, not part of the app shell; the wizard does not take it over, so a
  // pending authorization request is not lost.
  if (loc.pathname.startsWith("/oauth/")) return <Outlet />;
  // While the setup wizard runs, every other page except the wizard and the account page leads to it.
  if (me.data.setup_wizard === "in_progress" && loc.pathname !== "/wizard" && loc.pathname !== "/account") {
    return <Navigate to="/wizard" replace />;
  }
  return (
    <AppShell me={me.data}>
      <Outlet />
    </AppShell>
  );
}
