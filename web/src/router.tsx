import type { ComponentType } from "react";
import { createBrowserRouter, type RouteObject } from "react-router";
import { setUnauthorizedHandler } from "./api/client";
import { queryClient } from "./api/queryClient";
import { NotFoundPage, RouteError } from "./components/RouteError";
import { AppLoading, RequireAuth } from "./features/auth/guards";
import { LoginPage } from "./features/auth/LoginPage";
import { SetupPage } from "./features/auth/SetupPage";

/**
 * Lazy route for a feature page: each page is its own chunk, loaded on first visit.
 * React Router keeps route.lazy set when the import fails and then renders only the parent layout (an empty page,
 * not the errorElement). So a failed import becomes a component that throws the error during render, which the
 * route's errorElement (RouteError → "A new version is available") catches.
 */
function page<M>(load: () => Promise<M>, pick: (m: M) => ComponentType): RouteObject["lazy"] {
  return async () => {
    try {
      return { Component: pick(await load()) };
    } catch (e) {
      return {
        Component: () => {
          throw e;
        },
      };
    }
  };
}

const placeholder = (title: string): Pick<RouteObject, "lazy" | "handle"> => ({
  handle: { title },
  lazy: page(() => import("./features/PlaceholderPage"), (m) => m.PlaceholderPage),
});

const errorElement = <RouteError />;

// Every route gets the error element, so a failing page keeps the shell and a stale chunk asks for a reload.
function withErrors(routes: RouteObject[]): RouteObject[] {
  return routes.map((r) => ({ ...r, errorElement, children: r.children && withErrors(r.children) }) as RouteObject);
}

export const router = createBrowserRouter(
  withErrors([
    { path: "/setup", Component: SetupPage },
    { path: "/login", Component: LoginPage },
    {
      Component: RequireAuth,
      // Rendered while the lazy page of the first URL loads.
      HydrateFallback: AppLoading,
      children: [
        { index: true, ...placeholder("Dashboard") },
        { path: "hosts", lazy: page(() => import("./features/hosts/HostsPage"), (m) => m.HostsPage) },
        { path: "hosts/new", lazy: page(() => import("./features/hosts/HostEditPage"), (m) => m.HostEditPage) },
        { path: "hosts/:id", lazy: page(() => import("./features/hosts/HostEditPage"), (m) => m.HostEditPage) },
        { path: "access-lists", ...placeholder("Access lists") },
        { path: "networks", ...placeholder("Networks") },
        { path: "proxy-profiles", ...placeholder("Proxy profiles") },
        { path: "certificates", ...placeholder("Certificates") },
        { path: "dns-credentials", ...placeholder("DNS credentials") },
        { path: "analytics", ...placeholder("Analytics") },
        { path: "tokens", ...placeholder("Tokens") },
        { path: "audit", ...placeholder("Audit log") },
        { path: "settings", ...placeholder("Settings") },
        { path: "account", lazy: page(() => import("./features/auth/AccountPage"), (m) => m.AccountPage) },
        { path: "*", Component: NotFoundPage },
      ],
    },
  ]),
);

// A 401 outside login/setup means the session ended (expired, logged out in another tab, password changed elsewhere):
// drop all cached data and go to the login, which returns here afterwards.
setUnauthorizedHandler(() => {
  queryClient.clear();
  const { pathname, search } = router.state.location;
  if (pathname === "/login" || pathname === "/setup") return;
  void router.navigate(`/login?next=${encodeURIComponent(pathname + search)}`, { replace: true });
});
