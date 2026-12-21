import type { ComponentType } from "react";
import { createBrowserRouter, type RouteObject } from "react-router";
import { setUnauthorizedHandler } from "./api/client";
import { queryClient } from "./api/queryClient";
import { NotFoundPage, RouteError } from "./components/RouteError";
import { AppLoading, RequireAuth } from "./features/auth/guards";
import { LoginPage } from "./features/auth/LoginPage";
import { SetupPage } from "./features/auth/SetupPage";
import { detailHandle, InstanceScope } from "./features/fleet/instance";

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

const errorElement = <RouteError />;

/** Component of a route that only matches a path for its parent page (tabs). */
function NoElement() {
  return null;
}

// Every route gets the error element, so a failing page keeps the shell and a stale chunk asks for a reload.
function withErrors(routes: RouteObject[]): RouteObject[] {
  return routes.map((r) => ({ ...r, errorElement, children: r.children && withErrors(r.children) }) as RouteObject);
}

/**
 * Detail pages of one object. They exist at the root (this instance) and under i/:instance (another fleet instance,
 * through the proxy; InstanceScope gives them the instance). List pages and their tabs (apps/runtimes,
 * apps/protections) read the user's selection instead. Each carries detailHandle (useIsDetailPage), except system:
 * /system at the root shows the selection (the whole fleet under All).
 */
const detailRoutes: RouteObject[] = ([
  { path: "hosts/new", lazy: page(() => import("./features/hosts/HostEditPage"), (m) => m.HostEditPage) },
  { path: "hosts/:id", lazy: page(() => import("./features/hosts/HostEditPage"), (m) => m.HostEditPage) },
  { path: "access-lists/new", lazy: page(() => import("./features/access-lists/AccessListEditPage"), (m) => m.AccessListEditPage) },
  { path: "access-lists/:id", lazy: page(() => import("./features/access-lists/AccessListEditPage"), (m) => m.AccessListEditPage) },
  { path: "sites/:id", lazy: page(() => import("./features/sites/SiteDetailPage"), (m) => m.SiteDetailPage) },
  { path: "sites/:id/deploy", lazy: page(() => import("./features/sites/SiteDetailPage"), (m) => m.SiteDetailPage) },
  { path: "sites/:id/git", lazy: page(() => import("./features/sites/SiteDetailPage"), (m) => m.SiteDetailPage) },
  { path: "sites/:id/settings", lazy: page(() => import("./features/sites/SiteDetailPage"), (m) => m.SiteDetailPage) },
  { path: "apps/:id", lazy: page(() => import("./features/apps/AppDetailPage"), (m) => m.AppDetailPage) },
  { path: "apps/:id/logs", lazy: page(() => import("./features/apps/AppDetailPage"), (m) => m.AppDetailPage) },
  { path: "apps/:id/versions", lazy: page(() => import("./features/apps/AppDetailPage"), (m) => m.AppDetailPage) },
  { path: "apps/:id/env", lazy: page(() => import("./features/apps/AppDetailPage"), (m) => m.AppDetailPage) },
  { path: "apps/:id/resources", lazy: page(() => import("./features/apps/AppDetailPage"), (m) => m.AppDetailPage) },
  { path: "apps/:id/git", lazy: page(() => import("./features/apps/AppDetailPage"), (m) => m.AppDetailPage) },
  { path: "apps/:id/settings", lazy: page(() => import("./features/apps/AppDetailPage"), (m) => m.AppDetailPage) },
  { path: "builds/:id", lazy: page(() => import("./features/builds/BuildDetailPage"), (m) => m.BuildDetailPage) },
  { path: "certificates/new", lazy: page(() => import("./features/certificates/CertificateNewPage"), (m) => m.CertificateNewPage) },
  { path: "certificates/:id", lazy: page(() => import("./features/certificates/CertificateDetailPage"), (m) => m.CertificateDetailPage) },
  { path: "uptime/monitors/new", lazy: page(() => import("./features/uptime/MonitorEditPage"), (m) => m.MonitorEditPage) },
  { path: "uptime/monitors/:id", lazy: page(() => import("./features/uptime/MonitorDetailPage"), (m) => m.MonitorDetailPage) },
  { path: "system", lazy: page(() => import("./features/system/SystemPage"), (m) => m.SystemPage) },
  { path: "uptime/monitors/:id/edit", lazy: page(() => import("./features/uptime/MonitorEditPage"), (m) => m.MonitorEditPage) },
  { path: "wizard", lazy: page(() => import("./features/wizard/WizardPage"), (m) => m.WizardPage) },
] as RouteObject[]).map((r) => (r.path === "system" ? r : { ...r, handle: detailHandle }));

export const router = createBrowserRouter(
  withErrors([
    { path: "/setup", Component: SetupPage },
    { path: "/login", Component: LoginPage },
    {
      Component: RequireAuth,
      // Rendered while the lazy page of the first URL loads.
      HydrateFallback: AppLoading,
      children: [
        { path: "oauth/consent", lazy: page(() => import("./features/oauth/ConsentPage"), (m) => m.ConsentPage) },
        { index: true, lazy: page(() => import("./features/dashboard/DashboardPage"), (m) => m.DashboardPage) },
        ...detailRoutes,
        { path: "i/:instance", Component: InstanceScope, children: detailRoutes },
        { path: "hosts", lazy: page(() => import("./features/hosts/HostsPage"), (m) => m.HostsPage) },
        { path: "access-lists", lazy: page(() => import("./features/access-lists/AccessListsPage"), (m) => m.AccessListsPage) },
        { path: "networks", lazy: page(() => import("./features/networks/NetworksPage"), (m) => m.NetworksPage) },
        { path: "dns", lazy: page(() => import("./features/dns/DNSPage"), (m) => m.DNSPage) },
        { path: "proxy-profiles", lazy: page(() => import("./features/proxy-profiles/ProxyProfilesPage"), (m) => m.ProxyProfilesPage) },
        { path: "blocked-ips", lazy: page(() => import("./features/scanner/BlockedIPsPage"), (m) => m.BlockedIPsPage) },
        { path: "rules", lazy: page(() => import("./features/rules/RulesPage"), (m) => m.RulesPage) },
        { path: "crowdsec", lazy: page(() => import("./features/crowdsec/CrowdSecPage"), (m) => m.CrowdSecPage) },
        { path: "threats", lazy: page(() => import("./features/threats/ThreatsPage"), (m) => m.ThreatsPage) },
        { path: "threats/address/:ip", lazy: page(() => import("./features/threats/AddressProfile"), (m) => m.AddressProfilePage) },
        { path: "sites", lazy: page(() => import("./features/sites/SitesPage"), (m) => m.SitesPage) },
        { path: "builds", lazy: page(() => import("./features/builds/BuildsPage"), (m) => m.BuildsPage) },
        { path: "security", lazy: page(() => import("./features/security/SecurityPage"), (m) => m.SecurityPage) },
        { path: "apps", lazy: page(() => import("./features/apps/AppsPage"), (m) => m.AppsPage) },
        { path: "apps/runtimes", lazy: page(() => import("./features/apps/AppsPage"), (m) => m.AppsPage) },
        { path: "apps/protections", lazy: page(() => import("./features/apps/AppsPage"), (m) => m.AppsPage) },
        { path: "certificates", lazy: page(() => import("./features/certificates/CertificatesPage"), (m) => m.CertificatesPage) },
        { path: "dns-credentials", lazy: page(() => import("./features/dns-credentials/DNSCredentialsPage"), (m) => m.DNSCredentialsPage) },
        { path: "analytics", lazy: page(() => import("./features/analytics/AnalyticsPage"), (m) => m.AnalyticsPage) },
        { path: "analytics/requests", lazy: page(() => import("./features/analytics/ExplorerPage"), (m) => m.ExplorerPage) },
        { path: "analytics/live", lazy: page(() => import("./features/analytics/LivePage"), (m) => m.LivePage) },
        { path: "uptime", lazy: page(() => import("./features/uptime/UptimePage"), (m) => m.UptimePage) },
        { path: "uptime/incidents", lazy: page(() => import("./features/uptime/UptimePage"), (m) => m.UptimePage) },
        { path: "uptime/status-pages", lazy: page(() => import("./features/uptime/UptimePage"), (m) => m.UptimePage) },
        { path: "uptime/settings", lazy: page(() => import("./features/uptime/UptimePage"), (m) => m.UptimePage) },
        { path: "errors", lazy: page(() => import("./features/errors/ErrorsPage"), (m) => m.ErrorsPage) },
        { path: "errors/raw", lazy: page(() => import("./features/errors/ErrorsPage"), (m) => m.ErrorsPage) },
        { path: "errors/incidents", lazy: page(() => import("./features/errors/ErrorsPage"), (m) => m.ErrorsPage) },
        { path: "errors/broken", lazy: page(() => import("./features/errors/ErrorsPage"), (m) => m.ErrorsPage) },
        { path: "fleet", lazy: page(() => import("./features/fleet/FleetPage"), (m) => m.FleetPage) },
        { path: "tokens", lazy: page(() => import("./features/tokens/TokensPage"), (m) => m.TokensPage) },
        { path: "audit", lazy: page(() => import("./features/audit/AuditPage"), (m) => m.AuditPage) },
        // One element for the three tabs (the page picks the tab from the path), so a tab change does not remount it.
        // The tab routes only match their paths; they render nothing (a leaf route needs a Component, else React Router
        // warns).
        {
          path: "notifications",
          lazy: page(() => import("./features/notifications/NotificationsPage"), (m) => m.NotificationsPage),
          children: [
            { index: true, Component: NoElement },
            { path: "rules", Component: NoElement },
            { path: "history", Component: NoElement },
          ],
        },
        { path: "backups", lazy: page(() => import("./features/backups/BackupsPage"), (m) => m.BackupsPage) },
        { path: "config", lazy: page(() => import("./features/config/ConfigPage"), (m) => m.ConfigPage) },
        { path: "import", lazy: page(() => import("./features/import/ImportPage"), (m) => m.ImportPage) },
        { path: "settings", lazy: page(() => import("./features/settings/SettingsPage"), (m) => m.SettingsPage) },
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
