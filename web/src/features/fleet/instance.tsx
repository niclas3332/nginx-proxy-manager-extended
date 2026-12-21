// The instance a page or row works on. null = this instance; an ID = another fleet instance, reached through the
// fleet proxy of this controller. Detail pages of another instance live under /i/<id>/…; list pages read the
// user's selection (selection.ts).
import type { Client } from "openapi-fetch";
import { useCallback, type ReactNode } from "react";
import { Outlet, useLocation, useMatches, useParams } from "react-router";
import { clientFor, instanceBase } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { paths } from "../../api/schema";
import { NotFoundPage } from "../../components/RouteError";
import { Badge } from "../../components/ui/badge";
import { Skeleton } from "../../components/ui/skeleton";
import { InstanceContext, useInstance, type InstanceRef } from "./context";
import {
  useFleetInstances,
  useSelection,
  type SelectorInstance,
} from "./lists";
import { withHint } from "./selection";
import { stateLabel, stateTone } from "./model";

export { selectionRef, useSelection, type Selection } from "./lists";

export { useInstance, type InstanceRef } from "./context";

/** Gives its children an instance: hooks below it (useApi, useInstance, useCan, useInstancePath) work on it. */
export function InstanceProvider({
  value,
  children,
}: {
  value: InstanceRef;
  children: ReactNode;
}) {
  return (
    <InstanceContext.Provider value={value}>
      {children}
    </InstanceContext.Provider>
  );
}

/** The API client of the current instance (the global api for this instance). */
export function useApi(): Client<paths> {
  return clientFor(useInstance());
}

/** Query key of an instance: this instance keeps the plain key, another one gets ["i", id, …key]. */
export function ikey(
  instance: InstanceRef,
  key: readonly unknown[],
): readonly unknown[] {
  return instance === null ? key : ["i", instance, ...key];
}

/**
 * Invalidates a key of an instance. For another instance also the plain key: the merged lists of every instance
 * live under it ([...key, "fleet", selection]).
 */
export async function invalidateFor(
  instance: InstanceRef,
  key: readonly unknown[],
): Promise<void> {
  await Promise.all([
    queryClient.invalidateQueries({ queryKey: ikey(instance, key) }),
    instance !== null && queryClient.invalidateQueries({ queryKey: key }),
  ]);
}

/** Page path on an instance: /i/<id><path> for another instance, path for this one. */
export function instancePath(instance: InstanceRef, path: string): string {
  return instance === null ? path : `/i/${encodeURIComponent(instance)}${path}`;
}

/** instancePath on the current instance. */
export function useInstancePath(): (path: string) => string {
  const instance = useInstance();
  return useCallback(
    (path: string) => instancePath(instance, path),
    [instance],
  );
}

/** Whether this instance is a controller with instances (the cached list-fleet-instances answer, as useFleetInstances). */
function onController(): boolean {
  const d = queryClient.getQueryData<{
    role?: string;
    instances?: unknown[] | null;
  }>(qk.fleetInstances);
  return d?.role === "controller" && (d.instances?.length ?? 0) > 0;
}

/**
 * Link to a list page with data of an instance. It never switches the selection: it carries the hint ?on=<id> (before
 * a #hash), and the page offers "Show <instance>" while the selection does not include it (SelectionHint).
 * undefined = no instance (the plain path); null = this instance: on a controller ?on=local, without a fleet the plain
 * path.
 */
export function listPath(
  instance: InstanceRef | undefined,
  path: string,
): string {
  if (instance === undefined) return path;
  const id = instance ?? (onController() ? "local" : null);
  if (id === null) return path;
  return withHint(path, id);
}

/** Route handle of the detail pages (router.tsx detailRoutes): the page shows one object of one instance. */
export const detailHandle = { detail: true } as const;

/** Whether the current page is a detail page (at the root for this instance, or under /i/<id>/). */
export function useIsDetailPage(): boolean {
  return useMatches().some(
    (m) => (m.handle as { detail?: boolean } | undefined)?.detail === true,
  );
}

/**
 * listPath on the current page: a row of another instance (inside its provider on a list page) hints at that instance;
 * a detail page of another instance (/i/<id>/…) links back plainly when the selection shows it (All or that instance),
 * else with the hint; a detail page of this instance hints at it unless All is selected; a list page of the selection
 * links to the plain path (the selection stays).
 */
export function useListPath(): (path: string) => string {
  const instance = useInstance();
  const chosen = useSelection().chosen;
  const all = chosen === "all";
  const detail = useIsDetailPage();
  const onPath = pathInstance(useLocation().pathname);
  // A detail page of another instance (/i/<id>/…) leads back to the user's own selection: plainly when it shows that
  // instance anyway (All or that instance), with the hint only when another instance is selected.
  const back =
    instance !== null && onPath === instance && (all || chosen === instance);
  const target = back
    ? undefined
    : instance !== null
      ? instance
      : detail && !all
        ? null
        : undefined;
  return useCallback((path: string) => listPath(target, path), [target]);
}

/** URL of an API path on an instance, for requests outside the client (EventSource, downloads). */
export function instanceUrl(instance: InstanceRef, apiPath: string): string {
  return instance === null ? apiPath : instanceBase(instance) + apiPath;
}

/** The instance of a /i/<id>/… page path, null on other paths. */
export function pathInstance(pathname: string): string | null {
  const m = /^\/i\/([^/]+)\//.exec(pathname);
  if (!m) return null;
  try {
    return decodeURIComponent(m[1]);
  } catch {
    // A malformed escape (/i/%zz/…) names no instance; the route then answers "page not found".
    return null;
  }
}

function InstanceHeader({
  inst,
  uiURL,
}: {
  inst: SelectorInstance;
  uiURL: string;
}) {
  const offline = inst.state === "offline" || inst.state === "connecting";
  return (
    <div className="mb-4 space-y-2">
      <p className="flex flex-wrap items-center gap-2 text-[13px] text-muted">
        <span>
          On <span className="font-medium text-ink">{inst.name}</span>
        </span>
        <Badge tone={stateTone(inst.state)} dot>
          {stateLabel(inst.state)}
        </Badge>
        {uiURL && (
          <a
            href={uiURL}
            target="_blank"
            rel="noreferrer noopener"
            className="underline underline-offset-2 hover:text-ink"
          >
            Open its own UI
            <span className="sr-only"> (opens in a new tab)</span>
          </a>
        )}
      </p>
      {offline && (
        <p
          role="status"
          className="rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-[13px]"
        >
          {inst.name} is offline: this page can neither load nor save until it
          is back.
        </p>
      )}
      {!offline && !inst.compatible && (
        <p
          role="status"
          className="rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-[13px]"
        >
          {inst.name} runs another npme version ({inst.version}): read-only from
          here until both run the same version.
        </p>
      )}
    </div>
  );
}

/**
 * Route component of i/:instance: the detail pages of another instance. Unknown ID (or no controller) → page not
 * found; otherwise the pages below work on that instance, under a line naming it and its state.
 */
export function InstanceScope() {
  const { instance = "" } = useParams();
  const fleet = useFleetInstances();
  if (fleet.loading) {
    return (
      <div role="status" aria-label="Loading">
        <Skeleton className="h-4 w-48" />
      </div>
    );
  }
  const inst = fleet.isController ? fleet.find(instance) : undefined;
  if (!inst) return <NotFoundPage />;
  return (
    <InstanceProvider value={inst.id}>
      <InstanceHeader inst={inst} uiURL={inst.ui_url} />
      <Outlet key={inst.id} />
    </InstanceProvider>
  );
}
