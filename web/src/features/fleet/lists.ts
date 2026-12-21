// Fleet data hooks of the list pages: the instance list of the selector, the selection (selection.ts) and the merged
// lists of every instance (get-fleet-list, get-fleet-live). Without a controller role every hook behaves like the
// plain local query.
import {
  keepPreviousData,
  useInfiniteQuery,
  useQuery,
  type QueryKey,
  type UseInfiniteQueryResult,
  type UseQueryOptions,
  type UseQueryResult,
} from "@tanstack/react-query";
import { useCallback, useMemo, useState } from "react";
import { api, unwrap } from "../../api/client";
import { queryClient } from "../../api/queryClient";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { useMe } from "../auth/useMe";
import type { InstanceRef } from "./context";
import { distinctLabels, instanceHint } from "./fleetGroup";
import { nextHint, setSelection, useHint, useStoredSelection, viewSelection, type Selection } from "./selection";
import { awaitingFirstAnswer, loadMoreState, mergeTagged, nextCursors, pageSources, refOf, visibleMerged, type ListInstance, type PageEntry, type Tagged } from "./merge";

export { rowKey, type ListInstance, type Tagged } from "./merge";

/** The cached list operations of get-fleet-list (internal/fleet/cache.go CachedOps). */
export type CachedOpId =
  | "list-hosts"
  | "list-certificates"
  | "list-dns-credentials"
  | "list-access-lists"
  | "list-networks"
  | "list-proxy-profiles"
  | "list-sites"
  | "list-apps"
  | "list-git-sources"
  | "list-builds"
  | "list-uptime-monitors"
  | "list-status-pages"
  | "list-notification-channels"
  | "list-notification-rules"
  | "list-scanner-blocks"
  | "list-error-incidents"
  | "get-security-overview";

/** The live operations of get-fleet-live (internal/fleet/live.go LiveOps) and their paths on one instance. */
const livePaths = {
  "get-analytics-summary": "/api/v1/analytics/summary",
  "get-analytics-timeseries": "/api/v1/analytics/timeseries",
  "get-analytics-top": "/api/v1/analytics/top/{dimension}",
  "get-analytics-values": "/api/v1/analytics/values/{dimension}",
  "get-analytics-split": "/api/v1/analytics/split",
  "list-analytics-requests": "/api/v1/analytics/requests",
  "list-audit": "/api/v1/audit",
  "list-errors": "/api/v1/errors",
  "list-error-groups": "/api/v1/errors/groups",
  "get-error-timeseries": "/api/v1/errors/timeseries",
  "list-notification-events": "/api/v1/notifications/events",
  "list-security-findings": "/api/v1/security/findings",
  "list-uptime-incidents": "/api/v1/uptime/incidents",
  "get-uptime-overview": "/api/v1/uptime/overview",
  "get-scanner-status": "/api/v1/scanner/status",
  "get-scanner-rules": "/api/v1/scanner/rules",
  "list-scanner-blocks": "/api/v1/scanner/blocks",
  "check-ip-block": "/api/v1/scanner/check",
  "list-crowdsec-decisions": "/api/v1/crowdsec/decisions",
  "get-crowdsec-status": "/api/v1/crowdsec/status",
  "get-crowdsec-analytics": "/api/v1/crowdsec/analytics",
  "list-crowdsec-history": "/api/v1/crowdsec/history",
  "list-scanner-allow-list": "/api/v1/scanner/allow-list",
  "list-tokens": "/api/v1/tokens",
  "list-builds": "/api/v1/builds",
  "list-error-incidents": "/api/v1/errors/incidents",
  "list-broken-endpoints": "/api/v1/errors/broken",
  "get-apps-system": "/api/v1/system/apps",
  "list-runtimes": "/api/v1/runtimes",
  "get-sites-settings": "/api/v1/settings/sites",
  "get-uptime-settings": "/api/v1/settings/uptime",
  "list-backups": "/api/v1/backups",
  "get-backup-settings": "/api/v1/settings/backups",
  "list-orphaned-apps": "/api/v1/backups/orphaned-apps",
  "get-notification-settings": "/api/v1/settings/notifications",
  "list-proxy-profile-suggestions": "/api/v1/proxy-profiles/suggestions",
  "list-domain-expiry": "/api/v1/domains/expiry",
  "get-system-status": "/api/v1/system/status",
  "get-system-history": "/api/v1/system/history",
  "get-threats": "/api/v1/threats",
  "list-threat-addresses": "/api/v1/threats/addresses",
  "get-threat-address": "/api/v1/threats/addresses/{ip}",
  "get-honeypot-stats": "/api/v1/honeypots/stats",
  "nginx-status": "/api/v1/nginx/status",
  "list-analytics-segments": "/api/v1/analytics/segments",
  "get-admin-port-settings": "/api/v1/settings/admin-port",
  "get-analytics-settings": "/api/v1/settings/analytics",
  "get-apps-settings": "/api/v1/settings/apps",
  "get-build-settings": "/api/v1/settings/builds",
  "get-crowdsec-settings": "/api/v1/settings/crowdsec",
  "get-domain-expiry-settings": "/api/v1/settings/domains",
  "get-error-settings": "/api/v1/settings/errors",
  "get-oauth-settings": "/api/v1/settings/oauth",
  "get-oidc-settings": "/api/v1/settings/oidc",
  "get-scanner-settings": "/api/v1/settings/scanner",
  "get-block-responses": "/api/v1/settings/responses",
  "get-security-settings": "/api/v1/settings/security",
  "get-lan-address-settings": "/api/v1/settings/lan-addresses",
  "list-oauth-clients": "/api/v1/oauth/clients",
  "list-dns-zones": "/api/v1/dns/zones",
  "list-dns-records": "/api/v1/dns/records",
} as const;

export type LiveOpId = keyof typeof livePaths;

/** The path of a live operation on one instance. */
export const livePath = (op: LiveOpId): string => livePaths[op];

/** Query parameters of a live operation; a list is a repeated parameter (analytics filter=). */
export type LiveQuery = Record<string, string | string[]>;

export type SelectorInstance = components["schemas"]["FleetSelectorInstance"];
type FleetEntries = components["schemas"]["FleetEntriesOutputBody"];
type FleetEntry = components["schemas"]["FleetEntryBody"];

/**
 * The instances of the selector (list-fleet-instances). isController = role controller with at least one instance
 * the caller may see; without it the pages show only this instance, as without a fleet. Asked only by users with a
 * grant on all resources (the API answers everyone else with no instances), at most once a minute (no refetch on
 * window focus); on a controller with instances every 30 s for the state dots, on one without every 60 s, never
 * otherwise (fleet changes refresh it through the fleet key prefix). loading = asked and not answered yet.
 */
export function useFleetInstances() {
  const enabled = useMe().data?.grants?.some((g) => g.kind === "*") ?? false;
  const query = useQuery({
    queryKey: qk.fleetInstances,
    queryFn: async () => unwrap(await api.GET("/api/v1/fleet/instances")),
    enabled,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    refetchInterval: (q) => {
      const d = q.state.data;
      if (d?.role !== "controller") return false;
      return d.instances?.length ? 30_000 : 60_000;
    },
  });
  const data = query.data;
  return useMemo(() => {
    const instances = data?.instances ?? [];
    const byId = new Map(instances.map((i) => [i.id, i]));
    const localName = data?.local.name || "This instance";
    const labels = distinctLabels([
      { key: "local", name: localName, hint: "this controller" },
      ...instances.map((i) => ({ key: i.id, name: i.name, hint: instanceHint(i.ui_url, i.id) })),
    ]);
    return {
      query,
      loading: enabled && query.isPending,
      isController: data?.role === "controller" && instances.length > 0,
      localName,
      instances,
      /** The instance with this ID, undefined when unknown. */
      find: (id: string) => byId.get(id),
      /** Display name of an instance reference (null = this instance); a name two instances share gets the host of its UI (or "this controller") added. */
      nameOf: (ref: InstanceRef) => labels.get(ref ?? "local") ?? (ref === null ? localName : (byId.get(ref)?.name ?? ref)),
    };
    // query is a new object on every render; data and status are what the result depends on.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data, query.status, enabled]);
}

export type { Selection } from "./selection";

/**
 * The selection of a page. chosen = the user's choice (selection.ts; ?instance= of the first URL, then only the
 * selector, the instance tabs and explicit switch buttons change it, never a link). value = what the page shows: the
 * chosen selection, or under All the instance of a hint of this page (?on=, the removable "Instance is <name>" filter
 * of SelectionHint; viewSelection); hint = that instance, else null. Unknown = all; without a controller role always
 * all. pending = the instance list is still loading (the list hooks wait instead of fetching this instance first and
 * the merged list right after). set changes the chosen selection (explicit controls only).
 */
export function useSelection(): { value: Selection; chosen: Selection; hint: string | null; pending: boolean; set: (v: Selection) => void } {
  const raw = useStoredSelection();
  const h = useHint();
  const fleet = useFleetInstances();
  const pending = fleet.loading;
  let chosen: Selection = "all";
  if (pending && raw !== "all") chosen = raw;
  else if (fleet.isController && (raw === "local" || fleet.find(raw))) chosen = raw;
  const known = (on: string) => fleet.isController && (on === "local" || fleet.find(on) !== undefined);
  // The hint of the URL counts at once (SelectionSync stores it only after the render, which would load All first).
  const loc = typeof window === "undefined" ? { pathname: "", search: "" } : window.location;
  const value = pending ? chosen : viewSelection(chosen, nextHint(loc.search, loc.pathname, h), loc.pathname, known);
  return { value, chosen, hint: value !== chosen ? value : null, pending, set: setSelection };
}

/** The instance of a selection: local → null, an ID → the ID, all → undefined (no single instance). */
export function selectionRef(v: Selection): InstanceRef | undefined {
  if (v === "all") return undefined;
  return v === "local" ? null : v;
}

/**
 * Display name of an entry of a fleet answer: the instance's name, with the host of its UI (or "this controller")
 * when two instances share the name (distinctLabels over the cached instance list).
 */
function entryName(e: { id: string; name: string }): string {
  const d = queryClient.getQueryData<components["schemas"]["FleetInstancesOutputBody"]>(qk.fleetInstances);
  if (!d?.instances?.length) return e.name;
  const labels = distinctLabels([
    { key: "local", name: d.local.name || "This instance", hint: "this controller" },
    ...d.instances.map((i) => ({ key: i.id, name: i.name, hint: instanceHint(i.ui_url, i.id) })),
  ]);
  return labels.get(e.id) ?? e.name;
}

function listInstance(e: FleetEntry, error?: string): ListInstance {
  return {
    ref: refOf(e.id),
    id: e.id,
    name: entryName(e),
    state: e.state,
    fetchedAt: e.fetched_at,
    error: error ?? e.error,
    stale: e.stale,
    asOf: e.as_of,
  };
}

/** Wait before asking again while an instance is pending (the controller's fetch goes on in the background). */
const pendingRefetch = 2_000;

/** Some instance has not answered within the controller's budget and has nothing cached (state pending). */
const anyPending = (instances: { state: string }[] | undefined) => (instances ?? []).some((i) => i.state === "pending");

/** Some connected instance answered with its last data (stale): the controller's fetch goes on. */
const anyStale = (instances: { state: string; stale?: boolean }[] | undefined) =>
  (instances ?? []).some((i) => i.stale === true && i.state !== "offline");

/** How many answers in a row with a stale instance are asked again after pendingRefetch. */
const staleRetries = 3;
/** Per query: the answer (dataUpdatedAt) last counted and the number of stale answers in a row. */
const staleTries = new WeakMap<object, { at: number; n: number }>();

/**
 * pendingRefetch while an instance is pending, and for up to staleRetries answers in a row while a connected
 * instance is stale (the banner says "updating"); else undefined (the page's own interval). q is the query.
 */
function soonInterval(q: object, updatedAt: number, instances: { state: string; stale?: boolean }[] | undefined): number | undefined {
  if (anyPending(instances)) return pendingRefetch;
  if (!anyStale(instances)) {
    staleTries.delete(q);
    return undefined;
  }
  let t = staleTries.get(q);
  if (!t || t.at !== updatedAt) {
    t = { at: updatedAt, n: (t?.n ?? 0) + 1 };
    staleTries.set(q, t);
  }
  return t.n <= staleRetries ? pendingRefetch : undefined;
}

/** waiting: no instance gave data yet and one is still on its way (awaitingFirstAnswer). */
type Merged<T> = { items: Tagged<T>[]; instances: ListInstance[]; waiting: boolean };

/** Items of every entry with a body (tagged with its instance) and the state of every entry. */
export function toMerged<T>(body: FleetEntries, pick: (body: unknown) => T[]): Merged<T> {
  const instances: ListInstance[] = [];
  const parts: { ref: InstanceRef; name: string; items: T[] }[] = [];
  const answers: { state: string; error?: string; answered: boolean }[] = [];
  for (const e of body.instances ?? []) {
    let error: string | undefined;
    let answered = false;
    if (e.body !== undefined && e.body !== null) {
      try {
        parts.push({ ref: refOf(e.id), name: entryName(e), items: pick(e.body) ?? [] });
        answered = true;
      } catch {
        // An instance of another version may answer in another shape.
        error = "invalid_answer";
      }
    }
    const inst = listInstance(e, error);
    instances.push(inst);
    answers.push({ state: inst.state, error: inst.error, answered });
  }
  return { items: mergeTagged(parts), instances, waiting: awaitingFirstAnswer(answers) };
}

const selectItems = <T>(d: Merged<T>) => d.items;
const selectStates = <T>(d: Merged<T>) => ({ instances: d.instances, waiting: d.waiting });

type ListResult<T> = { query: UseQueryResult<Tagged<T>[]>; instances: ListInstance[] | null };

/**
 * The result of a fleet query whose answer has no data yet (awaitingFirstAnswer): pending without data, so a page
 * shows its loading state (and InstanceBanners the waiting instances) instead of an empty list or a card that reads
 * undefined. The query's own interval asks again (2 s for pending live answers, 10 s for lists).
 */
export function asPending<R extends { isFetching: boolean }>(result: R): R {
  return { ...result, data: undefined, status: "pending", isPending: true, isSuccess: false, isLoading: result.isFetching, isPlaceholderData: false };
}

/**
 * A list of every instance. Not a controller: the local query exactly as before (same key and cache, rows tagged
 * with this instance), instances null. Controller: get-fleet-list of the selection under key
 * [...local.queryKey, "fleet", selection], refetched every 10 s; items of every entry with a body, instances = the
 * state of every entry (for InstanceBanners). local must not set enabled or select (pass enabled here). selection
 * replaces the page's selection (a picker that lists every instance).
 */
export function useMergedList<T, K extends QueryKey = QueryKey>(o: {
  op: CachedOpId;
  local: UseQueryOptions<T[], Error, T[], K>;
  pick: (body: unknown) => T[];
  enabled?: boolean;
  selection?: Selection;
}): ListResult<T> {
  const fleet = useFleetInstances();
  const sel = useSelection();
  const remote = fleet.isController;
  const enabled = o.enabled !== false && !sel.pending;
  const { localName } = fleet;
  const tagLocal = useCallback(
    (items: T[]) => items.map((x) => ({ ...x, _instance: null, _instanceName: localName })),
    [localName],
  );
  const selected = o.selection ?? sel.value;
  const fleetKey = [...o.local.queryKey, "fleet", selected];
  const { op, pick } = o;
  const fleetFn = async ({ signal }: { signal: AbortSignal }): Promise<Merged<T>> => {
    const query = selected === "all" ? {} : { instance: selected };
    const body = unwrap(await api.GET("/api/v1/fleet/lists/{operation}", { params: { path: { operation: op }, query }, signal }));
    return toMerged(body, pick);
  };
  const options = remote
    ? { queryKey: fleetKey, queryFn: fleetFn, select: selectItems<T>, refetchInterval: 10_000, enabled }
    : { ...o.local, select: tagLocal, enabled };
  const query = useQuery(options as unknown as UseQueryOptions<unknown, Error, Tagged<T>[], QueryKey>);
  // Second observer of the same query (same key and function, so one fetch): it selects the instance states.
  const states = useQuery({
    queryKey: fleetKey,
    queryFn: fleetFn,
    select: selectStates<T>,
    refetchInterval: 10_000,
    enabled: remote && enabled,
  });
  const waiting = remote && states.data?.waiting === true && !query.isPlaceholderData;
  return { query: waiting ? asPending(query) : query, instances: remote ? (states.data?.instances ?? null) : null };
}

type GetFn = (
  path: string,
  init: { params: { query: LiveQuery; path?: Record<string, string> }; signal?: AbortSignal },
) => Promise<{ data?: unknown; error?: unknown; response: Response }>;

/**
 * GET of a live operation on this instance (the path the page would call without a fleet). A path parameter
 * ({dimension}, {ip}) comes from the query parameter of the same name, as get-fleet-live takes it.
 */
async function getLocal(op: LiveOpId, query: LiveQuery, signal: AbortSignal): Promise<unknown> {
  const get = api.GET as unknown as GetFn;
  const names = [...livePaths[op].matchAll(/\{(\w+)\}/g)].map((m) => m[1]);
  if (names.length === 0) return unwrap(await get(livePaths[op], { params: { query }, signal }));
  const rest: LiveQuery = { ...query };
  const path: Record<string, string> = {};
  for (const n of names) {
    const v = rest[n];
    path[n] = typeof v === "string" ? v : "";
    delete rest[n];
  }
  return unwrap(await get(livePaths[op], { params: { query: rest, path }, signal }));
}

async function getLive(op: LiveOpId, sel: Selection, query: LiveQuery, signal: AbortSignal, cursors?: Record<string, string>) {
  const q: LiveQuery = { ...query };
  if (sel !== "all") q.instance = sel;
  if (cursors) q.cursors = JSON.stringify(cursors);
  const get = api.GET as unknown as GetFn;
  return unwrap(await get("/api/v1/fleet/live/{operation}", { params: { path: { operation: op }, query: q }, signal })) as FleetEntries;
}

/**
 * A live read of every instance, one page (summary, timeseries, top lists, overviews, findings). pick turns one
 * instance's answer into items (for a summary: [body]). Not a controller: the operation's own path on this instance
 * under key opts.key (default ["fleet-live", op, query]), so a page keeps its cache key; controller: get-fleet-live of
 * the selection (opts.selection narrows it) under [...key, "fleet", selection]. get-analytics-top and get-analytics-values take their dimension as query.dimension,
 * get-threat-address its address as query.ip.
 */
export function useLiveFleet<T>(
  op: LiveOpId,
  query: LiveQuery,
  pick: (body: unknown) => T[],
  opts: { key?: readonly unknown[]; enabled?: boolean; refetchInterval?: number | false | ((q: { state: { error: Error | null } }) => number | false); selection?: Selection; retry?: (failureCount: number, error: Error) => boolean; keepPrevious?: boolean; staleTime?: number } = {},
): ListResult<T> {
  const fleet = useFleetInstances();
  const sel = useSelection();
  const remote = fleet.isController;
  const enabled = opts.enabled !== false && !sel.pending;
  const base = opts.key ?? ["fleet-live", op, query];
  // opts.selection narrows the page's selection (a host filter that names one instance).
  const selected = opts.selection ?? sel.value;
  const fleetKey = [...base, "fleet", selected];
  const { localName } = fleet;
  const selectLocal = useCallback(
    (body: unknown) => (pick(body) ?? []).map((x) => ({ ...x, _instance: null, _instanceName: localName })),
    [pick, localName],
  );
  const fleetFn = async ({ signal }: { signal: AbortSignal }): Promise<Merged<T>> => toMerged(await getLive(op, selected, query, signal), pick);
  // retry and keepPrevious: reports that answer analytics_unavailable once and keep the old answer on screen.
  const extra = { retry: opts.retry, placeholderData: opts.keepPrevious ? keepPreviousData : undefined, staleTime: opts.staleTime };
  // A pending (or, a few times, a stale) instance is asked again soon; otherwise the page's own interval.
  const pageInterval = opts.refetchInterval;
  const fleetInterval = (q: { state: { data?: unknown; dataUpdatedAt: number; error: Error | null } }) =>
    soonInterval(q, q.state.dataUpdatedAt, (q.state.data as Merged<T> | undefined)?.instances) ??
    (typeof pageInterval === "function" ? pageInterval(q) : pageInterval);
  const options = remote
    ? { queryKey: fleetKey, queryFn: fleetFn, select: selectItems<T>, refetchInterval: fleetInterval, enabled, ...extra }
    : {
        queryKey: base,
        queryFn: ({ signal }: { signal: AbortSignal }) => getLocal(op, query, signal),
        select: selectLocal,
        refetchInterval: opts.refetchInterval,
        enabled,
        ...extra,
      };
  const result = useQuery(options as unknown as UseQueryOptions<unknown, Error, Tagged<T>[], QueryKey>);
  // Second observer of the same query (same key and function, so one fetch): it selects the instance states.
  const states = useQuery({
    queryKey: fleetKey,
    queryFn: fleetFn,
    select: selectStates<T>,
    refetchInterval: fleetInterval,
    enabled: remote && enabled,
    ...extra,
  });
  const waiting = remote && states.data?.waiting === true && !result.isPlaceholderData;
  return { query: waiting ? asPending(result) : result, instances: remote ? (states.data?.instances ?? null) : null };
}

type LivePage<T> = { entries: PageEntry<T>[] };

/** The entries of every loaded page. */
const pageEntries = <T,>(pages: LivePage<T>[] | undefined) => (pages ?? []).flatMap((p) => p.entries);

/**
 * One page of a paged live list. selection null = not a controller: the operation's own path on this instance with
 * cursor= (cursors.local). cursors null = the first page; otherwise only the instances with a key are asked.
 */
async function fetchLivePage<T>(
  op: LiveOpId,
  selection: Selection | null,
  query: LiveQuery,
  cursors: Record<string, string> | null,
  signal: AbortSignal,
  pick: (body: unknown) => T[],
  localName: string,
): Promise<LivePage<T>> {
  if (selection === null) {
    const cursor = cursors?.local;
    if (cursors && !cursor) return { entries: [] };
    const body = await getLocal(op, cursor ? { ...query, cursor } : query, signal);
    const next = (body as { next_cursor?: string } | null)?.next_cursor ?? "";
    const hidden = (body as { hidden?: boolean } | null)?.hidden === true;
    return { entries: [{ id: "local", name: localName, state: "online", ok: true, items: pick(body) ?? [], next, hidden }] };
  }
  const body = await getLive(op, selection, query, signal, cursors ?? undefined);
  return {
    entries: (body.instances ?? []).map((e) => {
      const ok = e.body !== undefined && e.body !== null;
      let items: T[] = [];
      let error = e.error;
      if (ok) {
        try {
          items = pick(e.body) ?? [];
        } catch {
          error = "invalid_answer";
        }
      }
      const next = ok ? ((e.body as { next_cursor?: string }).next_cursor ?? "") : "";
      const hidden = ok && (e.body as { hidden?: boolean }).hidden === true;
      return { id: e.id, name: entryName(e), state: e.state, error, ok: ok && error === e.error, items, next, hidden, stale: e.stale, asOf: e.as_of };
    }),
  };
}

/**
 * A paged live list of every instance (audit, notification history, error rows, uptime incidents, requests), newest
 * first. The first page asks every selected instance; "Load more" (loadMore) asks only the instances whose rows are
 * all shown and that have more (cursors map of get-fleet-live), so rows appear in time order (visibleMerged). Not a
 * controller: the operation's own path with cursor= on this instance. Key [...opts.key, "fleet-pages", selection].
 */
export function useLivePages<T>(
  op: LiveOpId,
  query: LiveQuery,
  pick: (body: unknown) => T[],
  time: (x: T) => number,
  opts: {
    key?: readonly unknown[];
    enabled?: boolean;
    refetchInterval?: number | false | ((loadedPages: number) => number | false);
    selection?: Selection;
    retry?: (failureCount: number, error: Error) => boolean;
    keepPrevious?: boolean;
  } = {},
): {
  query: UseInfiniteQueryResult<{ pages: LivePage<T>[] }>;
  items: Tagged<T>[];
  instances: ListInstance[] | null;
  hasMore: boolean;
  loadMore: () => void;
  loadingMore: boolean;
  /** Some answer says hidden: true (analytics: a traffic class was left out). */
  hidden: boolean;
} {
  const fleet = useFleetInstances();
  const sel = useSelection();
  const remote = fleet.isController;
  const selection: Selection = remote ? (opts.selection ?? sel.value) : "local";
  const { localName } = fleet;
  const ri = opts.refetchInterval;
  const result = useInfiniteQuery({
    queryKey: [...(opts.key ?? ["fleet-live", op, query]), "fleet-pages", selection],
    initialPageParam: null as Record<string, string> | null,
    queryFn: ({ pageParam, signal }) => fetchLivePage(op, remote ? selection : null, query, pageParam, signal, pick, localName),
    getNextPageParam: (_last, all) => nextCursors(pageSources(all.map((p) => p.entries)), time),
    refetchInterval: (q) =>
      soonInterval(q, q.state.dataUpdatedAt, pageEntries(q.state.data?.pages)) ??
      (typeof ri === "function" ? ri(q.state.data?.pages.length ?? 0) : ri),
    retry: opts.retry,
    placeholderData: opts.keepPrevious ? keepPreviousData : undefined,
    enabled: opts.enabled !== false && !sel.pending,
  });
  const pages = result.data?.pages;
  const merged = useMemo(() => {
    const sources = pageSources((pages ?? []).map((p) => p.entries));
    return {
      items: visibleMerged(sources, time),
      instances: sources.map((s) => ({ ref: s.ref, id: s.id, name: s.name, state: s.state, error: s.error, stale: s.stale, asOf: s.asOf })),
    };
    // time is a pure accessor; a new function per render must not recompute the merge.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pages]);
  const { fetchNextPage } = result;
  const loadMore = useCallback(() => void fetchNextPage(), [fetchNextPage]);
  // No instance gave a first page yet and one is still on its way: pending, not an empty list.
  const first = pages?.[0]?.entries;
  const waiting = remote && !result.isPlaceholderData && first !== undefined && awaitingFirstAnswer(first.map((e) => ({ state: e.state, error: e.error, answered: e.ok })));
  return {
    query: waiting ? asPending(result) : result,
    items: merged.items,
    instances: remote ? merged.instances : null,
    hasMore: waiting ? false : result.hasNextPage,
    loadMore,
    loadingMore: result.isFetchingNextPage,
    hidden: (pages ?? []).some((p) => p.entries.some((e) => e.hidden)),
  };
}

/**
 * "Load more" after a first page that the page shows from elsewhere (a cached list of every instance). start = each
 * instance's next_cursor of that first page ("local" for this instance; empty or absent = it has no more). The first
 * loadMore takes a snapshot of start (a refetched first page moves its cursors; the loaded pages keep theirs) and
 * asks those instances; later calls ask only the instances whose loaded rows are all shown (loadMoreState). items =
 * the loaded rows that can be shown now, newest first; the page adds them to its first page. Loaded pages are not
 * refetched on a timer; an invalidation of opts.key refetches them. Key [...opts.key, "more", selection, snapshot].
 */
export function useLoadMore<T>(
  op: LiveOpId,
  start: Record<string, string>,
  query: Record<string, string>,
  pick: (body: unknown) => T[],
  time: (x: T) => number,
  opts: { key?: readonly unknown[] } = {},
): { items: Tagged<T>[]; loadMore: () => void; hasMore: boolean; pending: boolean; instances: ListInstance[] | null; error: Error | null } {
  const fleet = useFleetInstances();
  const sel = useSelection();
  const remote = fleet.isController;
  const selection: Selection = remote ? sel.value : "local";
  const { localName } = fleet;
  const [from, setFrom] = useState<Record<string, string> | null>(null);
  const result = useInfiniteQuery({
    queryKey: [...(opts.key ?? ["fleet-live", op, query]), "more", selection, from],
    initialPageParam: from ?? {},
    queryFn: ({ pageParam, signal }) => fetchLivePage(op, remote ? selection : null, query, pageParam, signal, pick, localName),
    getNextPageParam: (_last, all) => loadMoreState(from ?? {}, all.map((p) => p.entries), time).next,
    enabled: from !== null && !sel.pending,
    refetchOnWindowFocus: false,
    staleTime: Infinity,
    refetchInterval: (q) => soonInterval(q, q.state.dataUpdatedAt, pageEntries(q.state.data?.pages)) ?? false,
  });
  const pages = result.data?.pages;
  const merged = useMemo(() => {
    const { sources } = loadMoreState(from ?? {}, (pages ?? []).map((p) => p.entries), time);
    return {
      items: from === null ? [] : visibleMerged(sources, time),
      instances: sources
        .filter((s) => s.name !== "")
        .map((s) => ({ ref: s.ref, id: s.id, name: s.name, state: s.state, error: s.error, stale: s.stale, asOf: s.asOf })),
    };
    // time is a pure accessor; a new function per render must not recompute the merge.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pages, from]);
  const { data, isError, fetchNextPage, refetch } = result;
  const loadMore = useCallback(() => {
    if (from === null) setFrom({ ...start });
    else if (!data) void refetch();
    else void fetchNextPage();
  }, [from, start, data, refetch, fetchNextPage]);
  let hasMore: boolean;
  if (from === null) hasMore = Object.values(start).some((c) => c !== "");
  else hasMore = data ? result.hasNextPage : isError;
  return {
    items: merged.items,
    loadMore,
    hasMore,
    pending: from !== null && result.isFetching,
    instances: remote ? merged.instances : null,
    error: result.error,
  };
}

/** The query result with another data (the merge of the items a page works on); status flags stay those of the query. */
export function withData<T, D>(query: UseQueryResult<T>, data: D | undefined): UseQueryResult<D> {
  return { ...query, data } as unknown as UseQueryResult<D>;
}
