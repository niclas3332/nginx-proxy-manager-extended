import { keepPreviousData, useQuery, type QueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import { api, clientFor, unwrap } from "../../api/client";
import type { components } from "../../api/schema";
import { useCan } from "../auth/useMe";
import type { InstanceRef } from "../fleet/instance";
import { selectionRef, useFleetInstances, useSelection, type Selection } from "../fleet/lists";
import { refOf } from "../fleet/merge";
import { validAddress } from "./conds";

// Block state of the addresses and user agents a page shows (badges "Blocked", "Was blocked", "Blocked UA"): one
// check-ip-blocks call (POST /api/v1/scanner/check) per page or visible table; under All on a controller the call
// goes through post-fleet-live and each row reads the answer of its own instance.

/** Most addresses (and most user agents) of one call. */
export const MAX_LOOKUP = 500;
/** Longest user agent the call takes. */
export const MAX_UA_LEN = 1024;

/** One block that covers (or covered) an address. until 0 = until unblocked; ended_at 0 = active. */
export type BlockSource = { kind: "scanner" | "fleet" | "crowdsec" | (string & {}); reason: string; id: string | number; until: number; ended_at: number };
export type IPBlock = { ip: string; state: "blocked" | "was_blocked" | "none" | "invalid" | (string & {}); sources?: BlockSource[] | null };
/** A user agent that matches a blocked user-agent entry. */
export type UAMatch = { ua: string; pattern: string; ban: boolean; builtin: boolean };
export type BlocksAnswer = { ips?: IPBlock[] | null; user_agents?: UAMatch[] | null };
export type LookupBody = { ips: string[]; user_agents: string[] };

/** A row the lookup reads: its address, user agent and (rows of a fleet) its instance. */
export type LookupRow = { ip?: string; user_agent?: string; _instance?: InstanceRef };

/**
 * The body of one call: the distinct single addresses (empty values, truncated CIDRs and invalid text skipped) and the
 * distinct user agents (at most 1024 characters) of rows, at most 500 of each in row order, then sorted (a stable key).
 */
export function lookupBody(rows: LookupRow[]): LookupBody {
  const ips = new Set<string>();
  const uas = new Set<string>();
  for (const r of rows) {
    const ip = r.ip?.trim() ?? "";
    if (ips.size < MAX_LOOKUP && ip !== "" && validAddress(ip)) ips.add(ip);
    const ua = r.user_agent ?? "";
    if (uas.size < MAX_LOOKUP && ua !== "" && ua.length <= MAX_UA_LEN) uas.add(ua);
  }
  return { ips: [...ips].sort(), user_agents: [...uas].sort() };
}

/** The answer of one instance (null = this one). */
export type InstanceAnswer = { ref: InstanceRef; body: BlocksAnswer };

const rank: Record<string, number> = { blocked: 3, was_blocked: 2, none: 1 };

/** Block state per row: ip(row) and ua(row) (undefined = not known or not blocked). */
export type BlockIndex = { ip: (r: LookupRow) => IPBlock | undefined; ua: (r: LookupRow) => UAMatch | undefined };

const at = (ref: InstanceRef, v: string) => `${ref ?? "local"}\n${v}`;

/**
 * The lookup of the answers: a row of a fleet (with _instance) reads the answer of its own instance; a row without
 * one (a summed top list, a stream of one instance) reads the strongest answer of any instance (blocked before was
 * blocked before none).
 */
export function blockIndex(answers: InstanceAnswer[]): BlockIndex {
  const ips = new Map<string, IPBlock>();
  const anyIP = new Map<string, IPBlock>();
  const uas = new Map<string, UAMatch>();
  const anyUA = new Map<string, UAMatch>();
  for (const { ref, body } of answers) {
    for (const x of body.ips ?? []) {
      if (!(x.state in rank)) continue;
      ips.set(at(ref, x.ip), x);
      const prev = anyIP.get(x.ip);
      if (!prev || rank[x.state] > rank[prev.state]) anyIP.set(x.ip, x);
    }
    for (const m of body.user_agents ?? []) {
      uas.set(at(ref, m.ua), m);
      if (!anyUA.has(m.ua) || (m.ban && !anyUA.get(m.ua)!.ban)) anyUA.set(m.ua, m);
    }
  }
  return {
    ip: (r) => (r.ip ? (r._instance !== undefined ? ips.get(at(r._instance, r.ip)) : anyIP.get(r.ip)) : undefined),
    ua: (r) => (r.user_agent ? (r._instance !== undefined ? uas.get(at(r._instance, r.user_agent)) : anyUA.get(r.user_agent)) : undefined),
  };
}

/** Prefix of every block-state lookup (invalidated after Block, Unblock and Allow). */
export const BLOCK_STATE_KEY = ["block-state"] as const;

export function invalidateBlockState(qc: QueryClient): Promise<void> {
  return qc.invalidateQueries({ queryKey: BLOCK_STATE_KEY });
}

/**
 * value after it stayed the same for ms, but at least every maxWait while it keeps changing (a live list that never
 * stands still still gets its lookup). ms 0 = value at once.
 */
function useSettled<T>(value: T, ms: number, maxWait: number): T {
  const [settled, setSettled] = useState(value);
  // When the last value was taken over (0 = not yet: the first change waits the full maxWait at most).
  const since = useRef(0);
  useEffect(() => {
    if (ms === 0) return;
    if (since.current === 0) since.current = Date.now();
    const wait = Math.max(0, Math.min(ms, since.current + maxWait - Date.now()));
    const t = window.setTimeout(() => {
      since.current = Date.now();
      setSettled(value);
    }, wait);
    return () => window.clearTimeout(t);
  }, [value, ms, maxWait]);
  return ms === 0 ? value : settled;
}

type PostFn = (
  path: string,
  init: { params?: { path?: Record<string, string>; query?: Record<string, string> }; body: unknown; signal?: AbortSignal },
) => Promise<{ data?: unknown; error?: unknown; response: Response }>;

type FleetEntries = components["schemas"]["FleetEntriesOutputBody"];

async function lookup(all: boolean, ref: InstanceRef, body: LookupBody, signal: AbortSignal): Promise<InstanceAnswer[]> {
  if (all) {
    const post = api.POST as unknown as PostFn;
    const res = unwrap(await post("/api/v1/fleet/live/{operation}", { params: { path: { operation: "check-ip-blocks" } }, body, signal })) as FleetEntries;
    return (res.instances ?? []).filter((e) => e.body !== undefined && e.body !== null).map((e) => ({ ref: refOf(e.id), body: e.body as BlocksAnswer }));
  }
  const post = clientFor(ref).POST as unknown as PostFn;
  return [{ ref, body: unwrap(await post("/api/v1/scanner/check", { body, signal })) as BlocksAnswer }];
}

/**
 * The block state of the addresses and user agents of rows (one call for all of them; needs logs:read on all
 * resources, else nothing is asked). selection: the page's instance choice (default the selector); debounceMs: wait
 * until the rows stand still (the live view: 2 s). A failed call shows no badges.
 */
export function useBlockState(rows: LookupRow[], opts: { selection?: Selection; debounceMs?: number } = {}): BlockIndex {
  const can = useCan();
  const fleet = useFleetInstances();
  const sel = useSelection();
  const target = opts.selection ?? sel.value;
  const all = fleet.isController && target === "all";
  const ref: InstanceRef = fleet.isController ? (selectionRef(target) ?? null) : null;
  const key = useMemo(() => JSON.stringify(lookupBody(rows)), [rows]);
  const settled = useSettled(key, opts.debounceMs ?? 0, (opts.debounceMs ?? 0) * 3);
  const body = useMemo(() => JSON.parse(settled) as LookupBody, [settled]);
  const allowed = can("logs:read", "*");
  const q = useQuery({
    queryKey: [...BLOCK_STATE_KEY, all ? "all" : (ref ?? "local"), settled],
    queryFn: ({ signal }) => lookup(all, ref, body, signal),
    enabled: allowed && !sel.pending && (body.ips.length > 0 || body.user_agents.length > 0),
    retry: false,
    staleTime: 30_000,
    placeholderData: keepPreviousData,
  });
  const data = q.data;
  return useMemo(() => blockIndex(data ?? []), [data]);
}
