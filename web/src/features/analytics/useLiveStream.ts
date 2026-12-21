import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
import type { Problem } from "../../api/client";
import { fleetForwardedHeader } from "../../api/client";
import { qk } from "../../api/keys";
import { instanceUrl, type InstanceRef } from "../fleet/instance";
import type { FleetRequest } from "./api";
import { pushNewestMany } from "./ring";
import { queryString, type AnalyticsParams } from "./state";

/** Rows the live view keeps in memory; older rows are dropped. */
export const LIVE_MAX_ROWS = 200;

/** Window of the request rate. */
const RATE_WINDOW_MS = 10_000;

// New rows are collected and shown at most every 250 ms, so a burst of requests renders once.
const FLUSH_MS = 250;

// The server sends "retry: 5000"; npme uses the same wait when it reconnects itself after a server error.
const RETRY_MS = 5_000;

// Each failed attempt in a row doubles the wait before the next one, up to this.
const MAX_RETRY_MS = 30_000;

export type LiveStatus = "connecting" | "open" | "paused" | "closed";

/** One stream of the live view: an instance (null = this one) and its display name. */
export type LiveSource = { ref: InstanceRef; name: string };

/** More than one source: rows are tagged with their instance and merged by time. */
const MAX_SOURCES = 10;

type Conn = "connecting" | "open" | "closed";

export type LiveStream = {
  /** Newest first, at most LIVE_MAX_ROWS. Frozen while paused. */
  rows: FleetRequest[];
  status: LiveStatus;
  /** Requests the server skipped because this page read too slowly (sum of the "dropped" events). */
  dropped: number;
  /** Requests per second over the last 10 seconds (also while paused). */
  rate: number;
  pause(): void;
  resume(): void;
  /** Requests that arrived while paused (shown on resume). */
  pending: number;
  /** True while connecting again after the stream was open or failed. */
  reconnecting: boolean;
  /** Why the stream stopped (status "closed") or why the last attempt failed (status "connecting"). */
  problem: Problem | null;
  /** Streams that stopped with an error (several sources: the others keep running), with the instance's name. */
  stopped: { name: string; problem: Problem }[];
  /** Connects again after a stream was closed (e.g. after 429). */
  retry(): void;
};

// Live rows all have id 0, so each parsed row object gets its own number for React keys.
const rowKeys = new WeakMap<FleetRequest, number>();
let nextRowKey = 1;

/** Stable key of a live row (the API sends id 0 for every live row). */
export function liveRowKey(r: FleetRequest): number {
  let k = rowKeys.get(r);
  if (k === undefined) {
    k = nextRowKey++;
    rowKeys.set(r, k);
  }
  return k;
}

function isRequest(v: unknown): v is FleetRequest {
  if (typeof v !== "object" || v === null) return false;
  const r = v as Record<string, unknown>;
  return typeof r.ts === "number" && typeof r.status === "number" && typeof r.domain === "string" && typeof r.path === "string";
}

async function readProblem(res: Response): Promise<Problem> {
  try {
    const body: unknown = await res.json();
    if (typeof body === "object" && body !== null && typeof (body as Problem).code === "string") return { ...(body as Problem), status: res.status };
  } catch {
    // not JSON (e.g. a proxy error page)
  }
  return { status: res.status, code: `http_${res.status}`, detail: `The server answered HTTP ${res.status}.` };
}

/**
 * Requests as they are stored, over Server-Sent Events (GET /api/v1/analytics/live with the filters in params: the
 * conditions as repeated filter=, the traffic classes as traffic=), one
 * stream per source (at most 10; another instance's stream goes through the fleet proxy). With several sources the
 * rows carry their instance and are merged by time; the status is open when one stream is, closed when all are.
 * EventSource reconnects by itself after network errors. When the server answers with an error status the browser
 * closes the stream without telling the status, so a plain fetch of the same URL reads it: 401 → the session ended
 * (refetching "me" leads to the login), 429 → too many live views, 5xx → try again in 5 s.
 */
export function useLiveStream(params: AnalyticsParams, sources: LiveSource[] = [{ ref: null, name: "" }]): LiveStream {
  const qc = useQueryClient();
  const search = queryString(params);
  const sourcesKey = JSON.stringify(sources.slice(0, MAX_SOURCES));
  const [rows, setRows] = useState<FleetRequest[]>([]);
  const [conn, setConn] = useState<Conn>("connecting");
  const [reconnecting, setReconnecting] = useState(false);
  const [problem, setProblem] = useState<Problem | null>(null);
  const [stopped, setStopped] = useState<{ name: string; problem: Problem }[]>([]);
  const [paused, setPaused] = useState(false);
  const [pending, setPending] = useState(0);
  const [dropped, setDropped] = useState(0);
  const [rate, setRate] = useState(0);
  const [attempt, setAttempt] = useState(0);

  const pausedRef = useRef(false);
  const buffer = useRef<FleetRequest[]>([]);
  const incoming = useRef<FleetRequest[]>([]);
  const arrivals = useRef<number[]>([]);
  const multi = useRef(false);

  // Moves new rows into the buffer and, unless paused, onto the screen; updates the rate.
  useEffect(() => {
    const t = window.setInterval(() => {
      const now = Date.now();
      const batch = incoming.current;
      if (batch.length > 0) {
        incoming.current = [];
        // Several instances: a row of a slow instance may be older than rows shown, so the lists are merged by time.
        const list = multi.current
          ? [...batch, ...buffer.current].sort((a, b) => b.ts - a.ts).slice(0, LIVE_MAX_ROWS)
          : pushNewestMany(buffer.current, batch, LIVE_MAX_ROWS);
        for (let k = 0; k < batch.length; k++) arrivals.current.push(now);
        buffer.current = list;
        if (pausedRef.current) setPending((p) => p + batch.length);
        else setRows(list);
      }
      const a = arrivals.current;
      let i = 0;
      while (i < a.length && a[i] < now - RATE_WINDOW_MS) i++;
      if (i > 0) a.splice(0, i);
      setRate(a.length / (RATE_WINDOW_MS / 1000));
    }, FLUSH_MS);
    return () => window.clearInterval(t);
  }, []);

  useEffect(() => {
    const list: LiveSource[] = JSON.parse(sourcesKey);
    multi.current = list.length > 1;
    // State per stream; the page shows their sum (open when one is open, closed when all are).
    const conns = list.map((): Conn => "connecting");
    const recs = list.map(() => false);
    const probs = list.map((): Problem | null => null);
    let stopped = false;
    const timers: number[] = [];
    const closers: (() => void)[] = [];
    const publish = () => {
      if (stopped) return;
      const any = (c: Conn) => conns.some((x) => x === c);
      setConn(any("open") ? "open" : any("connecting") ? "connecting" : "closed");
      setReconnecting(recs.some(Boolean) && !any("open"));
      const label = (i: number, p: Problem): Problem => (list.length > 1 && list[i].name ? { ...p, detail: `${list[i].name}: ${p.detail ?? p.code}` } : p);
      const closed = probs.map((p, i) => (p && conns[i] === "closed" ? { i, p } : null)).filter((x) => x !== null);
      setStopped(closed.map(({ i, p }) => ({ name: list[i].name, problem: p })));
      const first = closed[0] ?? probs.map((p, i) => (p ? { i, p } : null)).find((x) => x !== null);
      setProblem(first ? label(first.i, first.p) : null);
    };

    const run = (n: number) => {
      const { ref, name } = list[n];
      const url = instanceUrl(ref, `/api/v1/analytics/live${search ? `?${search}` : ""}`);
      let es: EventSource | null = null;
      let probe: AbortController | null = null;
      let timer: number | undefined;
      // Attempts in a row that did not end in an open stream; reset when the stream opens.
      let fails = 0;
      const set = (c: Conn, rec: boolean, p?: Problem | null) => {
        conns[n] = c;
        recs[n] = rec;
        if (p !== undefined) probs[n] = p;
        publish();
      };

      // Connects again after base ms, doubled for every failed attempt in a row (at most MAX_RETRY_MS).
      const later = (base: number) => {
        const ms = Math.min(base * 2 ** fails, MAX_RETRY_MS);
        fails++;
        timer = window.setTimeout(() => {
          if (!stopped) connect();
        }, ms);
        timers.push(timer);
      };

      // The stream was refused: read the status with a plain request (aborted as soon as the headers arrive).
      const check = async () => {
        set("connecting", true);
        probe = new AbortController();
        let res: Response;
        try {
          res = await fetch(url, { signal: probe.signal, credentials: "same-origin", headers: { Accept: "text/event-stream" } });
        } catch {
          if (!stopped) later(RETRY_MS);
          return;
        }
        if (stopped) return;
        if (res.ok) {
          // It works again; close this probe so it does not count as a stream, then connect for real.
          probe.abort();
          set("connecting", true, null);
          later(1_000);
          return;
        }
        const p = await readProblem(res);
        if (stopped) return;
        // A 401 the proxy passed on from the instance is marked and never ends the controller's session.
        if (res.status === 401 && res.headers.get(fleetForwardedHeader) !== "1") {
          set("closed", false, p);
          // The api client turns the 401 of "me" into the redirect to the login page.
          void qc.refetchQueries({ queryKey: qk.me });
        } else if (res.status >= 500) {
          set("connecting", true, p);
          later(RETRY_MS);
        } else {
          set("closed", false, p);
        }
      };

      const connect = () => {
        const source = new EventSource(url);
        es = source;
        source.onopen = () => {
          fails = 0;
          set("open", false, null);
        };
        source.addEventListener("request", (e) => {
          try {
            const r: unknown = JSON.parse((e as MessageEvent<string>).data);
            if (isRequest(r)) incoming.current.push(list.length > 1 ? { ...r, _instance: ref, _instanceName: name } : r);
          } catch {
            // ignore a broken event
          }
        });
        source.addEventListener("dropped", (e) => {
          try {
            const c: unknown = (JSON.parse((e as MessageEvent<string>).data) as { count?: unknown }).count;
            if (typeof c === "number" && c > 0) setDropped((d) => d + c);
          } catch {
            // ignore a broken event
          }
        });
        source.onerror = () => {
          if (stopped || es !== source) return;
          if (source.readyState === EventSource.CONNECTING) {
            // Network error or the stream ended (10 min lifetime): the browser reconnects by itself.
            set("connecting", true);
            return;
          }
          // CLOSED: the server answered with an error status; EventSource does not try again.
          source.close();
          es = null;
          void check();
        };
      };

      connect();
      closers.push(() => {
        es?.close();
        probe?.abort();
      });
    };

    list.forEach((_, n) => run(n));
    return () => {
      stopped = true;
      closers.forEach((c) => c());
      timers.forEach((t) => window.clearTimeout(t));
    };
  }, [search, sourcesKey, attempt, qc]);

  const pause = useCallback(() => {
    pausedRef.current = true;
    setPaused(true);
  }, []);

  const resume = useCallback(() => {
    pausedRef.current = false;
    setPaused(false);
    setPending(0);
    setRows(buffer.current);
  }, []);

  const retry = useCallback(() => {
    setConn("connecting");
    setReconnecting(false);
    setProblem(null);
    setStopped([]);
    setAttempt((a) => a + 1);
  }, []);

  const status: LiveStatus = conn === "closed" ? "closed" : paused ? "paused" : conn;
  return { rows, status, dropped, rate, pause, resume, pending, reconnecting, problem, stopped, retry };
}
