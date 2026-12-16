import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
import type { Problem } from "../../api/client";
import { qk } from "../../api/keys";
import type { AnalyticsRequest } from "./api";
import { pushNewestMany } from "./ring";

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

export type LiveStream = {
  /** Newest first, at most LIVE_MAX_ROWS. Frozen while paused. */
  rows: AnalyticsRequest[];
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
  /** Connects again after the stream was closed (e.g. after 429). */
  retry(): void;
};

// Live rows all have id 0, so each parsed row object gets its own number for React keys.
const rowKeys = new WeakMap<AnalyticsRequest, number>();
let nextRowKey = 1;

/** Stable key of a live row (the API sends id 0 for every live row). */
export function liveRowKey(r: AnalyticsRequest): number {
  let k = rowKeys.get(r);
  if (k === undefined) {
    k = nextRowKey++;
    rowKeys.set(r, k);
  }
  return k;
}

function isRequest(v: unknown): v is AnalyticsRequest {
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
 * Requests as they are stored, over Server-Sent Events (GET /api/v1/analytics/live with the filters in params).
 * EventSource reconnects by itself after network errors. When the server answers with an error status the browser
 * closes the stream without telling the status, so a plain fetch of the same URL reads it: 401 → the session ended
 * (refetching "me" leads to the login), 429 → too many live views, 5xx → try again in 5 s.
 */
export function useLiveStream(params: Record<string, string>): LiveStream {
  const qc = useQueryClient();
  const search = new URLSearchParams(params).toString();
  const [rows, setRows] = useState<AnalyticsRequest[]>([]);
  const [conn, setConn] = useState<"connecting" | "open" | "closed">("connecting");
  const [reconnecting, setReconnecting] = useState(false);
  const [problem, setProblem] = useState<Problem | null>(null);
  const [paused, setPaused] = useState(false);
  const [pending, setPending] = useState(0);
  const [dropped, setDropped] = useState(0);
  const [rate, setRate] = useState(0);
  const [attempt, setAttempt] = useState(0);

  const pausedRef = useRef(false);
  const buffer = useRef<AnalyticsRequest[]>([]);
  const incoming = useRef<AnalyticsRequest[]>([]);
  const arrivals = useRef<number[]>([]);

  // Moves new rows into the buffer and, unless paused, onto the screen; updates the rate.
  useEffect(() => {
    const t = window.setInterval(() => {
      const now = Date.now();
      const batch = incoming.current;
      if (batch.length > 0) {
        incoming.current = [];
        const list = pushNewestMany(buffer.current, batch, LIVE_MAX_ROWS);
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
    const url = `/api/v1/analytics/live${search ? `?${search}` : ""}`;
    let es: EventSource | null = null;
    let probe: AbortController | null = null;
    let timer: number | undefined;
    let stopped = false;
    // Attempts in a row that did not end in an open stream; reset when the stream opens.
    let fails = 0;

    // Connects again after base ms, doubled for every failed attempt in a row (at most MAX_RETRY_MS).
    const later = (base: number) => {
      const ms = Math.min(base * 2 ** fails, MAX_RETRY_MS);
      fails++;
      timer = window.setTimeout(() => {
        if (!stopped) connect();
      }, ms);
    };

    // The stream was refused: read the status with a plain request (aborted as soon as the headers arrive).
    const check = async () => {
      setConn("connecting");
      setReconnecting(true);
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
        setProblem(null);
        later(1_000);
        return;
      }
      const p = await readProblem(res);
      if (stopped) return;
      setProblem(p);
      if (res.status === 401) {
        // The api client turns the 401 of "me" into the redirect to the login page.
        setConn("closed");
        void qc.refetchQueries({ queryKey: qk.me });
      } else if (res.status >= 500) {
        later(RETRY_MS);
      } else {
        setConn("closed");
        setReconnecting(false);
      }
    };

    const connect = () => {
      const source = new EventSource(url);
      es = source;
      source.onopen = () => {
        fails = 0;
        setConn("open");
        setReconnecting(false);
        setProblem(null);
      };
      source.addEventListener("request", (e) => {
        try {
          const r: unknown = JSON.parse((e as MessageEvent<string>).data);
          if (isRequest(r)) incoming.current.push(r);
        } catch {
          // ignore a broken event
        }
      });
      source.addEventListener("dropped", (e) => {
        try {
          const n: unknown = (JSON.parse((e as MessageEvent<string>).data) as { count?: unknown }).count;
          if (typeof n === "number" && n > 0) setDropped((d) => d + n);
        } catch {
          // ignore a broken event
        }
      });
      source.onerror = () => {
        if (stopped || es !== source) return;
        if (source.readyState === EventSource.CONNECTING) {
          // Network error or the stream ended (10 min lifetime): the browser reconnects by itself.
          setConn("connecting");
          setReconnecting(true);
          return;
        }
        // CLOSED: the server answered with an error status; EventSource does not try again.
        source.close();
        es = null;
        void check();
      };
    };

    connect();
    return () => {
      stopped = true;
      es?.close();
      probe?.abort();
      window.clearTimeout(timer);
    };
  }, [search, attempt, qc]);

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
    setAttempt((a) => a + 1);
  }, []);

  const status: LiveStatus = conn === "closed" ? "closed" : paused ? "paused" : conn;
  return { rows, status, dropped, rate, pause, resume, pending, reconnecting, problem, retry };
}
