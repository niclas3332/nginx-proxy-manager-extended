import { useQueryClient } from "@tanstack/react-query";
import { History, Pause, Play, RotateCw } from "lucide-react";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { fleetForwardedHeader, type Problem } from "../../api/client";
import { qk } from "../../api/keys";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { toast } from "../../components/ui/toast";
import { cn } from "../../lib/cn";
import { formatNumber } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { instanceUrl, useInstance } from "../fleet/instance";
import { fetchAppLogs, type App } from "./api";
import { mergeLines, type LogLine } from "./model";

/** Lines the tab keeps (the server keeps the last 2000 per app too). */
const MAX_LINES = 2000;

/** Lines loaded when the tab opens. */
const FIRST_LINES = 200;

// New lines are collected and shown at most every 250 ms, so a burst renders once.
const FLUSH_MS = 250;

// The server sends "retry: 5000"; npme waits as long when it reconnects itself after a server error, doubled per failure.
const RETRY_MS = 5_000;
const MAX_RETRY_MS = 30_000;

type Status = "connecting" | "open" | "closed";

function isLine(v: unknown): v is LogLine {
  if (typeof v !== "object" || v === null) return false;
  const l = v as Record<string, unknown>;
  return typeof l.time === "string" && typeof l.stream === "string" && typeof l.instance === "string" && typeof l.text === "string";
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
 * The app log: the newest lines first, then every new line over Server-Sent Events (stream-app-logs). EventSource
 * reconnects by itself after network errors and when the stream ends (10 min lifetime); after a reconnect the lines
 * of the gap are loaded with get-app-logs?since=. When the server refuses the stream, a plain fetch reads the status
 * (as the analytics live view does): 401 → login, 429 / 409 → closed with the problem, 5xx → try again.
 */
function useAppLog(appId: string) {
  const qc = useQueryClient();
  const inst = useInstance();
  const [lines, setLines] = useState<LogLine[]>([]);
  const [status, setStatus] = useState<Status>("connecting");
  const [problem, setProblem] = useState<Problem | null>(null);
  const [dropped, setDropped] = useState(0);
  const [paused, setPaused] = useState(false);
  const [pending, setPending] = useState(0);
  const [attempt, setAttempt] = useState(0);
  const pausedRef = useRef(false);
  const incoming = useRef<LogLine[]>([]);
  // Every line received, also while paused; shown lines are a copy taken on flush or resume.
  const all = useRef<LogLine[]>([]);
  const lastTime = useRef<string>("");

  const show = useCallback((next: LogLine[]) => {
    all.current = next;
    if (next.length > 0) lastTime.current = next[next.length - 1].time;
    if (!pausedRef.current) setLines(next);
  }, []);

  useEffect(() => {
    const t = window.setInterval(() => {
      const batch = incoming.current;
      if (batch.length === 0) return;
      incoming.current = [];
      // Merged, not appended: lines the history fetch already showed are not shown twice.
      show(mergeLines(all.current, batch, MAX_LINES));
      if (pausedRef.current) setPending((p) => p + batch.length);
    }, FLUSH_MS);
    return () => window.clearInterval(t);
  }, [show]);

  useEffect(() => {
    // Through the fleet proxy for another instance (it shares that instance's live streams per root token).
    const url = instanceUrl(inst, `/api/v1/apps/${encodeURIComponent(appId)}/logs/stream`);
    let es: EventSource | null = null;
    let probe: AbortController | null = null;
    let timer: number | undefined;
    let stopped = false;
    let fails = 0;

    // Lines between a known time and now (first load: the newest lines; after a reconnect: the gap).
    const fill = async (since: string) => {
      try {
        const got = await fetchAppLogs(appId, since ? { lines: MAX_LINES, since } : { lines: FIRST_LINES }, inst);
        if (!stopped) show(mergeLines(all.current, got, MAX_LINES));
      } catch (e) {
        if (!stopped) setProblem(toProblem(e));
      }
    };

    const later = (base: number) => {
      const ms = Math.min(base * 2 ** fails, MAX_RETRY_MS);
      fails++;
      timer = window.setTimeout(() => {
        if (!stopped) connect();
      }, ms);
    };

    const check = async () => {
      setStatus("connecting");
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
        probe.abort();
        setProblem(null);
        later(1_000);
        return;
      }
      const p = await readProblem(res);
      if (stopped) return;
      setProblem(p);
      if (res.status === 401 && res.headers.get(fleetForwardedHeader) !== "1") {
        setStatus("closed");
        void qc.refetchQueries({ queryKey: qk.me });
      } else if (res.status >= 500) {
        later(RETRY_MS);
      } else {
        setStatus("closed");
      }
    };

    const connect = () => {
      const source = new EventSource(url, { withCredentials: true });
      es = source;
      source.onopen = () => {
        fails = 0;
        setStatus("open");
        setProblem(null);
        // Loads what arrived since the newest shown line (after a reconnect: the gap).
        void fill(lastTime.current);
      };
      source.addEventListener("line", (e) => {
        try {
          const l: unknown = JSON.parse((e as MessageEvent<string>).data);
          if (isLine(l)) incoming.current.push(l);
          // Background tabs flush rarely: keep only what the view can show.
          if (incoming.current.length > MAX_LINES) incoming.current.splice(0, incoming.current.length - MAX_LINES);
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
          setStatus("connecting");
          return;
        }
        source.close();
        es = null;
        void check();
      };
    };

    // The newest lines load also when the stream is refused (too many live streams, apps turned off).
    void fill("");
    connect();
    return () => {
      stopped = true;
      es?.close();
      probe?.abort();
      window.clearTimeout(timer);
    };
  }, [appId, attempt, qc, show, inst]);

  /** Loads the lines before the oldest shown one (up to the 2000 the server keeps). */
  const loadOlder = useCallback(async () => {
    const got = await fetchAppLogs(appId, { lines: MAX_LINES }, inst);
    const before = all.current.length;
    show(mergeLines(all.current, got, MAX_LINES));
    const added = all.current.length - before;
    // While paused the view keeps its lines: the older ones show on resume.
    if (pausedRef.current) setPending((p) => p + added);
    return added;
  }, [appId, show, inst]);

  return {
    lines,
    status,
    problem,
    dropped,
    paused,
    pending,
    pause: () => {
      pausedRef.current = true;
      setPaused(true);
    },
    resume: () => {
      pausedRef.current = false;
      setPaused(false);
      setPending(0);
      setLines(all.current);
    },
    retry: () => {
      setProblem(null);
      setStatus("connecting");
      setAttempt((a) => a + 1);
    },
    loadOlder,
  };
}

// Lines have no ID: each line object gets its own number for React keys.
const lineKeys = new WeakMap<LogLine, number>();
let nextLineKey = 1;

function keyOf(l: LogLine): number {
  let k = lineKeys.get(l);
  if (k === undefined) {
    k = nextLineKey++;
    lineKeys.set(l, k);
  }
  return k;
}

const timeFmt = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" });

function lineTime(t: string): string {
  const d = new Date(t);
  return Number.isNaN(d.getTime()) ? "" : timeFmt.format(d);
}

/** Logs tab: live tail of stdout, stderr and npme's notes; every line is shown as plain text. */
export function LogsTab({ app }: { app: App }) {
  const log = useAppLog(app.id);
  const box = useRef<HTMLDivElement>(null);
  const follow = useRef(true);
  const [loadingOlder, setLoadingOlder] = useState(false);

  // Stays at the bottom while the user has not scrolled up.
  useLayoutEffect(() => {
    const el = box.current;
    if (el && follow.current) el.scrollTop = el.scrollHeight;
  }, [log.lines]);

  const older = async () => {
    setLoadingOlder(true);
    try {
      const n = await log.loadOlder();
      if (n === 0) toast({ title: "No older lines", description: "npme keeps the last 2000 lines of each app." });
    } catch (e) {
      const p = toProblem(e);
      toast({ tone: "danger", title: p.detail ?? "Could not load older lines", description: p.hint });
    } finally {
      setLoadingOlder(false);
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 text-[13px]">
          {log.status === "open" ? (
            log.paused ? (
              <Badge tone="warn" dot>
                Paused{log.pending > 0 ? `, ${formatNumber(log.pending)} new` : ""}
              </Badge>
            ) : (
              <Badge tone="ok" dot>
                Live
              </Badge>
            )
          ) : log.status === "connecting" ? (
            <Badge tone="accent">Connecting…</Badge>
          ) : (
            <Badge tone="danger" dot>
              Stopped
            </Badge>
          )}
          {log.dropped > 0 && <span className="text-muted">{formatNumber(log.dropped)} lines skipped (the page read too slowly)</span>}
        </div>
        <div className="flex flex-wrap gap-2">
          <Button variant="secondary" size="sm" onClick={older} pending={loadingOlder}>
            <History aria-hidden />
            Load older
          </Button>
          {log.paused ? (
            <Button variant="secondary" size="sm" onClick={log.resume}>
              <Play aria-hidden />
              Resume
            </Button>
          ) : (
            <Button variant="secondary" size="sm" onClick={log.pause} disabled={log.status === "closed"}>
              <Pause aria-hidden />
              Pause
            </Button>
          )}
          {log.status === "closed" && (
            <Button variant="secondary" size="sm" onClick={log.retry}>
              <RotateCw aria-hidden />
              Connect again
            </Button>
          )}
        </div>
      </div>
      <ProblemAlert problem={log.problem} />
      <div
        ref={box}
        onScroll={(e) => {
          const el = e.currentTarget;
          follow.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
        }}
        role="log"
        aria-label={`Log of ${app.name}`}
        className="h-[60vh] min-h-64 overflow-auto rounded-lg border border-line bg-canvas p-3 font-mono text-[12.5px] leading-5"
      >
        {log.lines.length === 0 ? (
          <p className="text-muted">{log.status === "open" ? "No output yet. New lines appear here as the app writes them." : "Connecting to the log…"}</p>
        ) : (
          log.lines.map((l) => (
            <div key={keyOf(l)} className="flex gap-3">
              <span className="shrink-0 text-muted tabular-nums select-none">{lineTime(l.time)}</span>
              <span
                className={cn("min-w-0 flex-1 break-all whitespace-pre-wrap", l.stream === "stderr" && "text-danger", l.instance === "npme" && "text-accent")}
              >
                {l.text}
              </span>
            </div>
          ))
        )}
      </div>
      <p className="text-[13px] text-muted">
        Output of the app on stdout and stderr (red) and npme&apos;s notes about it (accent). npme keeps the last 2000 lines in memory; apps that log
        secrets put them here.
      </p>
    </div>
  );
}
