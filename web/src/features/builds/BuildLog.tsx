import { ArrowDownToLine, Download } from "lucide-react";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { qk } from "../../api/keys";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Switch } from "../../components/ui/switch";
import { toast } from "../../components/ui/toast";
import { cn } from "../../lib/cn";
import { toProblem } from "../../lib/problem";
import { instanceUrl, invalidateFor, useInstance } from "../fleet/instance";
import { fetchLogText, logProbe } from "./api";
import { appendLines, type Line } from "./log";

/** Lines the page keeps. */
const MAX_LINES = 5000;
const FLUSH_MS = 250;
/** A queued build has no log file yet (404): try again until it starts. */
const RETRY_MS = 3_000;

function parseLine(data: string): Line | null {
  try {
    const v = JSON.parse(data) as Record<string, unknown>;
    if (typeof v.text !== "string") return null;
    return {
      t: typeof v.time === "string" ? v.time : "",
      stage: typeof v.stage === "string" ? v.stage : "",
      stream: typeof v.stream === "string" ? v.stream : "",
      text: v.text,
    };
  } catch {
    return null;
  }
}

/**
 * The build log over Server-Sent Events (stream-build-log): the newest lines first, then every new line. A reconnect
 * sends the backlog again, so the lines are replaced when the stream opens (no duplicates). `done` closes the stream and
 * refreshes the build.
 */
function useBuildLog(buildId: string) {
  const inst = useInstance();
  const [lines, setLines] = useState<Line[]>([]);
  const [state, setState] = useState<
    "connecting" | "live" | "done" | "waiting" | "refused" | "busy"
  >("connecting");
  const [dropped, setDropped] = useState(0);
  const incoming = useRef<Line[]>([]);
  const replace = useRef(false);

  useEffect(() => {
    const t = window.setInterval(() => {
      const batch = incoming.current;
      if (batch.length === 0) return;
      incoming.current = [];
      const fresh = replace.current;
      replace.current = false;
      setLines((prev) => appendLines(fresh ? [] : prev, batch, MAX_LINES));
    }, FLUSH_MS);
    return () => window.clearInterval(t);
  }, []);

  useEffect(() => {
    let es: EventSource | null = null;
    let timer: number | undefined;
    let stopped = false;
    const connect = () => {
      const source = new EventSource(
        // Through the fleet proxy for another instance.
        instanceUrl(inst, `/api/v1/builds/${encodeURIComponent(buildId)}/log/stream`),
        { withCredentials: true },
      );
      es = source;
      source.onopen = () => {
        // The backlog follows: it replaces what is shown.
        incoming.current = [];
        replace.current = true;
        setState("live");
      };
      source.addEventListener("line", (e) => {
        const l = parseLine((e as MessageEvent<string>).data);
        if (l) incoming.current.push(l);
        if (incoming.current.length > MAX_LINES)
          incoming.current.splice(0, incoming.current.length - MAX_LINES);
      });
      source.addEventListener("dropped", (e) => {
        try {
          const n = (
            JSON.parse((e as MessageEvent<string>).data) as { count?: unknown }
          ).count;
          if (typeof n === "number" && n > 0) setDropped((d) => d + n);
        } catch {
          // ignore a broken event
        }
      });
      source.addEventListener("done", () => {
        source.close();
        es = null;
        setState("done");
        // The build of its instance (another one lives under ["i", id, …]) and the merged lists.
        void invalidateFor(inst, qk.buildsAll);
      });
      source.onerror = () => {
        if (stopped || es !== source) return;
        // Connecting again by itself (network error, 10 min lifetime): the browser retries.
        if (source.readyState === EventSource.CONNECTING) return;
        source.close();
        es = null;
        // Closed: a queued build has no log yet (404, try again); a refused one (401/403) is not tried again.
        void logProbe(buildId, inst)
          .catch(() => "retry" as const)
          .then((why) => {
            if (stopped) return;
            if (why === "refused") {
              setState("refused");
              return;
            }
            setState(why === "busy" ? "busy" : "waiting");
            timer = window.setTimeout(() => !stopped && connect(), RETRY_MS);
          });
      };
    };
    connect();
    return () => {
      stopped = true;
      es?.close();
      window.clearTimeout(timer);
    };
  }, [buildId, inst]);

  return { lines, state, dropped };
}

const timeFmt = new Intl.DateTimeFormat("en-GB", {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
});
const lineTime = (t: string) => {
  const d = new Date(t);
  return Number.isNaN(d.getTime()) ? "" : timeFmt.format(d);
};

// Lines have no ID: each line object gets its own number for React keys.
const keys = new WeakMap<Line, number>();
let nextKey = 1;
const keyOf = (l: Line) => {
  let k = keys.get(l);
  if (k === undefined) keys.set(l, (k = nextKey++));
  return k;
};

/** Live log of a build: auto-scroll switch, download, lines as plain text. */
export function BuildLog({
  buildId,
  label,
}: {
  buildId: string;
  label: string;
}) {
  const inst = useInstance();
  const log = useBuildLog(buildId);
  const box = useRef<HTMLDivElement>(null);
  const [auto, setAuto] = useState(true);
  const [downloading, setDownloading] = useState(false);

  useLayoutEffect(() => {
    const el = box.current;
    if (el && auto) el.scrollTop = el.scrollHeight;
  }, [log.lines, auto]);

  const download = async () => {
    setDownloading(true);
    try {
      const r = await fetchLogText(buildId, inst);
      const url = URL.createObjectURL(
        new Blob([r.log], { type: "text/plain" }),
      );
      const a = document.createElement("a");
      a.href = url;
      a.download = `${label}.log`;
      a.click();
      URL.revokeObjectURL(url);
      if (r.truncated)
        toast({
          title: "Log shortened",
          description: "The file holds the newest 5000 lines.",
        });
    } catch (e) {
      const p = toProblem(e);
      toast({
        tone: "danger",
        title: p.detail ?? "Could not download the log",
        description: p.hint,
      });
    } finally {
      setDownloading(false);
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 text-[13px]">
          {log.state === "live" ? (
            <Badge tone="ok" dot>
              Live
            </Badge>
          ) : log.state === "done" ? (
            <Badge tone="neutral">Finished</Badge>
          ) : log.state === "waiting" ? (
            <Badge tone="warn">Waiting for the build to start</Badge>
          ) : log.state === "busy" ? (
            <Badge tone="warn">Too many live logs are open on this instance; trying again</Badge>
          ) : log.state === "refused" ? (
            <Badge tone="danger">No access to this log</Badge>
          ) : (
            <Badge tone="accent">Connecting…</Badge>
          )}
          {log.dropped > 0 && (
            <span className="text-muted">
              {log.dropped} lines skipped (the page read too slowly)
            </span>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <label className="flex items-center gap-2 text-[13px]">
            <ArrowDownToLine className="size-4 text-muted" aria-hidden />
            Scroll to the end
            <Switch
              checked={auto}
              onCheckedChange={setAuto}
              aria-label="Scroll to the newest line automatically"
            />
          </label>
          <Button
            variant="secondary"
            size="sm"
            onClick={download}
            pending={downloading}
          >
            <Download aria-hidden />
            Download log
          </Button>
        </div>
      </div>
      <div
        ref={box}
        role="log"
        aria-label={`Log of ${label}`}
        className="h-[60vh] min-h-64 overflow-auto rounded-lg border border-line bg-canvas p-3 font-mono text-[12.5px] leading-5"
      >
        {log.lines.length === 0 ? (
          <p className="text-muted">
            {log.state === "waiting"
              ? "The log appears when the build starts."
              : "No output yet."}
          </p>
        ) : (
          log.lines.map((l) => (
            <div key={keyOf(l)} className="flex gap-3">
              <span className="shrink-0 text-muted tabular-nums select-none">
                {lineTime(l.t)}
              </span>
              <span
                className={cn(
                  "min-w-0 flex-1 break-all whitespace-pre-wrap",
                  l.stream === "stderr" && "text-danger",
                  l.stream === "npme" && "text-accent",
                )}
              >
                {l.text}
              </span>
            </div>
          ))
        )}
      </div>
      <p className="text-[13px] text-muted">
        The newest 5000 lines are shown. Output of the build commands is shown
        as it is; tokens and keys npme knows are hidden.
      </p>
    </div>
  );
}
