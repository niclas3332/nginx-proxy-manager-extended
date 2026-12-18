import { LoaderCircle } from "lucide-react";
import { useEffect, useState } from "react";
import { useNavigate } from "react-router";
import { queryClient } from "../../api/queryClient";
import { Button } from "../../components/ui/button";
import { formatDateTime } from "../../lib/format";

const pollMs = 2000;
const maxWaitMs = 15 * 60_000;

/**
 * Plain fetch, not the api client: after the restart the old session is gone, and a 401 would send the user to the
 * login without the restored notice. Returns the HTTP status, or 0 when the server did not answer.
 */
async function probe(path: string): Promise<{ status: number; state?: string }> {
  try {
    const r = await fetch(path, { credentials: "same-origin", cache: "no-store" });
    if (r.status !== 200) return { status: r.status };
    const body = (await r.json().catch(() => null)) as { state?: string } | null;
    return { status: 200, state: body?.state };
  } catch {
    return { status: 0 };
  }
}

/**
 * The restore was confirmed (202). npme makes a backup of the current state, then restarts. Step 1 polls the restore
 * status until the API stops answering (or answers as the new process: no restore, or 401); step 2 waits until
 * /auth/me answers 200 or 401. Then the user logs in again with an account from the backup.
 */
export function RestartWait({ onFailed }: { onFailed: (message: string) => void }) {
  const navigate = useNavigate();
  const [phase, setPhase] = useState<"going-down" | "coming-up">("going-down");
  const [timedOut, setTimedOut] = useState(false);
  const [startedAt] = useState(() => Date.now());

  useEffect(() => {
    let stop = false;
    let down = false;
    const finish = () => {
      queryClient.clear();
      void navigate("/login?restored=1", { replace: true });
    };
    const tick = async () => {
      if (stop) return;
      if (Date.now() - startedAt > maxWaitMs) {
        setTimedOut(true);
        return;
      }
      if (!down) {
        const r = await probe("/api/v1/backups/restore");
        if (stop) return;
        if (r.status === 200 && r.state === "failed") {
          onFailed("The restore did not start.");
          return;
        }
        // Not answering: the restart is under way. 200 "none" or 401: the new process already answers.
        if (r.status === 0 || r.status === 502 || r.status === 503 || r.status === 504) {
          down = true;
          setPhase("coming-up");
        } else if ((r.status === 200 && r.state === "none") || r.status === 401) {
          finish();
          return;
        }
      } else {
        const r = await probe("/api/v1/auth/me");
        if (stop) return;
        if (r.status === 200 || r.status === 401) {
          finish();
          return;
        }
      }
      setTimeout(tick, pollMs);
    };
    const t = setTimeout(tick, pollMs);
    return () => {
      stop = true;
      clearTimeout(t);
    };
  }, [navigate, onFailed, startedAt]);

  if (timedOut) {
    return (
      <div role="alert" className="space-y-3 text-sm">
        <p className="font-medium">npme did not come back within 15 minutes.</p>
        <p className="text-[13px] text-muted">
          Check the container logs. If npme is running again, open the login page. A backup of the state before the restore is in the backups folder.
        </p>
        <Button asChild variant="secondary">
          <a href="/login?restored=1">Go to the login</a>
        </Button>
      </div>
    );
  }
  return (
    <div role="status" className="space-y-3 text-sm">
      <p className="flex items-center gap-2 font-medium">
        <LoaderCircle className="size-4 animate-spin" aria-hidden />
        {phase === "going-down" ? "npme is making a backup of the current state and restarting…" : "Waiting for npme to restart…"}
      </p>
      <p className="text-[13px] text-muted">
        Keep this page open. With large backups this can take several minutes. Started {formatDateTime(startedAt)}.
      </p>
    </div>
  );
}
