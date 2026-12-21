import { LoaderCircle } from "lucide-react";
import { useEffect, useState } from "react";
import { useNavigate } from "react-router";
import { queryClient } from "../../api/queryClient";
import { Button } from "../../components/ui/button";
import { formatDateTime } from "../../lib/format";
import { instanceUrl, type InstanceRef } from "../fleet/instance";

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
 * /auth/me answers 200 or 401. A restored configuration always ends every session, so 401 means the restore was
 * applied: the user logs in again with an account from the backup. A session that still works (200) means npme
 * runs with the data from before: onNotApplied, the Backups page shows the result.
 *
 * Another instance (instance non-null, through the controller): the controller's session stays, so step 1 waits until
 * the proxy answers 502 (instance offline) or the instance answers state none, step 2 until it answers again; then
 * onNotApplied (the page refetches and shows the instance's "Last restore").
 */
export function RestartWait({
  instance = null,
  onFailed,
  onNotApplied,
}: {
  instance?: InstanceRef;
  onFailed: (message: string) => void;
  onNotApplied: () => void;
}) {
  const navigate = useNavigate();
  const [phase, setPhase] = useState<"going-down" | "coming-up">("going-down");
  const [timedOut, setTimedOut] = useState(false);
  const [startedAt] = useState(() => Date.now());

  useEffect(() => {
    let stop = false;
    let down = false;
    const finish = (applied: boolean) => {
      if (instance !== null) {
        void queryClient.invalidateQueries();
        onNotApplied();
        return;
      }
      if (applied) {
        queryClient.clear();
        void navigate(`/login?restored=1&next=${encodeURIComponent("/backups")}`, { replace: true });
        return;
      }
      void queryClient.invalidateQueries();
      onNotApplied();
    };
    const tick = async () => {
      if (stop) return;
      if (Date.now() - startedAt > maxWaitMs) {
        setTimedOut(true);
        return;
      }
      if (!down) {
        const r = await probe(instanceUrl(instance, "/api/v1/backups/restore"));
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
          finish(r.status === 401);
          return;
        }
      } else {
        // another instance: the restore status answers once it is back (its own login is not involved)
        const r = await probe(instanceUrl(instance, instance === null ? "/api/v1/auth/me" : "/api/v1/backups/restore"));
        if (stop) return;
        if (r.status === 200 || r.status === 401) {
          finish(r.status === 401);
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
  }, [navigate, onFailed, onNotApplied, startedAt, instance]);

  if (timedOut && instance !== null) {
    return (
      <div role="alert" className="space-y-2 text-sm">
        <p className="font-medium">The instance did not come back within 15 minutes.</p>
        <p className="text-[13px] text-muted">
          Check its container logs. Once it is online again, the Backups page shows the result of the restore. A backup of the state before the restore is in its backups folder.
        </p>
      </div>
    );
  }
  if (timedOut) {
    return (
      <div role="alert" className="space-y-3 text-sm">
        <p className="font-medium">npme did not come back within 15 minutes.</p>
        <p className="text-[13px] text-muted">
          Check the container logs. If npme is running again, open the login page; the Backups page shows the result of the restore. A backup of the state before the restore is in the backups folder.
        </p>
        <Button asChild variant="secondary">
          <a href="/login">Go to the login</a>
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
