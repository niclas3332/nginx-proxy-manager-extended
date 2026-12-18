import { LoaderCircle, Upload } from "lucide-react";
import { useEffect, useId, useState } from "react";
import { useNavigate } from "react-router";
import type { Problem } from "../../api/client";
import { queryClient } from "../../api/queryClient";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Input } from "../../components/ui/input";
import { formatBytes } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { postArchive } from "../sites/api";

const restorePath = "/api/v1/setup/restore";
const pollMs = 2000;

type RestoreState = { claimed: boolean; state: string; backup: string; error: string };

/** Plain fetch: the API does not answer while npme restarts. null = no answer. */
async function probe(): Promise<RestoreState | null> {
  try {
    const r = await fetch(restorePath, { credentials: "same-origin", cache: "no-store" });
    if (r.status !== 200) return null;
    return (await r.json()) as RestoreState;
  } catch {
    return null;
  }
}

/** Polls the restore until the instance has the backup's admin (then the login), or the restore failed. */
function SetupRestoreWait({ onFailed }: { onFailed: (message: string) => void }) {
  const navigate = useNavigate();
  useEffect(() => {
    let stop = false;
    const tick = async () => {
      if (stop) return;
      const s = await probe();
      if (stop) return;
      if (s?.claimed) {
        queryClient.clear();
        void navigate("/login?restored=1", { replace: true });
        return;
      }
      if (s?.state === "failed") {
        onFailed(s.error || "The restore failed. Nothing was changed.");
        return;
      }
      setTimeout(tick, pollMs);
    };
    const t = setTimeout(tick, pollMs);
    return () => {
      stop = true;
      clearTimeout(t);
    };
  }, [navigate, onFailed]);
  return (
    <div role="status" className="space-y-2 text-sm">
      <p className="flex items-center gap-2 font-medium">
        <LoaderCircle className="size-4 animate-spin" aria-hidden />
        npme is restoring the backup and restarting…
      </p>
      <p className="text-[13px] text-muted">Keep this page open. With large backups this can take several minutes. Then log in with the admin of the backup.</p>
    </div>
  );
}

/**
 * Restore before the claim: a new instance takes over a backup instead of creating an admin. The instance must run
 * with the master key of the instance that made the backup.
 */
export function SetupRestore() {
  const codeId = useId();
  const fileId = useId();
  const analyticsId = useId();
  const [code, setCode] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [withAnalytics, setWithAnalytics] = useState(true);
  const [progress, setProgress] = useState<{ loaded: number; total: number } | null>(null);
  const [problem, setProblem] = useState<Problem | null>(null);
  const [waiting, setWaiting] = useState(false);

  const send = async () => {
    if (!file || code.trim() === "") return;
    setProblem(null);
    setProgress({ loaded: 0, total: file.size });
    try {
      await postArchive(
        `${restorePath}?include_analytics=${withAnalytics}`,
        file,
        (loaded, total) => setProgress({ loaded, total }),
        new AbortController().signal,
        () => undefined,
        "The backup is larger than the proxy in front of npme accepts: open npme on its admin port.",
        { "X-NPME-Setup-Code": code.trim() },
      );
      setWaiting(true);
    } catch (e) {
      setProblem(toProblem(e));
    } finally {
      setProgress(null);
    }
  };

  if (waiting) {
    return (
      <SetupRestoreWait
        onFailed={(m) => {
          setWaiting(false);
          setProblem({ status: 422, code: "restore_failed", detail: m });
        }}
      />
    );
  }
  const uploading = progress !== null;
  return (
    <div className="space-y-4">
      <p className="text-sm text-muted">
        Moving npme or starting over? Restore a backup (.npmebak) instead of creating an account. This instance must use the master key of the instance that made
        the backup. Afterwards you log in with the admin of the backup.
      </p>
      <FormField label="Setup code" required help="From the container log, as for creating an account.">
        <Input id={codeId} mono autoComplete="off" spellCheck={false} placeholder="XXXX-XXXX-XXXX" value={code} onChange={(e) => setCode(e.target.value)} />
      </FormField>
      <div>
        <label htmlFor={fileId} className="mb-1.5 block text-sm font-medium">
          Backup file (.npmebak)
        </label>
        <input
          id={fileId}
          type="file"
          accept=".npmebak"
          disabled={uploading}
          onChange={(e) => {
            setFile(e.target.files?.[0] ?? null);
            setProblem(null);
          }}
          className="block w-full text-sm text-muted file:mr-3 file:h-9 file:rounded-md file:border file:border-line file:bg-surface file:px-3.5 file:text-sm file:font-medium file:text-ink hover:file:bg-raised disabled:opacity-60"
        />
      </div>
      <div className="flex items-center gap-2">
        <Checkbox id={analyticsId} checked={withAnalytics} onCheckedChange={(c) => setWithAnalytics(c === true)} disabled={uploading} />
        <label htmlFor={analyticsId} className="text-sm">
          Also restore the analytics data (when the backup has it)
        </label>
      </div>
      {progress && file && (
        <p role="status" className="text-[13px] text-muted">
          Uploading {file.name}: {formatBytes(progress.loaded)} of {formatBytes(progress.total)}
          {progress.loaded >= progress.total && ". npme is checking the file…"}
        </p>
      )}
      <ProblemAlert problem={problem} />
      <Button className="w-full justify-center" onClick={send} disabled={!file || code.trim() === "" || uploading} pending={uploading}>
        <Upload aria-hidden />
        Restore backup
      </Button>
    </div>
  );
}
