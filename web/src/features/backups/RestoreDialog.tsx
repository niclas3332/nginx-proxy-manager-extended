import { useCallback, useEffect, useRef, useState } from "react";
import type { Problem } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Dialog, DialogContent, DialogFooter } from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { formatBytes, formatDateTime, formatNumber } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { ikey, useInstance } from "../fleet/instance";
import { useFleetInstances } from "../fleet/lists";
import { cancelRestore, confirmRestore, prepareRestore, useRestoreStatus, type RestoreSummary } from "./api";
import { restoreStep } from "./model";
import { RestartWait } from "./RestartWait";

const countLabels: Record<string, string> = {
  hosts: "Hosts",
  certificates: "Certificates",
  users: "Users",
  api_tokens: "API tokens",
  sites: "Sites",
  apps: "Apps",
  notify_channels: "Notification channels",
  uptime_monitors: "Uptime monitors",
};

function Summary({ s }: { s: RestoreSummary }) {
  const migrates = s.config_schema < s.current_schema;
  return (
    <div className="space-y-3 text-sm">
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
        <dt className="text-muted">Created</dt>
        <dd>{formatDateTime(s.created_at)}</dd>
        <dt className="text-muted">npme version</dt>
        <dd>{s.npme_version}</dd>
        <dt className="text-muted">Schema</dt>
        <dd>
          {s.config_schema} → {s.current_schema}
          {migrates && <span className="text-muted"> (migrated while restoring)</span>}
        </dd>
        <dt className="text-muted">Site files</dt>
        <dd>{formatBytes(s.sites_bytes)}</dd>
        {s.apps.apps > 0 && (
          <>
            <dt className="text-muted">App files</dt>
            <dd>
              {s.apps.apps} {s.apps.apps === 1 ? "app" : "apps"}, {formatBytes(s.apps.bytes)}
              <span className="block text-[13px] text-muted">Unpacked at the restart; missing runtimes are installed again before the apps start.</span>
            </dd>
          </>
        )}
        {s.has_analytics && (
          <>
            <dt className="text-muted">Analytics rows</dt>
            <dd>{formatNumber(s.analytics_rows)}</dd>
          </>
        )}
      </dl>
      <table className="w-full text-[13px]">
        <tbody>
          {Object.entries(s.counts)
            .sort(([a], [b]) => a.localeCompare(b))
            .map(([k, n]) => (
              <tr key={k} className="border-t border-line">
                <td className="py-1 text-muted">{countLabels[k] ?? k}</td>
                <td className="py-1 text-right tabular-nums">{formatNumber(n)}</td>
              </tr>
            ))}
        </tbody>
      </table>
      {s.apps_moved_aside && s.apps_moved_aside.length > 0 && (
        <div role="note" className="rounded-lg border border-warn/40 bg-warn-soft px-3 py-2.5 text-[13px]">
          <p className="font-medium">These apps are not in the backup:</p>
          <ul className="my-1 list-disc pl-5">
            {s.apps_moved_aside.map((a) => (
              <li key={a.id}>
                {a.name} <span className="font-mono text-xs text-muted">{a.id}</span>
              </li>
            ))}
          </ul>
          <p>
            The restore removes them. Their folders, with the app data, are moved to <span className="font-mono">restore/orphaned-apps-…</span> in the data
            folder instead of being deleted.
          </p>
        </div>
      )}
    </div>
  );
}

/**
 * Restore of one backup on the current instance (InstanceProvider; another instance through the controller): prepare
 * (the server checks it), summary + confirmation, then the restart wait. Closing before the confirmation cancels the
 * prepared restore.
 */
export function RestoreDialog({ name, onClose }: { name: string; onClose: () => void }) {
  const inst = useInstance();
  const fleet = useFleetInstances();
  const where = inst === null ? "" : ` on ${fleet.nameOf(inst)}`;
  const [prepareProblem, setPrepareProblem] = useState<Problem | null>(null);
  const [started, setStarted] = useState(false);
  const status = useRestoreStatus(started, inst);
  const [confirmText, setConfirmText] = useState("");
  const [withAnalytics, setWithAnalytics] = useState(true);
  const [confirming, setConfirming] = useState(false);
  const [confirmProblem, setConfirmProblem] = useState<Problem | null>(null);
  const [restarting, setRestarting] = useState(false);
  const [restartFailed, setRestartFailed] = useState<string | null>(null);
  const [notApplied, setNotApplied] = useState(false);
  const ran = useRef(false);

  useEffect(() => {
    if (ran.current) return;
    ran.current = true;
    prepareRestore(name, inst)
      .then(() => setStarted(true))
      .catch((e) => setPrepareProblem(toProblem(e)));
  }, [name, inst]);

  const onFailed = useCallback((m: string) => setRestartFailed(m), []);
  const onNotApplied = useCallback(() => setNotApplied(true), []);

  const s = status.data;
  const step = restarting ? "restart" : restoreStep(s);
  const busyRestarting = step === "restart" && !restartFailed && !notApplied;

  const close = () => {
    if (busyRestarting) return;
    if (!restarting) void cancelRestore(inst).catch(() => undefined);
    queryClient.removeQueries({ queryKey: ikey(inst, qk.restore) });
    onClose();
  };

  const confirm = async () => {
    setConfirming(true);
    setConfirmProblem(null);
    try {
      await confirmRestore(name, Boolean(s?.summary?.has_analytics) && withAnalytics, inst);
      setRestarting(true);
    } catch (e) {
      setConfirmProblem(toProblem(e));
    } finally {
      setConfirming(false);
    }
  };

  const summary = s?.summary;
  return (
    <Dialog open onOpenChange={(o) => !o && close()}>
      <DialogContent
        title={`Restore backup${where}`}
        description={<span className="font-mono text-xs break-all">{name}</span>}
        onInteractOutside={(e) => e.preventDefault()}
        onEscapeKeyDown={(e) => busyRestarting && e.preventDefault()}
      >
        <ProblemAlert problem={prepareProblem} />
        {!prepareProblem && (step === "idle" || step === "prepare") && !restartFailed && (
          <p role="status" className="text-sm text-muted">
            Checking the backup…
          </p>
        )}
        {step === "failed" && s && (
          <ProblemAlert problem={{ status: 422, code: "restore_failed", detail: s.error || "The backup cannot be restored.", hint: "Nothing was changed." }} />
        )}
        {step === "summary" && summary && (
          <div className="space-y-4">
            <Summary s={summary} />
            {summary.has_analytics && (
              <div className="flex items-center gap-2">
                <Checkbox id="restore-analytics" checked={withAnalytics} onCheckedChange={(c) => setWithAnalytics(c === true)} />
                <label htmlFor="restore-analytics" className="text-sm">
                  Also restore the analytics data
                </label>
              </div>
            )}
            <p className="rounded-lg border border-warn/40 bg-warn-soft px-3 py-2.5 text-[13px]">
              {inst === null
                ? "All current settings, hosts, users and tokens are replaced by the backup. A backup of the current state is made first. npme restarts; you will log in again."
                : `All current settings, hosts, users and tokens of ${fleet.nameOf(inst)} are replaced by the backup. A backup of its current state is made first. It restarts and is offline for a short time; its link to this controller stays.`}
            </p>
            <div className="space-y-1.5">
              <label htmlFor="restore-confirm" className="block text-sm font-medium">
                Type <span className="font-mono">restore</span> to confirm
              </label>
              <Input id="restore-confirm" mono value={confirmText} onChange={(e) => setConfirmText(e.target.value)} autoComplete="off" />
            </div>
            <ProblemAlert problem={confirmProblem} />
          </div>
        )}
        {step === "restart" &&
          (restartFailed ? (
            <ProblemAlert problem={{ status: 500, code: "restore_failed", detail: restartFailed }} />
          ) : notApplied ? (
            <p role="status" className="text-sm">
              {inst === null
                ? "npme restarted, but your session from before the restore still works, so the restore did not replace the data. Close this dialog: the result is shown under “Last restore” on this page."
                : "The instance is back. Close this dialog: the result is shown under “Last restore” on this page."}
            </p>
          ) : (
            <RestartWait instance={inst} onFailed={onFailed} onNotApplied={onNotApplied} />
          ))}
        {!busyRestarting && (
          <DialogFooter>
            <Button variant="secondary" onClick={close}>
              {step === "summary" ? "Cancel" : "Close"}
            </Button>
            {step === "summary" && (
              <Button variant="destructive" disabled={confirmText !== "restore"} pending={confirming} onClick={confirm}>
                Restore and restart
              </Button>
            )}
          </DialogFooter>
        )}
      </DialogContent>
    </Dialog>
  );
}
