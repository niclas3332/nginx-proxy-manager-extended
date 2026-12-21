import { Check, ExternalLink, LoaderCircle, Play, RotateCw, Square, X } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { toast } from "../../components/ui/toast";
import { cn } from "../../lib/cn";
import { formatDateTime, formatNumber, formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { useInstance, useInstancePath } from "../fleet/instance";
import { NewHostButton } from "../hosts/HostDialog";
import { invalidateApps, useAppVersions, useLifecycle, type App } from "./api";
import { StateBadge } from "./AppsPage";
import { deploySteps, formatBytes, runtimeLabel } from "./model";

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid gap-0.5 py-2 sm:grid-cols-[12rem_1fr] sm:gap-4">
      <dt className="text-[13px] text-muted">{label}</dt>
      <dd className="min-w-0 text-sm break-words">{children}</dd>
    </div>
  );
}

function When({ at }: { at: string }) {
  return <span title={formatDateTime(at)}>{formatRelative(at)}</span>;
}

/** "Exited with code 1" / "Ended by SIGKILL" and when. */
function LastExit({ exit }: { exit: NonNullable<App["last_exit"]> }) {
  return (
    <>
      {exit.signal ? `Ended by ${exit.signal}` : `Exited with code ${exit.code}`}, <When at={exit.at} />
    </>
  );
}

function Actions({ app }: { app: App }) {
  const life = useLifecycle();
  const run = (action: "start" | "stop" | "restart") =>
    life.mutateAsync(
      { id: app.id, action },
      {
        onSuccess: () => toast({ title: action === "start" ? "Starting the app" : action === "stop" ? "Stopping the app" : "Restarting the app", description: app.name }),
      },
    );
  const failed = (e: unknown) => {
    const p = toProblem(e);
    toast({ tone: "danger", title: p.detail ?? "The request failed", description: p.hint });
  };
  const wantsRun = app.desired_state === "running";
  const pending = (a: string) => life.isPending && life.variables?.action === a;
  return (
    <>
      {!wantsRun || app.state === "crashed" || app.stop_reason === "memory_guard" ? (
        <Button size="sm" onClick={() => run("start").catch(failed)} pending={pending("start")} disabled={life.isPending || !app.active_version}>
          <Play aria-hidden />
          Start
        </Button>
      ) : (
        <Button variant="secondary" size="sm" onClick={() => run("restart").catch(failed)} pending={pending("restart")} disabled={life.isPending}>
          <RotateCw aria-hidden />
          Restart
        </Button>
      )}
      {wantsRun && (
        <ConfirmDialog
          trigger={
            <Button variant="secondary" size="sm" disabled={life.isPending}>
              <Square aria-hidden />
              Stop
            </Button>
          }
          title={`Stop "${app.name}"?`}
          description="The app stops and nginx answers 503 for its hosts until you start it again. It also stays stopped after a restart of npme."
          confirmLabel="Stop app"
          destructive
          pending={pending("stop")}
          problem={life.error && life.variables?.action === "stop" ? toProblem(life.error) : null}
          onOpenChange={(o) => !o && life.reset()}
          onConfirm={() => run("stop")}
        />
      )}
    </>
  );
}

function StateCard({ app }: { app: App }) {
  const can = useCan();
  const r = app.resources;
  const v = app.active_version;
  return (
    <Card>
      <CardHeader title="State" actions={can("apps:write", "app", app.id) && <Actions app={app} />} />
      <CardContent className="py-2">
        <dl className="divide-y divide-line">
          <Row label="State">
            <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <StateBadge app={app} />
              {app.state_since && (
                <span className="text-[13px] text-muted">
                  since <When at={app.state_since} />
                </span>
              )}
              {app.desired_state === "stopped" && app.state !== "stopped" && <span className="text-[13px] text-muted">(stopping on request)</span>}
            </span>
          </Row>
          {app.stop_reason === "memory_guard" && (
            <Row label="Stopped by">
              The container memory guard: the container was near its memory limit. npme does not start the app by itself; start it when memory is free.
            </Row>
          )}
          {app.next_restart_at && app.state === "backoff" && (
            <Row label="Next restart">
              <When at={app.next_restart_at} />
            </Row>
          )}
          {app.last_exit && (
            <Row label="Last exit">
              <LastExit exit={app.last_exit} />
            </Row>
          )}
          <Row label="Automatic restarts">{formatNumber(app.restarts)} since the last start</Row>
          <Row label="Live version">
            {v ? (
              <>
                <span className="font-mono text-[13px] font-medium">#{v.number}</span>
                {v.label && <span className="ml-1.5">{v.label}</span>}
                {v.activated_at && (
                  <span className="ml-1.5 text-[13px] text-muted">
                    live since <When at={v.activated_at} />
                  </span>
                )}
              </>
            ) : (
              <span className="text-muted">Nothing live yet: upload a version.</span>
            )}
          </Row>
          <Row label="Runtime">{runtimeLabel(app.runtime)}</Row>
          <Row label="Instance">
            {app.port > 0 ? (
              <span className="font-mono text-[13px]">127.0.0.1:{app.port}</span>
            ) : (
              <span className="text-muted">Not started yet</span>
            )}
            <span className="ml-1.5 text-[13px] text-muted">(user {app.uid})</span>
          </Row>
          <Row label="Memory and CPU">
            {r && r.processes > 0 ? (
              <span className="tabular-nums">
                {formatBytes(r.rss)}, {formatNumber(Math.round(r.cpu_ratio * 100))}% of a core, {formatNumber(r.processes)} {r.processes === 1 ? "process" : "processes"}
              </span>
            ) : (
              <span className="text-muted">No running process</span>
            )}
          </Row>
          <Row label="Disk">{formatBytes(app.disk_bytes)}</Row>
        </dl>
      </CardContent>
    </Card>
  );
}

const stepIndex = (stage: string) => deploySteps.findIndex((s) => s.stage === stage);

/** Progress of the last upload, build, activation or restart. */
function DeployCard({ app }: { app: App }) {
  const versions = useAppVersions(app.id);
  const d = app.deploy;
  if (!d) return null;
  const v = versions.data?.find((x) => x.id === d.version_id);
  const running = !d.finished_at;
  const failed = d.stage === "failed";
  const at = stepIndex(d.stage);
  return (
    <Card>
      <CardHeader
        title={v ? `Deploy of version #${v.number}` : "Last deploy"}
        description={
          <>
            Started <When at={d.started_at} />
            {d.finished_at && (
              <>
                , ended <When at={d.finished_at} />
              </>
            )}
            .
          </>
        }
        actions={
          failed ? (
            <Badge tone="danger" dot>
              Failed
            </Badge>
          ) : running ? (
            <Badge tone="accent">
              <LoaderCircle className="size-3 animate-spin" aria-hidden />
              Running
            </Badge>
          ) : (
            <Badge tone="ok" dot>
              Done
            </Badge>
          )
        }
      />
      <CardContent className="space-y-3">
        {!failed && (
          <ol className="flex flex-wrap gap-x-5 gap-y-2" aria-label="Deploy steps">
            {deploySteps.map((s, i) => {
              const done = i < at || (s.stage === "done" && at === i);
              const current = i === at && running;
              return (
                <li
                  key={s.stage}
                  className={cn("flex items-center gap-1.5 text-[13px]", done ? "text-ink" : current ? "font-medium text-accent" : "text-muted")}
                  aria-current={current ? "step" : undefined}
                >
                  {done ? (
                    <Check className="size-3.5 text-ok" aria-hidden />
                  ) : current ? (
                    <LoaderCircle className="size-3.5 animate-spin" aria-hidden />
                  ) : (
                    <span className="size-1.5 rounded-full bg-current" aria-hidden />
                  )}
                  {s.label}
                </li>
              );
            })}
          </ol>
        )}
        {failed && (
          <p className="flex gap-2 rounded-lg border border-danger/30 bg-danger-soft px-3.5 py-2.5 text-[13px]">
            <X className="mt-0.5 size-3.5 shrink-0 text-danger" aria-hidden />
            <span className="min-w-0 break-words">{d.error || "The deploy failed."}{" "}
              {v?.stage === "build" || v?.stage === "extract"
                ? "The live version stays as it was; the Versions tab has the build log."
                : "The live version stays as it was; the Logs tab shows why the new instance did not start."}</span>
          </p>
        )}
      </CardContent>
    </Card>
  );
}

function HostsCard({ app }: { app: App }) {
  const can = useCan();
  const path = useInstancePath();
  const inst = useInstance();
  const hosts = app.hosts ?? [];
  const add = can("hosts:write") && (
    <NewHostButton variant="secondary" size="sm" kind="app" appId={app.id} onCreated={() => void invalidateApps(inst)}>
      Create host for this app
    </NewHostButton>
  );
  return (
    <Card>
      <CardHeader title="Hosts" description="Hosts of kind App put this app on a domain." actions={add} />
      <CardContent>
        {hosts.length === 0 ? (
          <p className="text-sm text-muted">No host serves this app yet.</p>
        ) : (
          <ul className="space-y-1.5">
            {hosts.map((h) => (
              <li key={h.id} className="flex flex-wrap items-center gap-x-3 gap-y-1">
                {(h.domains ?? []).map((d) =>
                  d.startsWith("*") ? (
                    <span key={d} className="font-mono text-[13px]">
                      {d}
                    </span>
                  ) : (
                    <a
                      key={d}
                      href={`https://${d}/`}
                      target="_blank"
                      rel="noreferrer noopener"
                      className="inline-flex items-center gap-1 font-mono text-[13px] text-accent underline-offset-2 hover:underline"
                    >
                      {d}
                      <ExternalLink className="size-3.5" aria-hidden />
                      <span className="sr-only">(opens in a new tab)</span>
                    </a>
                  ),
                )}
                {can("hosts:read", "host", h.id) && (
                  <Link to={path(`/hosts/${h.id}`)} className="text-[13px] text-muted underline-offset-2 hover:text-ink hover:underline">
                    Edit host
                  </Link>
                )}
              </li>
            ))}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}

/** Overview tab: state with Start/Stop/Restart, deploy progress, hosts. */
export function OverviewTab({ app }: { app: App }) {
  return (
    <div className="space-y-6">
      <DeployCard app={app} />
      <StateCard app={app} />
      <HostsCard app={app} />
    </div>
  );
}
