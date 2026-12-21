import { useQuery } from "@tanstack/react-query";
import { ServerOff } from "lucide-react";
import type { ReactNode } from "react";
import { ApiError, clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import type { components } from "../../api/schema";
import { CodeBlock } from "../../components/CodeBlock";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Skeleton } from "../../components/ui/skeleton";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { formatDateTime, formatRelative } from "../../lib/format";
import { problemCode } from "../../lib/problem";
import { ikey, instancePath, useInstance } from "../fleet/instance";
import { Link } from "react-router";
import { useFleetInstances, useLiveFleet, useSelection } from "../fleet/lists";
import { SwitchInstanceButton } from "../fleet/SelectionHint";
import { groupNotes, instanceSetText } from "../fleet/notes";

export type NginxStatus = components["schemas"]["NginxStatusBody"];

const notManagedCode = "nginx_unavailable";

/**
 * nginx process state, refreshed every 30 s. 503 nginx_unavailable (npme runs with NPME_NGINX=off) is final: no
 * retry, no polling.
 */
export function useNginxStatus(enabled = true) {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.nginxStatus),
    enabled,
    queryFn: async (): Promise<NginxStatus> => unwrap(await clientFor(inst).GET("/api/v1/nginx/status")),
    retry: nginxRetry,
    refetchInterval: (q) => (problemCode(q.state.error) === notManagedCode ? false : 30_000),
  });
}

/** Retry rule of the nginx queries: like the default, but nginx_unavailable is final. */
export function nginxRetry(failureCount: number, error: Error): boolean {
  return problemCode(error) !== notManagedCode && !(error instanceof ApiError && error.status < 500) && failureCount < 2;
}

/** True when the error says npme does not run nginx (NPME_NGINX=off). */
export function isNginxNotManaged(e: unknown): boolean {
  return problemCode(e) === notManagedCode;
}

/** Shown instead of the status when npme does not start nginx itself. */
export function NginxNotManaged() {
  return (
    <div className="flex gap-3 rounded-lg bg-raised/60 px-3.5 py-3 text-sm">
      <ServerOff className="mt-0.5 size-4 shrink-0 text-muted" aria-hidden />
      <div>
        <p className="font-medium">nginx is not managed (NPME_NGINX=off)</p>
        <p className="mt-0.5 text-[13px] text-muted">
          This npme only runs the admin API. Hosts are saved, but no nginx serves them. Start npme without NPME_NGINX=off to run nginx.
        </p>
      </div>
    </div>
  );
}

/** "3 hours ago" with the exact time below; "–" when the time is unknown. */
function When({ value }: { value?: string }) {
  if (!value) return <span className="text-muted">–</span>;
  return (
    <span>
      {formatRelative(value)}
      <span className="block text-xs text-muted">{formatDateTime(value)}</span>
    </span>
  );
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid gap-1 py-2.5 sm:grid-cols-[11rem_1fr] sm:gap-4">
      <dt className="text-[13px] text-muted">{label}</dt>
      <dd className="min-w-0 text-sm">{children}</dd>
    </div>
  );
}

function StatusList({ s }: { s: NginxStatus }) {
  return (
    <div className="space-y-4">
      {s.last_reload_error && (
        <div className="space-y-2">
          <p className="text-sm font-medium text-danger">The last reload failed. nginx still runs the previous config.</p>
          <CodeBlock text={s.last_reload_error} copy />
        </div>
      )}
      <dl className="divide-y divide-line">
        <Row label="State">
          {s.running ? (
            <Badge tone="ok" dot>
              Running
            </Badge>
          ) : (
            <Badge tone="danger" dot>
              Not running
            </Badge>
          )}
        </Row>
        <Row label="Process ID">{s.pid ? <span className="font-mono text-[13px]">{s.pid}</span> : <span className="text-muted">–</span>}</Row>
        <Row label="Started">
          <When value={s.started_at} />
        </Row>
        <Row label="Last reload">
          <When value={s.last_reload} />
        </Row>
        <Row label="Restarts">
          {s.restarts}
          <span className="block text-xs text-muted">How often npme had to start nginx again after it stopped.</span>
        </Row>
        <Row label="Last exit">
          {s.last_exit ? <span className="font-mono text-[13px] break-words">{s.last_exit}</span> : <span className="text-muted">–</span>}
        </Row>
        <Row label="Config generation">
          {s.generation ? (
            <span className="font-mono text-[13px] break-all">{s.generation}</span>
          ) : (
            <span className="text-muted">No config written yet</span>
          )}
          <span className="block text-xs text-muted">Each change writes a new set of config files; this is the one nginx runs.</span>
        </Row>
      </dl>
    </div>
  );
}

const pickStatus = (b: unknown) => [b as NginxStatus];

/** Text of an instance whose nginx state is unknown (no answer, nginx off, no permission). */
function missingText(error: string | undefined): string {
  if (error === notManagedCode) return "Not managed (NPME_NGINX=off)";
  if (error === "instance_offline") return "Instance offline";
  if (error === "instance_timeout") return "No answer in time";
  if (error === "missing_scope" || error === "instance_missing_scope") return "No permission";
  return error ? `Unknown (${error})` : "Unknown";
}

/** The nginx state of every instance (get-fleet-live nginx-status), one row each; "Switch" selects the instance (its Settings). */
function FleetNginxTable() {
  const { query, instances } = useLiveFleet<NginxStatus>("nginx-status", {}, pickStatus, { key: qk.nginxStatus, refetchInterval: 30_000 });
  return (
    <QueryState query={query} loading={<Skeleton className="h-24" />} isEmpty={() => false}>
      {(items) => {
        const byId = new Map(items.map((x) => [x._instance ?? "local", x]));
        return (
          <div className="space-y-3">
            <Table>
              <THead>
                <tr>
                  <TH>Instance</TH>
                  <TH>State</TH>
                  <TH className="hidden sm:table-cell">Last reload</TH>
                  <TH className="hidden sm:table-cell">Restarts</TH>
                  <TH className="hidden md:table-cell">Config generation</TH>
                </tr>
              </THead>
              <TBody>
                {(instances ?? []).map((i) => {
                  const s = byId.get(i.id);
                  return (
                    <TR key={i.id}>
                      <TD>
                        <span className="flex flex-wrap items-baseline gap-x-2">
                          <span className="font-medium">{i.name}</span>
                          <SwitchInstanceButton instance={i.ref} label="Switch" className="text-xs text-accent hover:underline" />
                        </span>
                      </TD>
                      <TD>
                        {s ? (
                          <span className="flex flex-wrap items-center gap-1.5">
                            <Badge tone={s.running ? "ok" : "danger"} dot>
                              {s.running ? "Running" : "Not running"}
                            </Badge>
                            {s.last_reload_error && <Badge tone="danger">Last reload failed</Badge>}
                          </span>
                        ) : (
                          <span className="text-[13px] text-muted">{missingText(i.error)}</span>
                        )}
                      </TD>
                      <TD className="hidden text-[13px] sm:table-cell">{s?.last_reload ? formatRelative(s.last_reload) : "–"}</TD>
                      <TD className="hidden tabular-nums sm:table-cell">{s ? s.restarts : "–"}</TD>
                      <TD className="hidden max-w-48 truncate font-mono text-[12px] md:table-cell">{s?.generation || "–"}</TD>
                    </TR>
                  );
                })}
              </TBody>
            </Table>
            {/* The same reload error on several instances is shown once with their names (each links to its System page). */}
            {groupNotes(items.filter((s) => s.last_reload_error).map((s) => ({ name: s._instanceName, text: s.last_reload_error! }))).map((g) => {
              const failed = items.filter((s) => s.last_reload_error?.trim() === g.text);
              return (
                <div key={g.text} className="space-y-2">
                  <p className="text-sm font-medium text-danger">
                    The last reload on {instanceSetText(g.names, (instances ?? items).length)} failed. nginx still runs the previous config.{" "}
                    {failed.length === 1 ? (
                      <Link to={instancePath(failed[0]._instance, "/system")} className="font-normal underline underline-offset-2">
                        System
                      </Link>
                    ) : (
                      <>
                        System:{" "}
                        {failed.map((s, n) => (
                          <span key={s._instance ?? "local"}>
                            {n > 0 && ", "}
                            <Link to={instancePath(s._instance, "/system")} className="font-normal underline underline-offset-2">
                              {s._instanceName}
                            </Link>
                          </span>
                        ))}
                      </>
                    )}
                  </p>
                  <CodeBlock text={g.text} copy />
                </div>
              );
            })}
          </div>
        );
      }}
    </QueryState>
  );
}

/**
 * nginx process status: running, PID, reloads, restarts, last error, active config generation. Under All on a
 * controller one row per instance.
 */
export function NginxStatusCard() {
  const inst = useInstance();
  const fleet = useFleetInstances();
  const sel = useSelection();
  const all = inst === null && fleet.isController && sel.value === "all";
  const status = useNginxStatus(!all);
  const notManaged = isNginxNotManaged(status.error);
  if (all) {
    return (
      <Card>
        <CardHeader title="nginx" description="The web server of every instance. Pick an instance to see its process details." />
        <CardContent>
          <FleetNginxTable />
        </CardContent>
      </Card>
    );
  }
  return (
    <Card>
      <CardHeader title="nginx" description="The web server that answers requests for your hosts. npme starts it, writes its config and reloads it after each change." />
      <CardContent>
        {notManaged ? (
          <NginxNotManaged />
        ) : (
          <QueryState
            query={status}
            loading={
              <div className="space-y-3" role="status" aria-label="Loading">
                <Skeleton className="h-5 w-24" />
                <Skeleton className="h-4 w-48" />
                <Skeleton className="h-4 w-40" />
              </div>
            }
          >
            {(s) => <StatusList s={s} />}
          </QueryState>
        )}
      </CardContent>
    </Card>
  );
}
