import { ChevronRight } from "lucide-react";
import { useId } from "react";
import { Link } from "react-router";
import { QueryState } from "../../components/QueryState";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { SkeletonRows } from "../../components/ui/skeleton";
import { Switch } from "../../components/ui/switch";
import { toast } from "../../components/ui/toast";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { useInstance, useInstancePath } from "../fleet/instance";
import { SettingsButton } from "../settings/SettingsDialog";
import { useHostMonitors, useSetMonitorEnabled, useUptimeSettings } from "./api";
import { formatUptime, type Monitor } from "./model";
import { StateBadge } from "./StateBadge";

const what: Record<string, string> = {
  http: "Requests the upstream directly",
  tcp: "Opens a TCP connection to the upstream",
  passive: "Error rate of the real traffic",
};

function MonitorRow({ m, canWrite }: { m: Monitor; canWrite: boolean }) {
  const id = useId();
  const instancePath = useInstancePath();
  const toggle = useSetMonitorEnabled();
  // Shows the requested state while the request runs.
  const checked = toggle.isPending ? toggle.variables.enabled : m.enabled;
  const setEnabled = (enabled: boolean) =>
    toggle.mutate(
      { id: m.id, enabled },
      {
        onSuccess: () => toast({ title: enabled ? "Check resumed" : "Check paused", description: m.name }),
        onError: (e) => {
          const p = toProblem(e);
          toast({ tone: "danger", title: p.detail ?? `Could not ${enabled ? "resume" : "pause"} the check`, description: p.hint });
        },
      },
    );
  return (
    <li className="flex flex-wrap items-center gap-x-4 gap-y-2 py-3 first:pt-0 last:pb-0">
      <div className="flex min-w-0 flex-1 items-center gap-3">
        <span className="w-20 shrink-0">
          <StateBadge state={m.state} lastError={m.last_error} />
        </span>
        <div className="min-w-0">
          <p className="truncate text-sm font-medium">{m.name}</p>
          <p className="truncate text-[13px] text-muted">{what[m.managed] ?? m.type}</p>
        </div>
      </div>
      <p className="text-[13px] whitespace-nowrap tabular-nums">
        <span className="text-muted">Uptime 24 h </span>
        {formatUptime(m.uptime.h24)}
      </p>
      <div className="flex items-center gap-2">
        <Switch
          id={id}
          checked={checked}
          disabled={!canWrite || toggle.isPending}
          onCheckedChange={setEnabled}
          aria-label={`Check this host: ${m.name}`}
        />
        <label htmlFor={id} className="text-[13px] whitespace-nowrap" aria-hidden>
          Check this host
        </label>
        {m.paused_reason === "host_disabled" && (
          <span className="text-[13px] whitespace-nowrap text-muted">Paused while the host is disabled</span>
        )}
      </div>
      <Link
        to={instancePath(`/uptime/monitors/${m.id}`)}
        className="inline-flex items-center gap-0.5 text-[13px] font-medium text-accent hover:underline"
        aria-label={`Details of ${m.name}`}
      >
        Details
        <ChevronRight className="size-3.5" aria-hidden />
      </Link>
    </li>
  );
}

/**
 * "Uptime checks" on the edit page of a proxy or stream host: its default checks with state, 24 h uptime and a
 * switch to pause them (the opt-out of Ruling 6).
 */
export function HostUptimeSection({ hostId }: { hostId: string }) {
  const can = useCan();
  const inst = useInstance();
  const monitors = useHostMonitors(hostId);
  const settings = useUptimeSettings(can("uptime:read", "*"));
  const canWrite = can("uptime:write", "host", hostId);
  // Every host that gets a default check gets the http/tcp one; without it the traffic check alone is rare.
  const off = settings.data !== undefined && !settings.data.default_checks;
  return (
    <Card>
      <CardHeader
        title="Uptime checks"
        description="npme checks this host on its own. Turn a check off to stop it; it stays paused until you turn it on again."
      />
      <CardContent>
        <QueryState query={monitors} loading={<SkeletonRows rows={2} />}>
          {(list) => {
            const managed = list.filter((m) => m.managed !== "");
            if (managed.length === 0) {
              return (
                <p className="text-sm text-muted">
                  {off ? (
                    <span className="flex flex-wrap items-center gap-2">
                      Default checks are off on this instance.
                      {can("uptime:write", "*") && (
                        <SettingsButton kind="uptime" instance={inst}>
                          Turn them on
                        </SettingsButton>
                      )}
                    </span>
                  ) : (
                    "This host has no default checks."
                  )}
                </p>
              );
            }
            return (
              <ul className="divide-y divide-line">
                {managed.map((m) => (
                  <MonitorRow key={m.id} m={m} canWrite={canWrite} />
                ))}
              </ul>
            );
          }}
        </QueryState>
      </CardContent>
    </Card>
  );
}
