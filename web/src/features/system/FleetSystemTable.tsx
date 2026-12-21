import { useNavigate } from "react-router";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Card } from "../../components/ui/card";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { cn } from "../../lib/cn";
import { formatRelative } from "../../lib/format";
import { useFleetInstances, useLiveFleet } from "../fleet/lists";
import { stateLabel, stateTone } from "../fleet/model";
import type { SystemHistory, SystemStatus } from "./api";
import { formatPct, levelOf, levelText, percentOf, ramPercent } from "./format";

const pickStatus = (b: unknown) => [b as SystemStatus];
const pickHistory = (b: unknown) => [b as SystemHistory];

function Spark({ values }: { values: number[] }) {
  if (values.length < 2) return <span className="text-muted">—</span>;
  const w = 80;
  const h = 20;
  const pts = values.map((v, i) => `${((i / (values.length - 1)) * w).toFixed(1)},${(h - (Math.min(100, Math.max(0, v)) / 100) * h).toFixed(1)}`).join(" ");
  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="h-5 w-20 text-accent" aria-hidden>
      <polyline points={pts} fill="none" stroke="currentColor" strokeWidth="1.5" />
    </svg>
  );
}

function Pct({ value }: { value: number | null }) {
  return <span className={cn("tabular-nums", levelText[levelOf(value)])}>{formatPct(value)}</span>;
}

/** One row per instance from get-system-status; sparklines (CPU, last hour) from get-system-history. */
export function FleetSystemTable() {
  const navigate = useNavigate();
  const fleet = useFleetInstances();
  const status = useLiveFleet("get-system-status", {}, pickStatus, { key: ["system", "fleet-status"], refetchInterval: 10_000 });
  const history = useLiveFleet("get-system-history", { range: "1h" }, pickHistory, { key: ["system", "fleet-history"], refetchInterval: 60_000, retry: () => false });
  const instances = status.instances ?? [];
  const byRef = new Map((status.query.data ?? []).map((x) => [x._instance, x]));
  const histByRef = new Map((history.query.data ?? []).map((x) => [x._instance, x]));
  const own = byRef.get(null)?.version;
  return (
    <QueryState query={status.query} isEmpty={() => instances.length === 0} empty={<p className="text-sm text-muted">No instances.</p>}>
      {() => (
        <Card className="overflow-x-auto">
          <Table>
            <THead>
              <TR>
                <TH>Instance</TH>
                <TH>Version</TH>
                <TH>State</TH>
                <TH>CPU</TH>
                <TH>CPU, 1 h</TH>
                <TH>RAM</TH>
                <TH>Disk</TH>
                <TH>Requests/s</TH>
                <TH>Last seen</TH>
              </TR>
            </THead>
            <TBody>
              {instances.map((i) => {
                const item = byRef.get(i.ref);
                const c = item?.current;
                const online = i.state === "online" || i.state === "stale" || i.state === "pending" || i.state === "version_mismatch";
                const lastSeen = i.ref === null ? null : fleet.find(i.id)?.last_seen_at;
                const spark = (histByRef.get(i.ref)?.samples ?? []).map((x) => x.cpu_percent);
                const go = () => navigate(i.ref === null ? "/system?instance=local" : `/i/${encodeURIComponent(i.ref)}/system`);
                return (
                  <TR key={i.id} className="cursor-pointer" onClick={go}>
                    <TD>
                      <button type="button" className="font-medium underline-offset-2 hover:underline" onClick={(e) => { e.stopPropagation(); go(); }}>
                        {i.name}
                      </button>
                    </TD>
                    <TD>
                      {item ? item.version : "—"}
                      {item && own && item.version !== own && (
                        <Badge tone="warn" className="ml-1.5">
                          Version mismatch
                        </Badge>
                      )}
                    </TD>
                    <TD>
                      <Badge tone={stateTone(i.ref === null ? "online" : (fleet.find(i.id)?.state ?? "offline"))} dot>
                        {online || i.ref === null ? "Online" : stateLabel(fleet.find(i.id)?.state ?? "offline")}
                      </Badge>
                    </TD>
                    <TD>{c ? <Pct value={c.cpu_percent} /> : "—"}</TD>
                    <TD>
                      <Spark values={spark} />
                    </TD>
                    <TD>{c ? <Pct value={ramPercent(c.mem_working_set, c.mem_limit, c.host_mem_total)} /> : "—"}</TD>
                    <TD>{c ? <Pct value={percentOf(c.disk_used, c.disk_used + c.disk_free)} /> : "—"}</TD>
                    <TD className="tabular-nums">{c ? (c.nginx_req_per_sec < 0 ? "—" : c.nginx_req_per_sec) : "—"}</TD>
                    <TD className="text-muted">{c ? "now" : lastSeen ? formatRelative(lastSeen) : (i.error ?? "—")}</TD>
                  </TR>
                );
              })}
            </TBody>
          </Table>
        </Card>
      )}
    </QueryState>
  );
}
