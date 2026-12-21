import { useNavigate } from "react-router";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Card } from "../../components/ui/card";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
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
  const stateOf = (i: (typeof instances)[number]) => {
    const online = i.state === "online" || i.state === "stale" || i.state === "pending" || i.state === "version_mismatch";
    return online || i.ref === null ? "Online" : stateLabel(fleet.find(i.id)?.state ?? "offline");
  };
  const cur = (i: (typeof instances)[number]) => byRef.get(i.ref)?.current;
  const table = useDataTable(instances, {
    search: (i) => [i.name, byRef.get(i.ref)?.version],
    filters: [{ key: "state", label: "State", value: stateOf, kind: "chips" }],
    sorts: {
      name: (i) => i.name,
      version: (i) => byRef.get(i.ref)?.version ?? null,
      state: stateOf,
      cpu: { value: (i) => cur(i)?.cpu_percent ?? null, desc: true },
      ram: { value: (i) => { const c = cur(i); return c ? ramPercent(c.mem_working_set, c.mem_limit, c.host_mem_total) : null; }, desc: true },
      disk: { value: (i) => { const c = cur(i); return c ? percentOf(c.disk_used, c.disk_used + c.disk_free) : null; }, desc: true },
      rps: { value: (i) => { const c = cur(i); return c && c.nginx_req_per_sec >= 0 ? c.nginx_req_per_sec : null; }, desc: true },
    },
    url: true,
  });
  return (
    <QueryState query={status.query} isEmpty={() => instances.length === 0} empty={<p className="text-sm text-muted">No instances.</p>}>
      {() => (
        <>
        {instances.length > 3 && <DataTableToolbar table={table} label="Search instances" placeholder="Search name or version" />}
        {table.empty ? <NoMatch table={table} what="instances" /> : (
        <Card className="overflow-x-auto">
          <Table>
            <THead>
              <TR>
                <SortTH table={table} sortKey="name">Instance</SortTH>
                <SortTH table={table} sortKey="version">Version</SortTH>
                <SortTH table={table} sortKey="state">State</SortTH>
                <SortTH table={table} sortKey="cpu">CPU</SortTH>
                <TH>CPU, 1 h</TH>
                <SortTH table={table} sortKey="ram">RAM</SortTH>
                <SortTH table={table} sortKey="disk">Disk</SortTH>
                <SortTH table={table} sortKey="rps">Requests/s</SortTH>
                <TH>Last seen</TH>
              </TR>
            </THead>
            <TBody>
              <DataTableRows
                table={table}
                colSpan={9}
                row={(i) => {
                const item = byRef.get(i.ref);
                const c = item?.current;
                const lastSeen = i.ref === null ? null : fleet.find(i.id)?.last_seen_at;
                const spark = (histByRef.get(i.ref)?.samples ?? []).map((x) => x.cpu_percent);
                // This controller has no /i/ page: ?view=local shows it on its own; the selection stays.
                const go = () => navigate(i.ref === null ? "/system?view=local" : `/i/${encodeURIComponent(i.ref)}/system`);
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
                        {stateOf(i)}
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
                }}
              />
            </TBody>
          </Table>
        </Card>
        )}
        </>
      )}
    </QueryState>
  );
}
