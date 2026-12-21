import { HeartPulse, Server, TriangleAlert, X } from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { EmptyState } from "../../components/EmptyState";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable, type FilterDef, type GroupDef, type SortDef } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { cn } from "../../lib/cn";
import type { TableState } from "../../lib/dataTable";
import { domainGroup, otherGroup } from "../../lib/domainGroup";
import { formatDateTime, formatMs, formatRelative } from "../../lib/format";
import { useCan } from "../auth/useMe";
import { rowHostKey } from "../analytics/api";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, instancePath } from "../fleet/instance";
import { InstanceTabs, inSelection, instanceKey, instancesInSelection } from "../fleet/InstanceTabs";
import { rowKey, selectionRef, useFleetInstances, useLiveFleet, useMergedList, useSelection, type Tagged } from "../fleet/lists";
import { NewOnInstanceButton } from "../fleet/RunsOn";
import { hostsQuery, type Host } from "../hosts/api";
import { OpenHostLink } from "../hosts/HostLinks";
import { qk } from "../../api/keys";
import { monitorsQuery, useUptimeSettings, type UptimeSettings } from "./api";
import { formatUptime, icmpNote, icmpNoteFor, isPaused, locationCount, targetOf, typeLabels, type Monitor, type UptimeState } from "./model";
import { StateBadge, stateLabel } from "./StateBadge";
import { UptimeBars } from "./UptimeBars";

/** The ICMP note of Ruling 9, shown on pages with ping monitors while ping cannot run. on: the instances it names (under All). */
export function IcmpBanner({ className, on, total }: { className?: string; on?: string[]; total?: number }) {
  return (
    <div role="status" className={cn("flex gap-3 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-[13px]", className)}>
      <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
      <p className="min-w-0 break-words">{on ? icmpNoteFor(on, total) : icmpNote}</p>
    </div>
  );
}

type Row = Tagged<Monitor>;

/** Key of an object of one instance: IDs of two instances may be equal. */
function scoped(m: { _instance: string | null }, id: string): string {
  return `${m._instance ?? "local"}:${id}`;
}

/** The ICMP note when the instance in scope cannot ping. */
function IcmpNotice() {
  const can = useCan();
  const settings = useUptimeSettings(can("uptime:read", "*"));
  return settings.data?.icmp_available === false ? <IcmpBanner /> : null;
}

const pickUptimeSettings = (b: unknown) => [b as UptimeSettings];
const uptimeSettingsLiveKey = [...qk.uptimeSettings, "live"] as const;

/** Under All on a controller: the ICMP note naming every instance that has ping monitors and cannot ping. */
function AllIcmpNotice({ pingInstances }: { pingInstances: Set<string> }) {
  const can = useCan();
  const live = useLiveFleet<UptimeSettings>("get-uptime-settings", {}, pickUptimeSettings, {
    key: uptimeSettingsLiveKey,
    enabled: can("uptime:read", "*") && pingInstances.size > 0,
  });
  const names = (live.query.data ?? []).filter((s) => s.icmp_available === false && pingInstances.has(s._instance ?? "local")).map((s) => s._instanceName);
  return names.length > 0 ? <IcmpBanner on={names} total={(live.query.data ?? []).length} /> : null;
}

/** State of a monitor for filters and groups: paused also when its host is disabled. */
function stateOf(m: Monitor): UptimeState {
  return isPaused(m) ? "paused" : m.state;
}

/** Order of the state groups and the state sort: what needs attention first. */
const stateRank: Record<UptimeState, number> = { down: 0, unknown: 1, pending: 2, up: 3, paused: 4 };
const stateOptions = (["down", "unknown", "pending", "up", "paused"] as UptimeState[]).map((s) => ({ value: s, label: stateLabel(s) }));

/**
 * Domain group of a monitor: the first domain of its host; without a host the host name of its target (URL of an http
 * monitor, host of a tcp, ping or certificate monitor); Other for IP addresses, streams and the rest.
 */
function monitorGroup(m: Row, hostDomains: Map<string, string[]> | null, by: "domain" | "parent"): string {
  const name = m.host_id ? hostDomains?.get(scoped(m, m.host_id))?.[0] : (m.http?.url ?? m.tcp?.host ?? m.ping?.host ?? m.cert?.host);
  return (name && domainGroup(name, by)) || otherGroup;
}

/** /uptime?state=down|paused|all, ?type=, ?q=, ?group=: links from other pages start the table with these choices. */
function initialState(params: URLSearchParams, groups: string[]): Partial<TableState> {
  const filters: Record<string, string[]> = {};
  const s = params.get("state");
  if (s === "down" || s === "paused") filters.state = [s];
  const t = params.get("type");
  if (t && Object.hasOwn(typeLabels, t)) filters.type = [t];
  const g = params.get("group") ?? "state";
  const group = g.startsWith("instance") ? "instance" : g;
  return { query: params.get("q") ?? "", filters, group: groups.includes(group) ? group : null, sort: { key: "name", dir: "asc" } };
}

/**
 * /uptime: every monitor with its state, the last 24 hours and the uptime; refetched every 10 s (fleet list) or 30 s.
 * Instance tabs on a controller, then search, filters (state, type, default checks), sortable columns and grouping
 * (by state by default: down first). ?host=<scoped host key> narrows to the checks of one host (the host page's
 * "Uptime checks" link).
 */
export function MonitorsTab() {
  const can = useCan();
  const fleet = useFleetInstances();
  const sel = useSelection();
  const [params, setParams] = useSearchParams();
  const { query: monitors, instances } = useMergedList({
    op: "list-uptime-monitors",
    local: monitorsQuery,
    pick: (b) => (b as { monitors?: Monitor[] | null }).monitors ?? [],
    selection: "all",
  });
  const { query: hosts } = useMergedList({
    op: "list-hosts",
    local: hostsQuery,
    pick: (b) => (b as { hosts?: Host[] | null }).hosts ?? [],
    enabled: can("hosts:read"),
    selection: "all",
  });
  const hostNames = useMemo(() => (hosts.data ? new Map(hosts.data.map((h) => [scoped(h, h.id), h.name])) : null), [hosts.data]);
  const hostDomains = useMemo(() => (hosts.data ? new Map(hosts.data.map((h) => [scoped(h, h.id), h.domains ?? []])) : null), [hosts.data]);
  const hostOf = (m: Row) => (m.host_id ? (hostNames?.get(scoped(m, m.host_id)) ?? null) : null);
  const showInstance = fleet.isController && sel.value === "all";
  // The ICMP note is a setting of each instance: the selected one, with All every instance with ping monitors.
  const settingsOf = selectionRef(sel.value) ?? null;

  const host = params.get("host") ?? "";
  const ofHost = (m: Row) => host === "" || (m.host_id !== "" && rowHostKey({ host_id: m.host_id, _instance: m._instance }) === host);
  const all = (monitors.data ?? []).filter(ofHost);
  const rows = inSelection(all, sel.value);

  const filters: FilterDef<Row>[] = [
    { key: "state", label: "State", kind: "chips", value: stateOf, options: stateOptions },
    { key: "type", label: "Type", value: (m) => m.type, labelOf: (t) => typeLabels[t as Monitor["type"]] ?? t },
    {
      key: "managed",
      label: "Kind",
      value: (m) => (m.managed ? "default" : "own"),
      options: [
        { value: "default", label: "Default checks of hosts" },
        { value: "own", label: "Own monitors" },
      ],
    },
  ];
  const groups: GroupDef<Row>[] = [
    {
      key: "state",
      label: "Group by state",
      value: (m) => ({ key: String(stateRank[stateOf(m)]), name: stateLabel(stateOf(m)) }),
      compare: (a, b) => a.key.localeCompare(b.key),
    },
    { key: "domain", label: "Group by domain", value: (m) => monitorGroup(m, hostDomains, "domain"), last: [otherGroup] },
    { key: "parent", label: "Group by parent domain", value: (m) => monitorGroup(m, hostDomains, "parent"), last: [otherGroup] },
    {
      key: "host",
      label: "Group by host",
      value: (m) => {
        const name = hostOf(m);
        return name === null ? { key: "~", name: "No host" } : { key: scoped(m, m.host_id), name };
      },
      last: ["No host"],
    },
    { key: "type", label: "Group by type", value: (m) => typeLabels[m.type] },
  ];
  if (showInstance) groups.push({ key: "instance", label: "Group by instance", value: (m) => ({ key: instanceKey(m), name: m._instanceName }) });
  const sorts: Record<string, SortDef<Row>> = {
    state: (m) => stateRank[stateOf(m)],
    name: (m) => m.name,
    instance: (m) => m._instanceName,
    type: (m) => typeLabels[m.type],
    uptime: (m) => m.uptime.h24 ?? null,
    response: { value: (m) => (m.last_ms >= 0 ? m.last_ms : null), desc: true },
    checked: { value: (m) => (m.last_check_at ? Date.parse(m.last_check_at) : null), desc: true },
  };
  const [initial] = useState(() => initialState(params, groups.map((g) => g.key)));
  const table = useDataTable(rows, {
    search: (m) => [m.name, targetOf(m), hostOf(m), m._instanceName, typeLabels[m.type]],
    filters,
    groups,
    sorts,
    initial,
    url: true,
  });

  const clearHost = () =>
    setParams(
      (p) => {
        p.delete("host");
        return p;
      },
      { replace: true },
    );
  const downOn = (key: string) => {
    const n = (key === "all" ? all : all.filter((m) => instanceKey(m) === key)).filter((m) => stateOf(m) === "down").length;
    return n > 0 ? <span className="text-xs font-normal text-danger">{n} down</span> : null;
  };
  const columns = 7 + (showInstance ? 1 : 0);

  const row = (m: Row) => {
    const hostName = hostOf(m);
    return (
      <TR key={rowKey(m)} className={cn("relative", isPaused(m) && "text-muted")}>
        <TD className="w-24">
          <StateBadge state={m.state} lastError={m.last_error} />
        </TD>
        <TD className="max-w-40 sm:max-w-72">
          {/* The link covers the whole row (after:inset-0), so a click anywhere opens the monitor. */}
          <Link to={instancePath(m._instance, `/uptime/monitors/${m.id}`)} className="block truncate font-medium text-ink after:absolute after:inset-0 hover:underline">
            {m.name}
          </Link>
          <span className="mt-1 flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted">
            {m.managed && <Badge tone="accent">Default check</Badge>}
            {m.host_id && hostName !== null ? (
              <Link to={instancePath(m._instance, `/hosts/${m.host_id}`)} className="relative z-10 truncate hover:text-ink hover:underline">
                {hostName}
              </Link>
            ) : (
              <span className="truncate font-mono text-[11.5px]">{targetOf(m)}</span>
            )}
            {(m.locations ?? []).length > 0 && <span className="whitespace-nowrap">{locationCount((m.locations ?? []).length)}</span>}
          </span>
        </TD>
        {showInstance && (
          <TD className="max-w-32">
            <span className="block truncate text-[13px]">{m._instanceName}</span>
          </TD>
        )}
        <TD className="hidden text-[13px] whitespace-nowrap md:table-cell">{typeLabels[m.type]}</TD>
        <TD className="hidden sm:table-cell">
          <UptimeBars hours={m.last_24h} />
        </TD>
        <TD className="hidden text-[13px] whitespace-nowrap tabular-nums lg:table-cell">
          {formatUptime(m.uptime.h24)} <span className="text-muted">/</span> {formatUptime(m.uptime.d30)}
        </TD>
        <TD className="hidden text-[13px] whitespace-nowrap tabular-nums xl:table-cell">
          {m.last_ms >= 0 ? formatMs(m.last_ms) : <span className="text-muted">–</span>}
        </TD>
        <TD className="hidden text-[13px] whitespace-nowrap sm:table-cell">
          {m.last_check_at ? <span title={formatDateTime(m.last_check_at)}>{formatRelative(m.last_check_at)}</span> : <span className="text-muted">Not yet</span>}
        </TD>
      </TR>
    );
  };

  const hasPing = !showInstance && rows.some((m) => m.type === "ping" && m._instance === settingsOf);
  const pingInstances = new Set(showInstance ? rows.filter((m) => m.type === "ping").map(instanceKey) : []);
  const hostLabel = host ? (hostNames?.get(host.includes(":") ? host : `local:${host}`) ?? "this host") : "";

  return (
    <>
      <InstanceTabs items={all} note={downOn} className="mb-3" />
      <InstanceBanners instances={instancesInSelection(instances, sel.value)} what="monitors" />
      <QueryState
        query={monitors}
        empty={
          <EmptyState
            icon={<HeartPulse />}
            title="No monitors yet"
            description="npme gives every proxy host and TCP stream a default check. Add a monitor to watch any other address, port or certificate."
            action={can("uptime:write", "*") && <NewOnInstanceButton to="/uptime/monitors/new" label="Add monitor" />}
          />
        }
      >
        {() => (
          <div className="space-y-3">
            {pingInstances.size > 0 && <AllIcmpNotice pingInstances={pingInstances} />}
            {hasPing && (
              <InstanceProvider value={settingsOf}>
                <IcmpNotice />
              </InstanceProvider>
            )}
            {host && (
              <p className="flex flex-wrap items-center gap-2 text-[13px]">
                <span className="inline-flex items-center gap-1.5 rounded-full border border-line bg-surface py-0.5 pr-1 pl-2.5">
                  <span className="text-muted">Host</span>
                  <span className="font-medium">{hostLabel}</span>
                  <button type="button" onClick={clearHost} aria-label="Show the monitors of every host" className="grid size-5 place-items-center rounded-full text-muted hover:bg-raised hover:text-ink">
                    <X className="size-3.5" aria-hidden />
                  </button>
                </span>
                <OpenHostLink hostKey={host} />
              </p>
            )}
            {rows.length === 0 ? (
              <EmptyState
                icon={<Server />}
                title={host ? "No checks for this host" : `No monitors on ${fleet.nameOf(settingsOf)}`}
                description={
                  host
                    ? "Proxy hosts and TCP streams get a default check unless default checks are off in the uptime settings."
                    : "The All instances tab lists the monitors of every instance."
                }
              />
            ) : (
              <>
                <DataTableToolbar table={table} label="Search monitors" placeholder="Search name, target, host or instance" />
                {table.empty ? (
                  <NoMatch table={table} what="monitors" />
                ) : (
                  <Table>
                    <THead>
                      <tr>
                        <SortTH table={table} sortKey="state">
                          State
                        </SortTH>
                        <SortTH table={table} sortKey="name">
                          Name
                        </SortTH>
                        {showInstance && (
                          <SortTH table={table} sortKey="instance">
                            Instance
                          </SortTH>
                        )}
                        <SortTH table={table} sortKey="type" className="hidden md:table-cell">
                          Type
                        </SortTH>
                        <TH className="hidden sm:table-cell">Last 24 hours</TH>
                        <SortTH table={table} sortKey="uptime" className="hidden lg:table-cell">
                          Uptime 24 h / 30 d
                        </SortTH>
                        <SortTH table={table} sortKey="response" className="hidden xl:table-cell">
                          Response
                        </SortTH>
                        <SortTH table={table} sortKey="checked" className="hidden sm:table-cell">
                          Last check
                        </SortTH>
                      </tr>
                    </THead>
                    <TBody>
                      <DataTableRows
                        table={table}
                        colSpan={columns}
                        row={row}
                        groupExtra={(g) => {
                          const down = g.items.filter((m) => stateOf(m) === "down").length;
                          return down > 0 && table.state.group !== "state" ? <span className="text-xs font-normal text-danger">{down} down</span> : null;
                        }}
                      />
                    </TBody>
                  </Table>
                )}
              </>
            )}
          </div>
        )}
      </QueryState>
    </>
  );
}
