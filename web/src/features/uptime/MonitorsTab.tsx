import { HeartPulse, Search, TriangleAlert } from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { EmptyState } from "../../components/EmptyState";
import { FormField } from "../../components/FormField";
import { GroupRow } from "../../components/GroupRow";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { Select } from "../../components/ui/select";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { cn } from "../../lib/cn";
import { domainGroup, groupNested, groupOptions, isGroupBy, otherGroup, splitGroupBy, type GroupBy } from "../../lib/domainGroup";
import { formatDateTime, formatMs, formatRelative } from "../../lib/format";
import { useCan } from "../auth/useMe";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, instancePath } from "../fleet/instance";
import { rowKey, selectionRef, useFleetInstances, useLiveFleet, useMergedList, useSelection, type Tagged } from "../fleet/lists";
import { NewOnInstanceButton } from "../fleet/RunsOn";
import { hostsQuery, type Host } from "../hosts/api";
import { qk } from "../../api/keys";
import { monitorsQuery, useUptimeSettings, type UptimeSettings } from "./api";
import { formatUptime, icmpNote, icmpNoteFor, isPaused, locationCount, monitorTypes, targetOf, typeLabels, type Monitor, type MonitorType } from "./model";
import { StateBadge } from "./StateBadge";
import { UptimeBars } from "./UptimeBars";

/** active (the default, no URL param) = every monitor that is not paused. */
type Filter = "active" | "all" | "down" | "paused";
const filters: { value: Filter; label: string }[] = [
  { value: "active", label: "Active" },
  { value: "all", label: "All" },
  { value: "down", label: "Down" },
  { value: "paused", label: "Paused" },
];
const anyType = "any";

function isMonitorType(v: string | null): v is MonitorType {
  return monitorTypes.includes(v as MonitorType);
}

/** The ICMP note of Ruling 9, shown on pages with ping monitors while ping cannot run. on: the instances it names (under All). */
export function IcmpBanner({ className, on }: { className?: string; on?: string[] }) {
  return (
    <div role="status" className={cn("flex gap-3 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-[13px]", className)}>
      <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
      <p className="min-w-0 break-words">{on ? icmpNoteFor(on) : icmpNote}</p>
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
  return names.length > 0 ? <IcmpBanner on={names} /> : null;
}

function matches(m: Row, needle: string, hostName: string | undefined): boolean {
  if (!needle) return true;
  return [m.name, targetOf(m), hostName ?? "", m._instanceName].some((s) => s.toLowerCase().includes(needle));
}

function stateMatches(m: Row, filter: Filter): boolean {
  switch (filter) {
    case "active":
      return !isPaused(m);
    case "paused":
      return isPaused(m);
    case "down":
      return m.state === "down";
    default:
      return true;
  }
}

/**
 * Group of a monitor: the first domain of its host; without a host the host name of its target (URL of an http
 * monitor, host of a tcp, ping or certificate monitor); Other for IP addresses, streams and the rest.
 */
function monitorGroup(m: Row, hostDomains: Map<string, string[]> | null, by: "domain" | "parent"): string {
  const name = m.host_id ? hostDomains?.get(scoped(m, m.host_id))?.[0] : (m.http?.url ?? m.tcp?.host ?? m.ping?.host ?? m.cert?.host);
  return (name && domainGroup(name, by)) || otherGroup;
}

function MonitorsTable({
  monitors,
  hostNames,
  hostDomains,
  group,
  showInstance,
}: {
  monitors: Row[];
  hostNames: Map<string, string> | null;
  hostDomains: Map<string, string[]> | null;
  group: GroupBy;
  /** The Instance column (a controller with All selected). */
  showInstance: boolean;
}) {
  // Folded groups by key (unique per instance).
  const [folded, setFolded] = useState<Set<string>>(() => new Set());
  const toggleGroup = (key: string) =>
    setFolded((f) => {
      const next = new Set(f);
      if (!next.delete(key)) next.add(key);
      return next;
    });
  const columns = 7 + (showInstance ? 1 : 0);
  const parts = splitGroupBy(group);
  const row = (m: Row) => {
    const hostName = m.host_id ? (hostNames?.get(scoped(m, m.host_id)) ?? null) : null;
    return (
      <TR key={rowKey(m)} className={cn("relative", isPaused(m) && "text-muted")}>
        <TD className="w-24">
          <StateBadge state={m.state} lastError={m.last_error} />
        </TD>
        <TD className="max-w-40 sm:max-w-72">
          {/* The link covers the whole row (after:inset-0), so a click anywhere opens the monitor. */}
          <Link
            to={instancePath(m._instance, `/uptime/monitors/${m.id}`)}
            className="block truncate font-medium text-ink after:absolute after:inset-0 hover:underline"
          >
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
          {m.last_check_at ? (
            <span title={formatDateTime(m.last_check_at)}>{formatRelative(m.last_check_at)}</span>
          ) : (
            <span className="text-muted">Not yet</span>
          )}
        </TD>
      </TR>
    );
  };
  const downNote = (items: Row[]) => {
    const down = items.filter((m) => m.state === "down").length;
    return down > 0 ? <span className="text-xs font-normal text-danger">{down} down</span> : null;
  };
  const rows = () => {
    if (!parts.instance && parts.domain === null) return monitors.map(row);
    if (!parts.instance) {
      const by = parts.domain!;
      return groupNested(monitors, () => ({ key: "", name: "" }), (m) => monitorGroup(m, hostDomains, by)).flatMap((o) =>
        o.groups.flatMap((g) => [
          <GroupRow key={`group:${g.key}`} name={g.name} count={g.items.length} colSpan={columns} open={!folded.has(g.key)} onToggle={() => toggleGroup(g.key)}>
            {downNote(g.items)}
          </GroupRow>,
          ...(folded.has(g.key) ? [] : g.items.map(row)),
        ]),
      );
    }
    const by = parts.domain;
    return groupNested(
      monitors,
      (m) => ({ key: m._instance ?? "local", name: m._instanceName }),
      by ? (m) => monitorGroup(m, hostDomains, by) : undefined,
    ).flatMap((o) => [
      <GroupRow key={`group:${o.key}`} name={o.name} count={o.items.length} colSpan={columns} open={!folded.has(o.key)} onToggle={() => toggleGroup(o.key)}>
        {downNote(o.items)}
      </GroupRow>,
      ...(folded.has(o.key)
        ? []
        : by
          ? o.groups.flatMap((g) => [
              <GroupRow
                key={`group:${g.key}`}
                name={g.name}
                count={g.items.length}
                colSpan={columns}
                depth={1}
                open={!folded.has(g.key)}
                onToggle={() => toggleGroup(g.key)}
              >
                {downNote(g.items)}
              </GroupRow>,
              ...(folded.has(g.key) ? [] : g.items.map(row)),
            ])
          : o.items.map(row)),
    ]);
  };
  return (
    <Table>
      <THead>
        <tr>
          <TH>State</TH>
          <TH>Name</TH>
          {showInstance && <TH>Instance</TH>}
          <TH className="hidden md:table-cell">Type</TH>
          <TH className="hidden sm:table-cell">Last 24 hours</TH>
          <TH className="hidden lg:table-cell">Uptime 24 h / 30 d</TH>
          <TH className="hidden xl:table-cell">Response</TH>
          <TH className="hidden sm:table-cell">Last check</TH>
        </tr>
      </THead>
      <TBody>{rows()}</TBody>
    </Table>
  );
}

/** /uptime: every monitor with its state, the last 24 hours and the uptime; refetched every 30 s. */
export function MonitorsTab() {
  const can = useCan();
  const fleet = useFleetInstances();
  const selection = useSelection();
  const { query: monitors, instances } = useMergedList({
    op: "list-uptime-monitors",
    local: monitorsQuery,
    pick: (b) => (b as { monitors?: Monitor[] | null }).monitors ?? [],
  });
  // The ICMP note is a setting of each instance: the selected one, with All every instance with ping monitors.
  const settingsOf = selectionRef(selection.value) ?? null;
  const { query: hosts } = useMergedList({
    op: "list-hosts",
    local: hostsQuery,
    pick: (b) => (b as { hosts?: Host[] | null }).hosts ?? [],
    enabled: can("hosts:read"),
  });
  const hostNames = useMemo(() => (hosts.data ? new Map(hosts.data.map((h) => [scoped(h, h.id), h.name])) : null), [hosts.data]);
  const hostDomains = useMemo(() => (hosts.data ? new Map(hosts.data.map((h) => [scoped(h, h.id), h.domains ?? []])) : null), [hosts.data]);
  const [params, setParams] = useSearchParams();
  const q = params.get("q") ?? "";
  const s = params.get("state");
  const filter: Filter = s === "all" || s === "down" || s === "paused" ? s : "active";
  const g = params.get("group");
  // Instance groupings exist only on a controller; without one they fall back to their domain part.
  const wanted: GroupBy = isGroupBy(g) ? g : "none";
  const group: GroupBy = fleet.isController ? wanted : (splitGroupBy(wanted).domain ?? "none");
  const showInstance = fleet.isController && selection.value === "all";
  const t = params.get("type");
  const type = isMonitorType(t) ? t : null;

  const setParam = (key: string, value: string) =>
    setParams(
      (p) => {
        if (value) p.set(key, value);
        else p.delete(key);
        return p;
      },
      { replace: true },
    );

  return (
    <>
    <InstanceBanners instances={instances} what="monitors" />
    <QueryState
      query={monitors}
      empty={
        <EmptyState
          icon={<HeartPulse />}
          title="No monitors yet"
          description="npme gives every proxy host and TCP stream a default check. Add a monitor to watch any other address, port or certificate."
          action={
            can("uptime:write", "*") && <NewOnInstanceButton to="/uptime/monitors/new" label="Add monitor" />
          }
        />
      }
    >
      {(list) => {
        const counts: Record<Filter, number> = {
          active: list.filter((m) => !isPaused(m)).length,
          all: list.length,
          down: list.filter((m) => m.state === "down").length,
          paused: list.filter(isPaused).length,
        };
        const needle = q.trim().toLowerCase();
        const shown = list
          .filter(
            (m) =>
              stateMatches(m, filter) &&
              (type === null || m.type === type) &&
              matches(m, needle, m.host_id ? hostNames?.get(scoped(m, m.host_id)) : undefined),
          )
          .sort((a, b) => a.name.localeCompare(b.name) || a._instanceName.localeCompare(b._instanceName));
        const hasPing = !showInstance && list.some((m) => m.type === "ping" && m._instance === settingsOf);
        const pingInstances = new Set(showInstance ? list.filter((m) => m.type === "ping").map((m) => m._instance ?? "local") : []);
        return (
          <div className="space-y-4">
            {pingInstances.size > 0 && <AllIcmpNotice pingInstances={pingInstances} />}
            {hasPing && (
              <InstanceProvider value={settingsOf}>
                <IcmpNotice />
              </InstanceProvider>
            )}
            <div className="flex flex-col gap-3 md:flex-row md:flex-wrap md:items-end md:justify-between">
              <Tabs value={filter} onValueChange={(v) => setParam("state", v === "active" ? "" : v)}>
                <TabsList aria-label="Filter by state">
                  {filters.map((f) => (
                    <TabsTrigger key={f.value} value={f.value}>
                      {f.label}
                      <span className="text-xs text-muted tabular-nums">{counts[f.value]}</span>
                    </TabsTrigger>
                  ))}
                </TabsList>
              </Tabs>
              <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
                <FormField label={<span className="sr-only">Grouping</span>} className="sm:w-52">
                  <Select value={group} onValueChange={(v) => setParam("group", v === "none" ? "" : v)} options={groupOptions({ domain: true, instance: fleet.isController })} />
                </FormField>
                <FormField label={<span className="sr-only">Type</span>} className="sm:w-44">
                  <Select
                    value={type ?? anyType}
                    onValueChange={(v) => setParam("type", v === anyType ? "" : v)}
                    options={[{ value: anyType, label: "All types" }, ...monitorTypes.map((x) => ({ value: x, label: typeLabels[x] }))]}
                  />
                </FormField>
                <div className="relative sm:w-64">
                  <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted" aria-hidden />
                  <Input
                    type="search"
                    value={q}
                    onChange={(e) => setParam("q", e.target.value)}
                    placeholder="Search name, target or host"
                    aria-label="Search monitors"
                    className="pl-8"
                  />
                </div>
              </div>
            </div>
            {shown.length > 0 ? (
              <MonitorsTable monitors={shown} hostNames={hostNames} hostDomains={hostDomains} group={group} showInstance={showInstance} />
            ) : (
              <EmptyState
                icon={<Search />}
                title="No matching monitors"
                description="No monitor matches the search and filters."
                action={
                  <Button
                    variant="secondary"
                    // Keeps the selected instance (?instance=).
                    onClick={() => {
                      const instance = params.get("instance");
                      setParams({ state: "all", ...(group !== "none" && { group }), ...(instance && { instance }) }, { replace: true });
                    }}
                  >
                    Show all monitors
                  </Button>
                }
              />
            )}
          </div>
        );
      }}
    </QueryState>
    </>
  );
}
