import { HeartPulse, Search, TriangleAlert } from "lucide-react";
import { useState } from "react";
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
import { domainGroup, groupItems, groupOptions, isGroupBy, otherGroup, splitGroupBy } from "../../lib/domainGroup";
import { formatDateTime, formatMs, formatRelative } from "../../lib/format";
import { useCan } from "../auth/useMe";
import { useHostDomains, useHostNames, useMonitors, useUptimeSettings } from "./api";
import { formatUptime, icmpNote, isPaused, monitorTypes, targetOf, typeLabels, type Monitor, type MonitorType } from "./model";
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

/** The ICMP note of Ruling 9, shown on pages with ping monitors while ping cannot run. */
export function IcmpBanner({ className }: { className?: string }) {
  return (
    <div role="status" className={cn("flex gap-3 rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-[13px]", className)}>
      <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
      <p className="min-w-0 break-words">{icmpNote}</p>
    </div>
  );
}

function matches(m: Monitor, needle: string, hostName: string | undefined): boolean {
  if (!needle) return true;
  return [m.name, targetOf(m), hostName ?? ""].some((s) => s.toLowerCase().includes(needle));
}

function stateMatches(m: Monitor, filter: Filter): boolean {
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
function monitorGroup(m: Monitor, hostDomains: Map<string, string[]> | null, by: "domain" | "parent"): string {
  const name = m.host_id ? hostDomains?.get(m.host_id)?.[0] : (m.http?.url ?? m.tcp?.host ?? m.ping?.host ?? m.cert?.host);
  return (name && domainGroup(name, by)) || otherGroup;
}

function MonitorsTable({
  monitors,
  hostNames,
  hostDomains,
  group,
}: {
  monitors: Monitor[];
  hostNames: Map<string, string> | null;
  hostDomains: Map<string, string[]> | null;
  group: "none" | "domain" | "parent";
}) {
  // Folded groups by name.
  const [folded, setFolded] = useState<Set<string>>(() => new Set());
  const toggleGroup = (name: string) =>
    setFolded((f) => {
      const next = new Set(f);
      if (!next.delete(name)) next.add(name);
      return next;
    });
  const row = (m: Monitor) => {
    const hostName = m.host_id ? (hostNames?.get(m.host_id) ?? null) : null;
    return (
      <TR key={m.id} className={cn("relative", isPaused(m) && "text-muted")}>
        <TD className="w-24">
          <StateBadge state={m.state} lastError={m.last_error} />
        </TD>
        <TD className="max-w-40 sm:max-w-72">
          {/* The link covers the whole row (after:inset-0), so a click anywhere opens the monitor. */}
          <Link
            to={`/uptime/monitors/${m.id}`}
            className="block truncate font-medium text-ink after:absolute after:inset-0 hover:underline"
          >
            {m.name}
          </Link>
          <span className="mt-1 flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted">
            {m.managed && <Badge tone="accent">Default check</Badge>}
            {m.host_id && hostName !== null ? (
              <Link to={`/hosts/${m.host_id}`} className="relative z-10 truncate hover:text-ink hover:underline">
                {hostName}
              </Link>
            ) : (
              <span className="truncate font-mono text-[11.5px]">{targetOf(m)}</span>
            )}
          </span>
        </TD>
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
  return (
    <Table>
      <THead>
        <tr>
          <TH>State</TH>
          <TH>Name</TH>
          <TH className="hidden md:table-cell">Type</TH>
          <TH className="hidden sm:table-cell">Last 24 hours</TH>
          <TH className="hidden lg:table-cell">Uptime 24 h / 30 d</TH>
          <TH className="hidden xl:table-cell">Response</TH>
          <TH className="hidden sm:table-cell">Last check</TH>
        </tr>
      </THead>
      <TBody>
        {group === "none"
          ? monitors.map(row)
          : groupItems(monitors, (m) => monitorGroup(m, hostDomains, group)).flatMap((g) => {
              const down = g.items.filter((m) => m.state === "down").length;
              return [
                <GroupRow
                  key={`group:${g.name}`}
                  name={g.name}
                  count={g.items.length}
                  colSpan={7}
                  open={!folded.has(g.name)}
                  onToggle={() => toggleGroup(g.name)}
                >
                  {down > 0 && <span className="text-xs font-normal text-danger">{down} down</span>}
                </GroupRow>,
                ...(folded.has(g.name) ? [] : g.items.map(row)),
              ];
            })}
      </TBody>
    </Table>
  );
}

/** /uptime: every monitor with its state, the last 24 hours and the uptime; refetched every 30 s. */
export function MonitorsTab() {
  const can = useCan();
  const monitors = useMonitors();
  const settings = useUptimeSettings(can("uptime:read", "*"));
  const hostNames = useHostNames();
  const hostDomains = useHostDomains();
  const [params, setParams] = useSearchParams();
  const q = params.get("q") ?? "";
  const s = params.get("state");
  const filter: Filter = s === "all" || s === "down" || s === "paused" ? s : "active";
  const g = params.get("group");
  // Instance groupings exist only with the fleet columns; until then they fall back to their domain part.
  const group = splitGroupBy(isGroupBy(g) ? g : "none").domain ?? "none";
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
    <QueryState
      query={monitors}
      empty={
        <EmptyState
          icon={<HeartPulse />}
          title="No monitors yet"
          description="npme gives every proxy host and TCP stream a default check. Add a monitor to watch any other address, port or certificate."
          action={
            can("uptime:write", "*") && (
              <Button asChild>
                <Link to="/uptime/monitors/new">Add monitor</Link>
              </Button>
            )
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
              matches(m, needle, m.host_id ? hostNames?.get(m.host_id) : undefined),
          )
          .sort((a, b) => a.name.localeCompare(b.name));
        const icmpMissing = settings.data?.icmp_available === false && list.some((m) => m.type === "ping");
        return (
          <div className="space-y-4">
            {icmpMissing && <IcmpBanner />}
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
                  <Select value={group} onValueChange={(v) => setParam("group", v === "none" ? "" : v)} options={groupOptions({ domain: true, instance: false })} />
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
              <MonitorsTable monitors={shown} hostNames={hostNames} hostDomains={hostDomains} group={group} />
            ) : (
              <EmptyState
                icon={<Search />}
                title="No matching monitors"
                description="No monitor matches the search and filters."
                action={
                  <Button
                    variant="secondary"
                    onClick={() => setParams({ state: "all", ...(group !== "none" && { group }) }, { replace: true })}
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
  );
}
