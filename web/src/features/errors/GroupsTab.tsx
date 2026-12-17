import { CircleCheck, ListFilter } from "lucide-react";
import { Link } from "react-router";
import { EmptyState } from "../../components/EmptyState";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { SkeletonRows } from "../../components/ui/skeleton";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { cn } from "../../lib/cn";
import { formatDateTime, formatNumber, formatRelative } from "../../lib/format";
import { statusTone } from "../analytics/RequestDetail";
import { useErrorGroups } from "./api";
import { hostLabel } from "./ErrorFilters";
import { errorSearch, rawFiltersForGroup, type ErrorFilters, type ErrorGroup } from "./model";

/** True when a filter other than the range is set. */
export function hasFilters(f: ErrorFilters): boolean {
  return Object.entries(f).some(([k, v]) => k !== "range" && v !== undefined);
}

/** Shown when a list has no rows: with filters a way to clear them, else the good news. */
export function NoErrors({ filters, onClear }: { filters: ErrorFilters; onClear: () => void }) {
  if (hasFilters(filters)) {
    return (
      <EmptyState
        icon={<ListFilter />}
        title="No errors match these filters"
        description="Try a longer range or remove a filter."
        action={
          <Button variant="secondary" onClick={onClear}>
            Clear filters
          </Button>
        }
      />
    );
  }
  return (
    <EmptyState
      icon={<CircleCheck />}
      title="No errors in this range"
      description="5xx responses, stream errors and failed nginx reloads or certificate orders show up here a few seconds after they happen."
    />
  );
}

function GroupTable({ groups, filters, hostNames, now }: { groups: ErrorGroup[]; filters: ErrorFilters; hostNames: Map<string, string> | null; now: number }) {
  return (
    <Table>
      <THead>
        <tr>
          <TH>Cause</TH>
          <TH>Host</TH>
          <TH className="hidden md:table-cell">Domain</TH>
          <TH>Path</TH>
          <TH>Status</TH>
          <TH className="text-right">Count</TH>
          <TH className="hidden sm:table-cell">Last seen</TH>
          <TH className="hidden lg:table-cell">Sample message</TH>
        </tr>
      </THead>
      <TBody>
        {groups.map((g) => {
          const to = { pathname: "/errors/raw", search: errorSearch(rawFiltersForGroup(g, filters)).toString() };
          return (
            <TR key={`${g.host_id}\n${g.domain}\n${g.path}\n${g.status}\n${g.cause}`}>
              <TD className="max-w-56">
                {g.cause ? (
                  <Badge tone="danger" className="max-w-full" title={g.cause}>
                    <span className="truncate">{g.cause_name || g.cause}</span>
                  </Badge>
                ) : (
                  <span className="text-muted">–</span>
                )}
              </TD>
              <TD className="max-w-44 text-[13px]">
                <span className={cn("block truncate", g.host_id === "_" && "text-muted italic")}>{g.host_id ? hostLabel(g.host_id, hostNames) : "–"}</span>
              </TD>
              <TD className="hidden max-w-52 font-mono text-[13px] md:table-cell">
                <span className="block truncate" title={g.domain}>
                  {g.domain || "–"}
                </span>
              </TD>
              <TD className="max-w-48 font-mono text-[13px] sm:max-w-72">
                <span className="block truncate" title={g.path}>
                  {g.path || "–"}
                </span>
              </TD>
              <TD>
                {g.status ? (
                  <Badge tone={statusTone(g.status)} className="font-mono">
                    {g.status}
                  </Badge>
                ) : (
                  <span className="text-muted">–</span>
                )}
              </TD>
              <TD className="text-right">
                <Link
                  to={to}
                  className="font-medium text-accent tabular-nums hover:underline"
                  title="Show these errors one by one"
                  aria-label={`${formatNumber(g.count)} errors: show them one by one`}
                >
                  {formatNumber(g.count)}
                </Link>
              </TD>
              <TD className="hidden text-[13px] whitespace-nowrap sm:table-cell" title={`First seen ${formatDateTime(g.first_seen)}, last seen ${formatDateTime(g.last_seen)}`}>
                {formatRelative(g.last_seen, now)}
              </TD>
              <TD className="hidden max-w-sm min-w-60 text-[13px] text-muted lg:table-cell">
                <span className="line-clamp-2 [overflow-wrap:anywhere]" title={g.message}>
                  {g.message || "–"}
                </span>
              </TD>
            </TR>
          );
        })}
      </TBody>
    </Table>
  );
}

/** /errors: the errors of the range grouped by host, domain, path, status and cause, largest first. */
export function GroupsTab({
  params,
  filters,
  hostNames,
  onClear,
}: {
  params: Record<string, string>;
  filters: ErrorFilters;
  hostNames: Map<string, string> | null;
  onClear: () => void;
}) {
  const query = useErrorGroups(params);
  return (
    <QueryState
      query={query}
      loading={<SkeletonRows rows={6} />}
      isEmpty={(d) => d.groups.length === 0}
      empty={<NoErrors filters={filters} onClear={onClear} />}
    >
      {(d) => (
        <div aria-busy={query.isPlaceholderData || undefined} className={cn("transition-opacity", query.isPlaceholderData && "opacity-60")}>
          <GroupTable groups={d.groups} filters={filters} hostNames={hostNames} now={query.dataUpdatedAt} />
          <p className="mt-3 text-[13px] text-muted">
            {formatNumber(d.total)} {d.total === 1 ? "error" : "errors"}
            {d.groups.length >= 100 ? ", the 100 largest groups are shown." : ` in ${d.groups.length} ${d.groups.length === 1 ? "group" : "groups"}.`} Click a count to
            see the single errors of a group.
          </p>
        </div>
      )}
    </QueryState>
  );
}
