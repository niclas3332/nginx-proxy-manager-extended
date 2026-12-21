import { CircleCheck, Database, RotateCw, Unlink } from "lucide-react";
import { Link } from "react-router";
import { EmptyState } from "../../components/EmptyState";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { SkeletonRows } from "../../components/ui/skeleton";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { formatDateTime, formatNumber } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { brokenRequestsPath, brokenStatuses, brokenText, type BrokenEndpoint } from "../dashboard/attention/broken";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { instanceFilterOf, instanceGroupOf } from "../fleet/FleetGrouping";
import { useFleetInstances, type Tagged } from "../fleet/lists";
import { useCan } from "../auth/useMe";
import { SettingsButton } from "../settings/SettingsDialog";
import { useBrokenEndpoints } from "./api";
import { hostKey, hostSelection, parseHostFilter } from "./model";

/**
 * /errors/broken: paths that worked for real visitors and now fail (404, 410, and 5xx when the settings say so), of
 * one host (the host filter) or every host, with the instance under All.
 */
export function BrokenEndpoints({ host, hostNames, showInstance }: { host: string; hostNames: Map<string, string> | null; showInstance: boolean }) {
  const { id } = parseHostFilter(host || undefined);
  const live = useBrokenEndpoints(id ?? "", hostSelection(host || undefined));
  const fleet = useFleetInstances();
  const can = useCan();
  const q = live.query;
  const answers = q.data ?? [];
  const rows: Tagged<BrokenEndpoint>[] = answers.flatMap((a) => (a.items ?? []).map((b) => ({ ...b, _instance: a._instance, _instanceName: a._instanceName })));
  const hostOf = (b: Tagged<BrokenEndpoint>) => hostNames?.get(hostKey(b._instance, b.host_id)) ?? b.host_id;
  const table = useDataTable(rows, {
    search: (b) => [`${b.domain}${b.path}`, hostOf(b), brokenStatuses(b), showInstance ? b._instanceName : null],
    filters: [
      { key: "status", label: "Now", value: (b) => Object.keys(b.statuses ?? {}) },
      { key: "host", label: "Host", value: (b) => hostOf(b) },
      ...(showInstance ? [instanceFilterOf(rows)] : []),
    ],
    sorts: {
      endpoint: (b) => `${b.domain}${b.path}`,
      host: hostOf,
      instance: (b) => b._instanceName,
      visitors: { value: (b) => b.visitors, desc: true },
      failures: { value: (b) => b.failures, desc: true },
      since: { value: (b) => Date.parse(b.since), desc: true },
    },
    groups: [
      { key: "host", label: "Group by host", value: (b) => hostOf(b) },
      { key: "domain", label: "Group by domain", value: (b) => b.domain },
      ...(showInstance ? [instanceGroupOf<BrokenEndpoint>()] : []),
    ],
    initial: { sort: { key: "visitors", dir: "desc" } },
    url: "be.",
  });
  if (q.isPending) return <SkeletonRows rows={5} />;
  if (q.isError) {
    return (
      <div className="space-y-3">
        <ProblemAlert problem={toProblem(q.error)} />
        <Button variant="secondary" size="sm" onClick={() => q.refetch()} pending={q.isFetching}>
          <RotateCw aria-hidden />
          Try again
        </Button>
      </div>
    );
  }
  const unavailable = answers.filter((a) => a.unavailable_reason);
  const off = answers.filter((a) => !a.enabled && !a.unavailable_reason);
  const now = q.dataUpdatedAt;

  let body;
  if (answers.length > 0 && unavailable.length === answers.length) {
    body = <EmptyState icon={<Database />} title="Broken endpoint detection needs analytics storage" description={unavailable[0].unavailable_reason} />;
  } else if (answers.length > 0 && off.length === answers.length) {
    body = (
      <EmptyState
        icon={<Unlink />}
        title="Broken endpoint detection is off"
        description={`Turn it on in the error reporting settings${off.length > 1 ? " of each instance" : ""} to find paths that worked for real visitors and now fail.`}
        action={
          can("settings:write", "*") && (
            <span className="flex flex-wrap justify-center gap-2">
              {off.map((a) => (
                <SettingsButton key={a._instance ?? "local"} kind="errors" instance={a._instance} size="md">
                  {off.length > 1 ? `Turn it on for ${a._instanceName}` : "Turn it on"}
                </SettingsButton>
              ))}
            </span>
          )
        }
      />
    );
  } else if (rows.length === 0) {
    body = (
      <p className="flex items-center gap-2 rounded-lg bg-raised/50 px-3.5 py-3 text-sm">
        <CircleCheck className="size-4 text-ok" aria-hidden />
        No broken endpoints{host ? " on this host" : ""}.
      </p>
    );
  } else {
    body = (
      <>
      <DataTableToolbar table={table} label="Search broken endpoints" placeholder="Search domain, path or host" />
      {table.empty ? <NoMatch table={table} what="broken endpoints" /> : (
      <Table>
        <THead>
          <tr>
            <SortTH table={table} sortKey="endpoint">Endpoint</SortTH>
            <SortTH table={table} sortKey="host">Host</SortTH>
            {showInstance && <SortTH table={table} sortKey="instance">Instance</SortTH>}
            <TH>Now</TH>
            <SortTH table={table} sortKey="visitors" className="text-right">Visitors</SortTH>
            <SortTH table={table} sortKey="failures" className="hidden text-right sm:table-cell">Failures</SortTH>
            <SortTH table={table} sortKey="since" className="hidden md:table-cell">Failing since</SortTH>
            <TH>
              <span className="sr-only">Requests</span>
            </TH>
          </tr>
        </THead>
        <TBody>
          <DataTableRows
            table={table}
            colSpan={7 + (showInstance ? 1 : 0)}
            row={(b) => (
            <TR key={`${b._instance ?? "local"}:${b.host_id}:${b.domain}${b.path}`}>
              <TD className="max-w-96">
                <span className="block truncate font-mono text-[13px]" title={`${b.domain}${b.path}`}>
                  {b.domain}
                  {b.path}
                </span>
                <span className="block truncate text-xs text-muted">{brokenText(b, now).split(" — ")[1]}</span>
              </TD>
              <TD className="max-w-40">
                <span className="block truncate text-[13px]">{hostOf(b)}</span>
              </TD>
              {showInstance && (
                <TD className="max-w-32">
                  <span className="block truncate text-[13px]">{b._instanceName}</span>
                </TD>
              )}
              <TD>
                <Badge tone="warn" className="font-mono">
                  {brokenStatuses(b)}
                </Badge>
              </TD>
              <TD className="text-right tabular-nums">{formatNumber(b.visitors)}</TD>
              <TD className="hidden text-right tabular-nums sm:table-cell">{formatNumber(b.failures)}</TD>
              <TD className="hidden text-[13px] whitespace-nowrap md:table-cell">{formatDateTime(b.since)}</TD>
              <TD className="text-right">
                <Link to={brokenRequestsPath(b, fleet.isController)} className="text-[13px] font-medium whitespace-nowrap text-accent hover:underline">
                  Show requests
                </Link>
              </TD>
            </TR>
            )}
          />
        </TBody>
      </Table>
      )}
      </>
    );
  }

  return (
    <div className="space-y-3">
      <InstanceBanners instances={live.instances} what="broken endpoints" />
      <p className="text-[13px] text-muted">
        Paths that answered successfully for real visitors and now fail for several of them. An entry closes when the path works again or gets no request for 24 hours. Bots, your own
        traffic and refused requests do not count.
      </p>
      {unavailable.length > 0 && unavailable.length < answers.length && (
        <p className="text-[13px] text-muted">Not checked on {unavailable.map((a) => a._instanceName).join(", ")}: no analytics storage.</p>
      )}
      {off.length > 0 && off.length < answers.length && (
        <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px] text-muted">
          Detection is off on {off.map((a) => a._instanceName).join(", ")}.
          {can("settings:write", "*") &&
            off.map((a) => (
              <SettingsButton key={a._instance ?? "local"} kind="errors" instance={a._instance} variant="ghost">
                Turn it on for {a._instanceName}
              </SettingsButton>
            ))}
        </p>
      )}
      {body}
    </div>
  );
}
