import { GitBranch, Hammer } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router";
import { qk } from "../../api/keys";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { Select } from "../../components/ui/select";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { formatNumber, formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, instancePath, useInstance } from "../fleet/instance";
import { instanceFilterOf, instanceGroupOf } from "../fleet/FleetGrouping";
import { rowKey, selectionRef, useFleetInstances, useLoadMore, useMergedList, useSelection, withData, type ListInstance, type Tagged } from "../fleet/lists";
import { buildsMergedQuery, pickBuildsPage, useBuilds, type Build } from "./api";
import { BuildStatusBadge } from "./BuildStatusBadge";

const statusOptions = [
  { value: "all", label: "Any status" },
  { value: "queued", label: "Queued" },
  { value: "running", label: "Running" },
  { value: "succeeded", label: "Succeeded" },
  { value: "failed", label: "Failed" },
  { value: "cancelled", label: "Cancelled" },
  { value: "superseded", label: "Superseded" },
];
const kindOptions = [
  { value: "all", label: "Sites and apps" },
  { value: "site", label: "Sites" },
  { value: "app", label: "Apps" },
];

/** Where the target of a build lives (its Git tab). */
export const targetPath = (b: Build) =>
  `/${b.target.kind === "app" ? "apps" : "sites"}/${encodeURIComponent(b.target.id)}/git`;

/**
 * All builds of all git sources, newest first. With one instance selected the page reads that instance's builds
 * (through the proxy for another one, filters on the server, newest 100); with All on a controller it shows the cached
 * newest 200 builds of every instance, filtered here, and "Load more" asks the instances that have older builds.
 */
export function BuildsPage() {
  const selection = useSelection();
  return (
    <InstanceProvider value={selectionRef(selection.value) ?? null}>
      <BuildsPageBody />
    </InstanceProvider>
  );
}

const time = (b: Build) => b.queued_at ?? b.started_at ?? "";
const buildTime = (b: Build) => Date.parse(time(b)) || 0;
const pickBuilds = (b: unknown) => (b as { builds?: Build[] | null }).builds ?? [];
const morePageSize = 100;

const emptyBuilds = (
  <EmptyState
    icon={<Hammer />}
    title="No builds"
    description="Connect a site or app to a Git repository on its Git tab. Every new commit then builds here."
  />
);

function BuildsPageBody() {
  const fleet = useFleetInstances();
  const selection = useSelection();
  const merged = fleet.isController && selection.value === "all";
  const [status, setStatus] = useState("all");
  const [kind, setKind] = useState("all");
  return (
    <>
      <PageHeader
        title="Builds"
        description="Every build of a site or app that is connected to a Git repository. Open a build to read its log."
      />
      <div className="mb-4 flex flex-wrap gap-2">
        <Select
          value={kind}
          onValueChange={setKind}
          options={kindOptions}
          aria-label="Show builds of"
          className="w-44"
        />
        <Select
          value={status}
          onValueChange={setStatus}
          options={statusOptions}
          aria-label="Status"
          className="w-44"
        />
      </div>
      {merged ? <AllInstancesBuilds status={status} kind={kind} /> : <OneInstanceBuilds status={status} kind={kind} />}
    </>
  );
}

/** Builds of one instance: the answer is already filtered and ordered by the server; its rows get the instance of the page. */
function OneInstanceBuilds({ status, kind }: { status: string; kind: string }) {
  const ctx = useInstance();
  const builds = useBuilds({
    status: status === "all" ? undefined : status,
    target_kind: kind === "all" ? undefined : kind,
  });
  return (
    <QueryState query={builds} empty={emptyBuilds}>
      {(list) => <BuildsTable list={list.map((b) => ({ ...b, _instance: ctx, _instanceName: "" }))} merged={false} />}
    </QueryState>
  );
}

/**
 * Builds of every instance: the newest 200 of each from the fleet cache, then "Load more" asks the instances that have
 * more (live, from each one's next_cursor of the cached page, with the filters). Rows are newest first over all instances.
 */
function AllInstancesBuilds({ status, kind }: { status: string; kind: string }) {
  const { query: all, instances } = useMergedList({ op: "list-builds", local: buildsMergedQuery, pick: pickBuildsPage });
  const pages = all.data;
  const first = useMemo(
    () => (pages ?? []).flatMap((p) => p.builds.map((b) => ({ ...b, _instance: p._instance, _instanceName: p._instanceName }))),
    [pages],
  );
  const start = useMemo(() => Object.fromEntries((pages ?? []).filter((p) => p.next_cursor).map((p) => [p._instance ?? "local", p.next_cursor])), [pages]);
  const moreQuery = useMemo(
    () => ({
      limit: String(morePageSize),
      ...(status === "all" ? {} : { status }),
      ...(kind === "all" ? {} : { target_kind: kind }),
    }),
    [status, kind],
  );
  const more = useLoadMore<Build>("list-builds", start, moreQuery, pickBuilds, buildTime, { key: qk.builds({ more: "1", status, kind }) });
  const list: Tagged<Build>[] = useMemo(() => {
    // A build can be in both while the cached page moves (a new build pushes its last row into the next page).
    const seen = new Set<string>();
    return [...first, ...more.items]
      .filter((b) => {
        const k = rowKey(b);
        if (seen.has(k)) return false;
        seen.add(k);
        return (status === "all" || b.status === status) && (kind === "all" || b.target.kind === kind);
      })
      .sort((a, b) => time(b).localeCompare(time(a)));
  }, [first, more.items, status, kind]);
  return (
    <>
      <InstanceBanners instances={instances} what="builds" />
      <InstanceBanners instances={failed(more.instances)} what="older builds" />
      <QueryState query={withData(all, list)} empty={more.hasMore ? undefined : emptyBuilds}>
        {(rows) => (
          <>
            <BuildsTable list={rows} merged />
            <div className="mt-4 flex flex-wrap items-center gap-3 text-[13px] text-muted">
              <span>
                {formatNumber(rows.length)} {rows.length === 1 ? "build" : "builds"}
              </span>
              {more.hasMore ? (
                <Button variant="secondary" size="sm" onClick={more.loadMore} pending={more.pending}>
                  Load more
                </Button>
              ) : (
                rows.length > 1 && <span>No older builds.</span>
              )}
            </div>
            {more.error && <ProblemAlert className="mt-3" problem={toProblem(more.error)} />}
          </>
        )}
      </QueryState>
    </>
  );
}

/** Instances of loaded pages that failed (the banner of the first page names offline ones already). */
const failed = (instances: ListInstance[] | null) => (instances ? instances.filter((i) => i.error) : null);

/**
 * Builds as a data table: search, sort and grouping over the loaded builds (status and kind stay server filters
 * above it, so "Load more" asks for the right builds).
 */
function BuildsTable({ list, merged }: { list: Tagged<Build>[]; merged: boolean }) {
  const table = useDataTable(list, {
    search: (b) => [String(b.number), b.target.name, b.target.kind, b.branch, b.preview_slug, b.commit.sha.slice(0, 12), b.commit.subject, merged ? b._instanceName : null],
    filters: [
      { key: "type", label: "Type", value: (b) => (b.preview_slug ? "preview" : "production"), options: [{ value: "production", label: "Production" }, { value: "preview", label: "Preview" }], kind: "chips" },
      { key: "target", label: "Target", value: (b) => b.target.name || null },
      ...(merged ? [instanceFilterOf(list)] : []),
    ],
    sorts: {
      number: { value: (b) => b.number, desc: true },
      instance: (b) => b._instanceName,
      target: (b) => b.target.name,
      branch: (b) => b.branch,
      status: (b) => b.status,
      queued: { value: (b) => (b.queued_at ? Date.parse(b.queued_at) : null), desc: true },
    },
    groups: [
      { key: "target", label: "Group by target", value: (b) => b.target.name || "deleted" },
      { key: "branch", label: "Group by branch", value: (b) => b.branch },
      ...(merged ? [instanceGroupOf<Build>()] : []),
    ],
    url: true,
  });
  return (
    <>
    <DataTableToolbar table={table} label="Search builds" placeholder="Search target, branch or commit" />
    {table.empty ? <NoMatch table={table} what="builds" /> : (
    <Table>
      <THead>
        <TR>
          <SortTH table={table} sortKey="number">#</SortTH>
          {merged && <SortTH table={table} sortKey="instance">Instance</SortTH>}
          <SortTH table={table} sortKey="target">Target</SortTH>
          <SortTH table={table} sortKey="branch">Branch</SortTH>
          <TH>Commit</TH>
          <SortTH table={table} sortKey="status">Status</SortTH>
          <SortTH table={table} sortKey="queued">Queued</SortTH>
        </TR>
      </THead>
      <TBody>
        <DataTableRows
          table={table}
          colSpan={6 + (merged ? 1 : 0)}
          row={(b) => (
            <TR key={rowKey(b)}>
              <TD>
                <Link
                  to={instancePath(b._instance, `/builds/${b.id}`)}
                  className="font-medium text-accent hover:underline"
                  aria-label={`Open build ${b.number} of ${b.target.name || "a deleted target"}`}
                >
                  {b.number}
                </Link>
              </TD>
              {merged && (
                <TD className="max-w-28 sm:max-w-40">
                  <span className="block truncate text-[13px]">{b._instanceName}</span>
                </TD>
              )}
              <TD>
                {b.target.name ? (
                  <Link to={instancePath(b._instance, targetPath(b))} className="hover:underline">
                    {b.target.name}
                  </Link>
                ) : (
                  <span className="text-muted">deleted</span>
                )}{" "}
                <span className="text-[13px] text-muted">{b.target.kind}</span>
              </TD>
              <TD>
                <span className="inline-flex items-center gap-1 font-mono text-[13px] break-all">
                  <GitBranch className="size-3.5 shrink-0 text-muted" aria-hidden />
                  {b.branch}
                </span>
                {b.preview_slug && <span className="ml-1.5 text-[13px] text-muted">preview</span>}
              </TD>
              <TD>
                <span className="font-mono text-[13px]">{b.commit.sha.slice(0, 7)}</span>{" "}
                <span className="text-muted">{b.commit.subject}</span>
              </TD>
              <TD>
                <BuildStatusBadge status={b.status} stage={b.stage} />
                {b.status === "queued" && b.queue_position ? (
                  <span className="ml-1.5 text-[13px] text-muted">position {b.queue_position}</span>
                ) : null}
              </TD>
              <TD>{b.queued_at ? formatRelative(b.queued_at) : "–"}</TD>
            </TR>
          )}
        />
      </TBody>
    </Table>
    )}
    </>
  );
}
