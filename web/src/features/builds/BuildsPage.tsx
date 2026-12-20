import { GitBranch, Hammer } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Select } from "../../components/ui/select";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { formatRelative } from "../../lib/format";
import { InstanceBanners } from "../fleet/InstanceBanners";
import { InstanceProvider, instancePath, useInstance } from "../fleet/instance";
import { InstanceGroupSelect, InstanceRows, useGroupedByInstance } from "../fleet/listUtil";
import { rowKey, selectionRef, useFleetInstances, useMergedList, useSelection, type Tagged } from "../fleet/lists";
import { buildsMergedQuery, useBuilds, type Build } from "./api";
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
 * newest 200 builds of every instance, filtered here.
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

function BuildsPageBody() {
  const fleet = useFleetInstances();
  const selection = useSelection();
  const merged = fleet.isController && selection.value === "all";
  const grouped = useGroupedByInstance();
  const [status, setStatus] = useState("all");
  const [kind, setKind] = useState("all");
  const one = useBuilds({
    status: status === "all" ? undefined : status,
    target_kind: kind === "all" ? undefined : kind,
  });
  const { query: all, instances } = useMergedList({
    op: "list-builds",
    local: buildsMergedQuery,
    pick: (b) => (b as { builds?: Build[] | null }).builds ?? [],
    enabled: merged,
  });
  const ctx = useInstance();
  const builds = merged ? all : one;
  // One instance: the answer is already filtered and ordered by the server; its rows get the instance of the page.
  const rowsOf = (list: Tagged<Build>[] | Build[]): Tagged<Build>[] =>
    merged ? filtered(list as Tagged<Build>[]) : (list as Build[]).map((b) => ({ ...b, _instance: ctx, _instanceName: "" }));
  const filtered = (list: Tagged<Build>[]) =>
    list
      .filter((b) => (status === "all" || b.status === status) && (kind === "all" || b.target.kind === kind))
      .sort((a, b) => time(b).localeCompare(time(a)));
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
      {merged && (
        <>
          <InstanceBanners instances={instances} what="builds" />
          <p className="mb-4 text-[13px] text-muted">Newest 200 builds per instance. Pick one instance to see older builds.</p>
          <div className="mb-4 flex justify-end">
            <InstanceGroupSelect />
          </div>
        </>
      )}
      <QueryState
        query={builds as typeof all}
        empty={
          <EmptyState
            icon={<Hammer />}
            title="No builds"
            description="Connect a site or app to a Git repository on its Git tab. Every new commit then builds here."
          />
        }
      >
        {(list) => (
          <Table>
            <THead>
              <TR>
                <TH>#</TH>
                {merged && <TH>Instance</TH>}
                <TH>Target</TH>
                <TH>Branch</TH>
                <TH>Commit</TH>
                <TH>Status</TH>
                <TH>Queued</TH>
              </TR>
            </THead>
            <TBody>
              <InstanceRows
                items={rowsOf(list)}
                grouped={merged && grouped}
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
                    <span className="text-[13px] text-muted">
                      {b.target.kind}
                    </span>
                  </TD>
                  <TD>
                    <span className="inline-flex items-center gap-1 font-mono text-[13px] break-all">
                      <GitBranch
                        className="size-3.5 shrink-0 text-muted"
                        aria-hidden
                      />
                      {b.branch}
                    </span>
                    {b.preview_slug && (
                      <span className="ml-1.5 text-[13px] text-muted">
                        preview
                      </span>
                    )}
                  </TD>
                  <TD>
                    <span className="font-mono text-[13px]">
                      {b.commit.sha.slice(0, 7)}
                    </span>{" "}
                    <span className="text-muted">{b.commit.subject}</span>
                  </TD>
                  <TD>
                    <BuildStatusBadge status={b.status} stage={b.stage} />
                    {b.status === "queued" && b.queue_position ? (
                      <span className="ml-1.5 text-[13px] text-muted">
                        position {b.queue_position}
                      </span>
                    ) : null}
                  </TD>
                  <TD>{b.queued_at ? formatRelative(b.queued_at) : "–"}</TD>
                </TR>
                )}
              />
            </TBody>
          </Table>
        )}
      </QueryState>
    </>
  );
}
