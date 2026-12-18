import { GitBranch, Hammer } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { QueryState } from "../../components/QueryState";
import { Select } from "../../components/ui/select";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { formatRelative } from "../../lib/format";
import { useBuilds, type Build } from "./api";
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

/** All builds of all git sources, newest first. */
export function BuildsPage() {
  const [status, setStatus] = useState("all");
  const [kind, setKind] = useState("all");
  const builds = useBuilds({
    status: status === "all" ? undefined : status,
    target_kind: kind === "all" ? undefined : kind,
  });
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
      <QueryState
        query={builds}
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
                <TH>Target</TH>
                <TH>Branch</TH>
                <TH>Commit</TH>
                <TH>Status</TH>
                <TH>Queued</TH>
              </TR>
            </THead>
            <TBody>
              {list.map((b) => (
                <TR key={b.id}>
                  <TD>
                    <Link
                      to={`/builds/${b.id}`}
                      className="font-medium text-accent hover:underline"
                      aria-label={`Open build ${b.number} of ${b.target.name || "a deleted target"}`}
                    >
                      {b.number}
                    </Link>
                  </TD>
                  <TD>
                    {b.target.name ? (
                      <Link to={targetPath(b)} className="hover:underline">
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
              ))}
            </TBody>
          </Table>
        )}
      </QueryState>
    </>
  );
}
