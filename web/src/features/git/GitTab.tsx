import { ExternalLink } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { QueryState } from "../../components/QueryState";
import { Badge, type BadgeTone } from "../../components/ui/badge";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { formatRelative } from "../../lib/format";
import { useCan } from "../auth/useMe";
import { invalidateFor, useInstance, useInstancePath, useListPath } from "../fleet/instance";
import { qk } from "../../api/keys";
import { NewHostButton } from "../hosts/HostDialog";
import { familyOf, usePreviews, useSourceBuilds, useTargetSource, type GitSource, type TargetKind } from "./api";
import { ConnectWizard } from "./ConnectWizard";
import { PreviewsTable } from "./PreviewsTable";
import { SourceCard, SourceEditForm } from "./SourceCard";

const buildTones: Record<string, BadgeTone> = { succeeded: "ok", failed: "danger", running: "accent", queued: "accent", cancelled: "neutral", superseded: "neutral" };

type SourceBuild = NonNullable<ReturnType<typeof useSourceBuilds>["data"]>[number];

/** The latest builds of the source with sortable columns and a status filter. */
function LatestBuildsTable({ list }: { list: SourceBuild[] }) {
  const path = useInstancePath();
  const table = useDataTable(list, {
    filters: [{ key: "status", label: "Status", value: (b) => b.status, kind: "chips" }],
    sorts: {
      number: { value: (b) => b.number, desc: true },
      branch: (b) => b.branch,
      status: (b) => b.status,
      queued: { value: (b) => (b.queued_at ? Date.parse(b.queued_at) : null), desc: true },
    },
  });
  return (
    <>
      {list.length > 3 && <DataTableToolbar table={table} label="Search builds" />}
      {table.empty ? (
        <NoMatch table={table} what="builds" />
      ) : (
        <Table>
          <THead>
            <TR>
              <SortTH table={table} sortKey="number">#</SortTH>
              <SortTH table={table} sortKey="branch">Branch</SortTH>
              <TH>Commit</TH>
              <SortTH table={table} sortKey="status">Status</SortTH>
              <SortTH table={table} sortKey="queued">Queued</SortTH>
              <TH className="w-10" />
            </TR>
          </THead>
          <TBody>
            <DataTableRows
              table={table}
              colSpan={6}
              row={(b) => (
                <TR key={b.id}>
                  <TD>{b.number}</TD>
                  <TD>
                    <span className="font-mono text-[13px] break-all">{b.branch}</span>
                  </TD>
                  <TD>
                    <span className="font-mono text-[13px]">{b.commit.sha.slice(0, 7)}</span> <span className="text-muted">{b.commit.subject}</span>
                  </TD>
                  <TD>
                    <Badge tone={buildTones[b.status] ?? "neutral"}>{b.status}</Badge>
                    {b.status === "failed" && b.stage && <span className="ml-1.5 text-[13px] text-muted">at {b.stage}</span>}
                  </TD>
                  <TD>{b.queued_at ? formatRelative(b.queued_at) : "–"}</TD>
                  <TD>
                    <Link to={path(`/builds/${b.id}`)} className="text-accent hover:underline" aria-label={`Open build ${b.number}`}>
                      <ExternalLink className="size-4" aria-hidden />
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

function LatestBuilds({ source }: { source: GitSource }) {
  const listPath = useListPath();
  const builds = useSourceBuilds(source.id);
  return (
    <Card>
      <CardHeader title="Latest builds" actions={<Link to={listPath("/builds")} className="text-sm text-accent hover:underline">All builds</Link>} />
      <CardContent>
        <QueryState query={builds}>
          {(list) =>
            list.length === 0 ? (
              <p className="text-sm text-muted">No build yet.</p>
            ) : (
              <LatestBuildsTable list={list} />
            )
          }
        </QueryState>
      </CardContent>
    </Card>
  );
}

function Previews({ source, kind }: { source: GitSource; kind: TargetKind }) {
  const inst = useInstance();
  const can = useCan();
  const previews = usePreviews(source.id);
  const write = can(`${familyOf(kind)}:write`, kind, source.target_id);
  const list = previews.data ?? [];
  if (!source.previews.enabled && list.length === 0) return null;
  const needsHost = source.previews.enabled && list.some((p) => (p.urls ?? []).length === 0 && p.status !== "gone");
  return (
    <Card>
      <CardHeader
        title="Previews"
        description="Every branch other than the production branch can have its own version under its own address."
        actions={
          write && (
            <NewHostButton
              variant="secondary"
              size="sm"
              kind={kind}
              siteId={kind === "site" ? source.target_id : undefined}
              appId={kind === "app" ? source.target_id : undefined}
              previews
              onCreated={() => void (kind === "site" ? invalidateFor(inst, qk.sites) : invalidateFor(inst, qk.apps))}
            >
              Create preview host
            </NewHostButton>
          )
        }
      />
      <CardContent className="space-y-3">
        {needsHost && <p className="text-[13px] text-muted">Previews need a host that serves preview versions under a wildcard domain, for example *.preview.example.com.</p>}
        {list.length === 0 ? <p className="text-sm text-muted">No preview yet. They appear when a branch other than {source.branch} gets a commit.</p> : <PreviewsTable sourceId={source.id} kind={kind} targetId={source.target_id} previews={list} canWrite={write} />}
      </CardContent>
    </Card>
  );
}

/** A source that was created by the wizard but never finished. */
const unfinished = (s: GitSource) => !s.enabled && !s.last_poll.at && !s.last_build;

/** Git tab of a site or app: the wizard without a source, the source card with builds and previews with one. */
export function GitTab({ kind, target }: { kind: TargetKind; target: { id: string; name: string } }) {
  const source = useTargetSource(kind, target.id);
  const can = useCan();
  const write = can(`${familyOf(kind)}:write`, kind, target.id);
  const [wizard, setWizard] = useState(false);
  const [editing, setEditing] = useState(false);
  return (
    <QueryState query={source}>
      {(s) => {
        if (!s && !write) {
          return <p className="text-sm text-muted">No repository is connected. You need the {familyOf(kind)}:write permission to connect one.</p>;
        }
        if (!s || wizard || unfinished(s)) {
          return <ConnectWizard key="wizard" kind={kind} target={target} resume={s && unfinished(s) ? s : undefined} onStarted={() => setWizard(true)} onClose={() => setWizard(false)} />;
        }
        return (
          <div className="space-y-5">
            {editing ? (
              <SourceEditForm key={s.id} source={s} kind={kind} onClose={() => setEditing(false)} />
            ) : (
              <SourceCard source={s} kind={kind} onEdit={() => setEditing(true)} onDisconnected={() => setEditing(false)} />
            )}
            <LatestBuilds source={s} />
            <Previews source={s} kind={kind} />
          </div>
        );
      }}
    </QueryState>
  );
}
