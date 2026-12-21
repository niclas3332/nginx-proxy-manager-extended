import { FileText, Hammer, History, LoaderCircle, Play, Trash2, Undo2 } from "lucide-react";
import { useState } from "react";
import { CodeBlock } from "../../components/CodeBlock";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState } from "../../components/EmptyState";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Dialog, DialogContent } from "../../components/ui/dialog";
import { SkeletonRows } from "../../components/ui/skeleton";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { formatDateTime, formatNumber, formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { useInstance } from "../fleet/instance";
import { UploadDropZone, type UploadFn } from "../sites/UploadDropZone";
import {
  uploadAppVersion,
  useActivateAppVersion,
  useAppVersions,
  useBuildLog,
  useDeleteAppVersion,
  useRebuildAppVersion,
  useRollbackApp,
  type App,
  type AppVersion,
} from "./api";
import { formatBytes } from "./model";

const sourceLabels: Record<string, string> = { upload: "Upload", upload_url: "Upload URL", push: "Deploy endpoint" };

/** "Upload", "Deploy endpoint abc123", … (unknown sources as sent). */
function sourceLabel(v: AppVersion): string {
  const label = sourceLabels[v.source] ?? v.source;
  return v.source_ref ? `${label} ${v.source_ref}` : label;
}

const busy = (v: AppVersion) => v.status === "extracting" || v.status === "building";

const stageLabels: Record<string, string> = { extract: "unpacking", build: "build", start: "start", health: "health check", switch: "switch" };

function StatusBadge({ v }: { v: AppVersion }) {
  if (busy(v)) {
    return (
      <Badge tone="accent">
        <LoaderCircle className="size-3 animate-spin" aria-hidden />
        {v.status === "building" ? "Building" : "Unpacking"}
      </Badge>
    );
  }
  if (v.status === "failed") {
    return (
      <Badge tone="danger" dot>
        Failed{v.stage ? ` at ${stageLabels[v.stage] ?? v.stage}` : ""}
      </Badge>
    );
  }
  // The live version is ready by definition: its Live badge says enough.
  if (v.status === "ready") return v.active ? null : <Badge tone="neutral">Ready</Badge>;
  return <Badge>{v.status}</Badge>;
}

/** Output of the build command, as text; refetched while the version builds. */
function BuildLogDialog({ app, version, onClose }: { app: App; version: AppVersion; onClose: () => void }) {
  const log = useBuildLog(app.id, version.id, busy(version));
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent wide title={`Build log of version #${version.number}`} description={app.config.build_command ? `Build command: ${app.config.build_command}` : "The app has no build command."}>
        {log.isPending ? (
          <SkeletonRows rows={3} />
        ) : log.isError ? (
          <ProblemAlert problem={toProblem(log.error)} />
        ) : log.data.log === "" ? (
          <p className="text-sm text-muted">{busy(version) ? "The build has not written any output yet." : "This version was not built, or the build wrote no output."}</p>
        ) : (
          <CodeBlock text={log.data.log} copy />
        )}
        {version.status === "failed" && version.error && <p className="mt-3 text-[13px] break-words text-danger">{version.error}</p>}
      </DialogContent>
    </Dialog>
  );
}

function VersionsTable({ app, versions }: { app: App; versions: AppVersion[] }) {
  const can = useCan();
  const activate = useActivateAppVersion();
  const rebuild = useRebuildAppVersion();
  const del = useDeleteAppVersion();
  const [deleting, setDeleting] = useState<AppVersion | null>(null);
  const [logOf, setLogOf] = useState<AppVersion | null>(null);
  const deploy = can("apps:deploy", "app", app.id);
  const remove = can("apps:delete", "app", app.id);
  const failed = (fallback: string) => (e: unknown) => {
    const p = toProblem(e);
    toast({ tone: "danger", title: p.detail ?? fallback, description: p.hint });
  };

  const makeLive = (v: AppVersion) =>
    activate.mutate(
      { appId: app.id, versionId: v.id },
      {
        onSuccess: () => toast({ title: `Switching to version #${v.number}`, description: `${app.name} switches once the new instance is healthy.` }),
        onError: failed("Could not activate the version"),
      },
    );

  const buildAgain = (v: AppVersion) =>
    rebuild.mutate(
      { appId: app.id, versionId: v.id },
      { onSuccess: () => toast({ title: `Building version #${v.number}`, description: app.name }), onError: failed("Could not start the build") },
    );

  // The open dialog follows the refetched version (status building → ready).
  const shownLog = logOf && (versions.find((v) => v.id === logOf.id) ?? logOf);

  const table = useDataTable(versions, {
    search: (v) => [`#${v.number}`, v.label, v.status, sourceLabel(v), v.created_by],
    filters: [
      { key: "status", label: "Status", value: (v) => v.status, kind: "chips" },
      { key: "source", label: "Source", value: sourceLabel },
    ],
    sorts: {
      number: { value: (v) => v.number, desc: true },
      status: (v) => v.status,
      source: sourceLabel,
      size: { value: (v) => v.size_bytes, desc: true },
      created: { value: (v) => (v.created_at ? Date.parse(v.created_at) : null), desc: true },
      by: (v) => v.created_by,
    },
    url: "v.",
  });

  return (
    <>
      {versions.length > 3 && <DataTableToolbar table={table} label="Search versions" placeholder="Search number, label, source or creator" />}
      {table.empty ? <NoMatch table={table} what="versions" /> : (
      <Table>
        <THead>
          <tr>
            <SortTH table={table} sortKey="number">#</SortTH>
            <SortTH table={table} sortKey="status">Status</SortTH>
            <SortTH table={table} sortKey="source" className="hidden md:table-cell">Source</SortTH>
            <SortTH table={table} sortKey="size" className="hidden sm:table-cell">Size</SortTH>
            <SortTH table={table} sortKey="created" className="hidden sm:table-cell">Created</SortTH>
            <SortTH table={table} sortKey="by" className="hidden lg:table-cell">By</SortTH>
            <TH>
              <span className="sr-only">Actions</span>
            </TH>
          </tr>
        </THead>
        <TBody>
          <DataTableRows
            table={table}
            colSpan={7}
            row={(v) => (
            <TR key={v.id}>
              <TD className="align-top font-mono text-[13px] font-medium whitespace-nowrap">#{v.number}</TD>
              <TD className="max-w-48 align-top sm:max-w-72">
                <span className="flex flex-wrap items-center gap-1.5">
                  {v.active && (
                    <Badge tone="ok" dot>
                      Live
                    </Badge>
                  )}
                  {v.previous && <Badge tone="accent">Previous</Badge>}
                  <StatusBadge v={v} />
                  {v.label && <span className="min-w-0 text-[13px] break-words">{v.label}</span>}
                </span>
                {v.status === "failed" && v.error && <span className="mt-1 block text-xs break-words text-danger">{v.error}</span>}
                <span className="mt-0.5 block text-xs text-muted sm:hidden">
                  {formatBytes(v.size_bytes)}
                  {v.created_at && `, ${formatRelative(v.created_at)}`}
                </span>
              </TD>
              <TD className="hidden align-top text-[13px] md:table-cell">{sourceLabel(v)}</TD>
              <TD className="hidden align-top text-[13px] whitespace-nowrap tabular-nums sm:table-cell">
                {formatBytes(v.size_bytes)}
                <span className="block text-xs text-muted">
                  {formatNumber(v.files)} {v.files === 1 ? "file" : "files"}
                </span>
              </TD>
              <TD className="hidden align-top text-[13px] whitespace-nowrap sm:table-cell">
                {v.created_at ? <span title={formatDateTime(v.created_at)}>{formatRelative(v.created_at)}</span> : "–"}
              </TD>
              <TD className="hidden max-w-40 align-top text-[13px] break-words lg:table-cell">{v.created_by}</TD>
              <TD className="pr-2 text-right align-top whitespace-nowrap">
                <span className="inline-flex flex-wrap justify-end gap-1">
                  {(app.config.build_command || v.build_started_at) && (
                    <Button variant="ghost" size="sm" onClick={() => setLogOf(v)} aria-label={`Build log of version ${v.number}`} title="Build log">
                      <FileText aria-hidden />
                      <span className="hidden 2xl:inline">Build log</span>
                    </Button>
                  )}
                  {deploy && app.config.build_command && !v.active && !busy(v) && (
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => buildAgain(v)}
                      pending={rebuild.isPending && rebuild.variables?.versionId === v.id}
                      disabled={rebuild.isPending}
                      aria-label={`Rebuild version ${v.number}`}
                      title="Rebuild"
                    >
                      <Hammer aria-hidden />
                      <span className="hidden 2xl:inline">Rebuild</span>
                    </Button>
                  )}
                  {deploy && !v.active && v.status === "ready" && (
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => makeLive(v)}
                      pending={activate.isPending && activate.variables?.versionId === v.id}
                      disabled={activate.isPending}
                    >
                      <Play aria-hidden />
                      Activate
                    </Button>
                  )}
                  {remove && !v.active && !busy(v) && (
                    <Button variant="ghost" size="icon" className="size-8 text-danger" aria-label={`Delete version ${v.number}`} onClick={() => setDeleting(v)}>
                      <Trash2 aria-hidden />
                    </Button>
                  )}
                </span>
              </TD>
            </TR>
            )}
          />
        </TBody>
      </Table>
      )}
      {shownLog && <BuildLogDialog app={app} version={shownLog} onClose={() => setLogOf(null)} />}
      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(o) => {
          if (!o) {
            setDeleting(null);
            del.reset();
          }
        }}
        title={`Delete version #${deleting?.number ?? ""}?`}
        description={
          deleting?.previous
            ? "This is the previous version: after deleting it there is nothing to roll back to. Its files and build log are deleted. This cannot be undone."
            : "Its files and build log are deleted. This cannot be undone."
        }
        confirmLabel="Delete version"
        destructive
        pending={del.isPending}
        problem={del.error ? toProblem(del.error) : null}
        onConfirm={async () => {
          if (!deleting) return;
          await del.mutateAsync({ appId: app.id, versionId: deleting.id });
          toast({ title: `Version #${deleting.number} deleted`, description: app.name });
        }}
      />
    </>
  );
}

function RollbackButton({ app, versions }: { app: App; versions: AppVersion[] }) {
  const rollback = useRollbackApp();
  const previous = versions.find((v) => v.id === app.previous_version_id);
  return (
    <ConfirmDialog
      trigger={
        <Button variant="secondary" size="sm" disabled={!app.previous_version_id}>
          <Undo2 aria-hidden />
          Roll back
        </Button>
      }
      title={`Roll back "${app.name}"?`}
      description={`${previous ? `Version #${previous.number}` : "The previous version"} becomes the active version again; a running app switches once the new instance is healthy. You can switch back by activating version #${app.active_version?.number ?? "?"}.`}
      confirmLabel="Roll back"
      pending={rollback.isPending}
      problem={rollback.error ? toProblem(rollback.error) : null}
      onOpenChange={(o) => !o && rollback.reset()}
      onConfirm={async () => {
        await rollback.mutateAsync(app.id);
        toast({ title: "Rolling back", description: `${app.name} switches once the new instance is healthy.` });
      }}
    />
  );
}

/** Upload drop zone and the stored versions, newest first, with build status and log. */
export function VersionsTab({ app }: { app: App }) {
  const can = useCan();
  const inst = useInstance();
  const versions = useAppVersions(app.id);
  const deploy = can("apps:deploy", "app", app.id);
  const upload: UploadFn = async (archive, opts, onProgress, signal) => {
    const res = await uploadAppVersion(app.id, archive, opts, onProgress, signal, inst);
    const v = res.version;
    return { number: v.number, activated: opts.activate, files: v.files, sizeBytes: v.size_bytes, building: v.status === "building" };
  };
  return (
    <div className="space-y-6">
      {deploy && <UploadDropZone kind="app" name={app.name} upload={upload} />}
      <section className="space-y-3">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div className="min-w-0">
            <h2 className="text-[15px] font-semibold">Versions</h2>
            <p className="mt-1 max-w-prose text-[13px] text-muted">
              npme keeps the newest {app.config.keep_versions} {app.config.keep_versions === 1 ? "version" : "versions"}; the live and the previous version
              always stay. {app.config.build_command ? "Every upload is built with the build command first. " : ""}Activate starts the version next to the
              running one and switches once it is healthy, without downtime.
            </p>
          </div>
          {deploy && versions.data && <RollbackButton app={app} versions={versions.data} />}
        </div>
        <QueryState
          query={versions}
          empty={<EmptyState icon={<History />} title="No versions yet" description="Upload the app folder to create the first version." />}
        >
          {(list) => <VersionsTable app={app} versions={list} />}
        </QueryState>
      </section>
    </div>
  );
}
