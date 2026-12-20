import { History, Play, Trash2 } from "lucide-react";
import { useState } from "react";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState } from "../../components/EmptyState";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { formatBytes, formatDateTime, formatNumber, formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { useInstance } from "../fleet/instance";
import { UploadsLaterNote } from "../fleet/listUtil";
import { uploadSiteVersion, useActivateVersion, useDeleteVersion, useSiteVersions, type Site, type SiteVersion } from "./api";
import { UploadDropZone, type UploadFn } from "./UploadDropZone";

const sourceLabels: Record<string, string> = {
  upload: "Upload",
  upload_url: "Upload URL",
  push: "GitHub push",
  release: "GitHub release",
};

/** "GitHub release v1.2.0", "Upload", … (unknown sources as sent). */
export function sourceLabel(v: SiteVersion): string {
  const label = sourceLabels[v.source] ?? v.source;
  return v.source_ref ? `${label} ${v.source_ref}` : label;
}

function VersionsTable({ site, versions }: { site: Site; versions: SiteVersion[] }) {
  const can = useCan();
  const activate = useActivateVersion();
  const del = useDeleteVersion();
  const [deleting, setDeleting] = useState<SiteVersion | null>(null);
  const deploy = can("sites:deploy", "site", site.id);
  const remove = can("sites:delete", "site", site.id);

  const makeLive = (v: SiteVersion) =>
    activate.mutate(
      { siteId: site.id, versionId: v.id },
      {
        onSuccess: () => toast({ title: `Version #${v.number} is live`, description: site.name }),
        onError: (e) => {
          const p = toProblem(e);
          toast({ tone: "danger", title: p.detail ?? "Could not make the version live", description: p.hint });
        },
      },
    );

  return (
    <>
      <Table>
        <THead>
          <tr>
            <TH>#</TH>
            <TH>Label</TH>
            <TH className="hidden md:table-cell">Source</TH>
            <TH className="hidden lg:table-cell">Files</TH>
            <TH className="hidden sm:table-cell">Size</TH>
            <TH className="hidden sm:table-cell">Created</TH>
            <TH className="hidden lg:table-cell">By</TH>
            <TH>
              <span className="sr-only">Actions</span>
            </TH>
          </tr>
        </THead>
        <TBody>
          {versions.map((v) => (
            <TR key={v.id}>
              <TD className="font-mono text-[13px] font-medium whitespace-nowrap">#{v.number}</TD>
              <TD className="max-w-40 sm:max-w-64">
                <span className="flex flex-wrap items-center gap-1.5">
                  {v.active && (
                    <Badge tone="ok" dot>
                      Live
                    </Badge>
                  )}
                  {v.previous && <Badge tone="accent">Previous</Badge>}
                  {v.label ? <span className="min-w-0 text-[13px] break-words">{v.label}</span> : !v.active && !v.previous && <span className="text-xs text-muted">–</span>}
                </span>
                <span className="mt-0.5 block text-xs text-muted sm:hidden">
                  {formatBytes(v.size_bytes)}, {formatRelative(v.created_at)}
                </span>
              </TD>
              <TD className="hidden text-[13px] md:table-cell">{sourceLabel(v)}</TD>
              <TD className="hidden text-[13px] tabular-nums lg:table-cell">{formatNumber(v.files)}</TD>
              <TD className="hidden text-[13px] whitespace-nowrap tabular-nums sm:table-cell">{formatBytes(v.size_bytes)}</TD>
              <TD className="hidden text-[13px] whitespace-nowrap sm:table-cell">
                <span title={formatDateTime(v.created_at)}>{formatRelative(v.created_at)}</span>
              </TD>
              <TD className="hidden max-w-40 text-[13px] break-words lg:table-cell">{v.created_by}</TD>
              <TD className="pr-2 text-right whitespace-nowrap">
                <span className="inline-flex gap-1">
                  {deploy && !v.active && (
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
                  {remove && !v.active && (
                    <Button variant="ghost" size="icon" className="size-8 text-danger" aria-label={`Delete version ${v.number}`} onClick={() => setDeleting(v)}>
                      <Trash2 aria-hidden />
                    </Button>
                  )}
                </span>
              </TD>
            </TR>
          ))}
        </TBody>
      </Table>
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
            ? "This is the previous version: after deleting it there is nothing to roll back to. Its files are deleted. This cannot be undone."
            : "Its files are deleted. This cannot be undone."
        }
        confirmLabel="Delete version"
        destructive
        pending={del.isPending}
        problem={del.error ? toProblem(del.error) : null}
        onConfirm={async () => {
          if (!deleting) return;
          await del.mutateAsync({ siteId: site.id, versionId: deleting.id });
          toast({ title: `Version #${deleting.number} deleted`, description: site.name });
        }}
      />
    </>
  );
}

/** Upload drop zone and the stored versions, newest first. */
export function VersionsTab({ site }: { site: Site }) {
  const can = useCan();
  const remote = useInstance() !== null;
  const versions = useSiteVersions(site.id);
  const upload: UploadFn = async (archive, opts, onProgress, signal) => {
    const res = await uploadSiteVersion(site.id, archive, opts, onProgress, signal);
    return { number: res.version.number, activated: res.activated, files: res.version.files, sizeBytes: res.version.size_bytes, urls: res.urls ?? [] };
  };
  return (
    <div className="space-y-6">
      {remote && can("sites:deploy", "site", site.id) && <UploadsLaterNote />}
      {!remote && can("sites:deploy", "site", site.id) && (
        <div className="space-y-2">
          <UploadDropZone name={site.name} upload={upload} />
          <p className="text-[13px] text-muted">Add your lockfile in a .npme folder to get security scans; see README → Security scanning.</p>
        </div>
      )}
      <section className="space-y-3">
        <h2 className="text-[15px] font-semibold">Versions</h2>
        <p className="text-[13px] text-muted">
          npme keeps the newest {site.keep_versions} {site.keep_versions === 1 ? "version" : "versions"}; the live and the previous version always stay.
          Activate switches at once, without reloading nginx.
        </p>
        <QueryState
          query={versions}
          empty={<EmptyState icon={<History />} title="No versions yet" description="Upload a build to create the first version." />}
        >
          {(list) => <VersionsTable site={site} versions={list} />}
        </QueryState>
      </section>
    </div>
  );
}
