import { ExternalLink, Rocket, Trash2 } from "lucide-react";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { Badge, type BadgeTone } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { useActivateAppVersion } from "../apps/api";
import { useActivateVersion } from "../sites/api";
import {
  familyOf,
  useDeletePreview,
  type GitPreview,
  type TargetKind,
} from "./api";

const tones: Record<string, BadgeTone> = {
  succeeded: "ok",
  running: "accent",
  queued: "accent",
  failed: "danger",
  skipped_limit: "warn",
  gone: "neutral",
  removed: "neutral",
};

/** Previews of a source: branch, address, newest build state, delete. */
export function PreviewsTable({
  sourceId,
  kind,
  targetId,
  previews,
  canWrite,
}: {
  sourceId: string;
  kind: TargetKind;
  targetId: string;
  previews: GitPreview[];
  canWrite: boolean;
}) {
  const del = useDeletePreview();
  const can = useCan();
  const activateSite = useActivateVersion();
  const activateApp = useActivateAppVersion();
  const promote = kind === "site" ? activateSite : activateApp;
  const canPromote = can(`${familyOf(kind)}:deploy`, kind, targetId);
  const table = useDataTable(previews, {
    search: (p) => [p.branch, p.urls ?? [], p.status],
    filters: [{ key: "status", label: "Status", value: (p) => p.status || null, kind: "chips" }],
    sorts: { branch: (p) => p.branch, status: (p) => p.status, updated: { value: (p) => (p.updated_at ? Date.parse(p.updated_at) : null), desc: true } },
    initial: { sort: { key: "updated", dir: "desc" } },
  });
  return (
    <>
    {previews.length > 3 && <DataTableToolbar table={table} label="Search previews" placeholder="Search branch or address" />}
    {table.empty ? <NoMatch table={table} what="previews" /> : (
    <Table>
      <THead>
        <TR>
          <SortTH table={table} sortKey="branch">Branch</SortTH>
          <TH>Address</TH>
          <SortTH table={table} sortKey="status">Status</SortTH>
          <SortTH table={table} sortKey="updated">Updated</SortTH>
          <TH className="w-12" />
        </TR>
      </THead>
      <TBody>
        <DataTableRows
          table={table}
          colSpan={5}
          row={(p) => (
          <TR key={p.slug}>
            <TD>
              <span className="font-mono text-[13px] break-all">
                {p.branch}
              </span>
            </TD>
            <TD>
              {(p.urls ?? []).length === 0 ? (
                <span className="text-muted">No preview host yet</span>
              ) : (
                <div className="space-y-0.5">
                  {(p.urls ?? []).map((u) => (
                    <a
                      key={u}
                      href={u.startsWith("https://") ? u : undefined}
                      target="_blank"
                      rel="noreferrer noopener"
                      className="flex items-center gap-1 text-accent hover:underline"
                    >
                      <span className="font-mono text-[13px] break-all">
                        {u}
                      </span>
                      <ExternalLink className="size-3.5 shrink-0" aria-hidden />
                      <span className="sr-only">(opens in a new tab)</span>
                    </a>
                  ))}
                </div>
              )}
            </TD>
            <TD>
              <Badge tone={tones[p.status] ?? "neutral"}>
                {p.status || "–"}
              </Badge>
            </TD>
            <TD>{p.updated_at ? formatRelative(p.updated_at) : "–"}</TD>
            <TD>
              <div className="flex items-center justify-end gap-1">
                {canPromote && p.version_id && p.status === "succeeded" && (
                  <ConfirmDialog
                    trigger={
                      <Button
                        variant="ghost"
                        size="icon"
                        aria-label={`Promote preview ${p.branch}`}
                      >
                        <Rocket aria-hidden />
                      </Button>
                    }
                    title={`Make the preview of "${p.branch}" live?`}
                    description={`Its version replaces the live ${kind}. The next build of the production branch replaces it again.`}
                    confirmLabel="Promote"
                    pending={promote.isPending}
                    problem={promote.error ? toProblem(promote.error) : null}
                    onOpenChange={(o) => !o && promote.reset()}
                    onConfirm={async () => {
                      if (kind === "site")
                        await activateSite.mutateAsync({
                          siteId: targetId,
                          versionId: p.version_id,
                        });
                      else
                        await activateApp.mutateAsync({
                          appId: targetId,
                          versionId: p.version_id,
                        });
                      toast({
                        title: "Preview promoted",
                        description: p.branch,
                      });
                    }}
                  />
                )}
                {canWrite && (
                  <ConfirmDialog
                    trigger={
                      <Button
                        variant="ghost"
                        size="icon"
                        className="text-danger"
                        aria-label={`Delete preview ${p.branch}`}
                      >
                        <Trash2 aria-hidden />
                      </Button>
                    }
                    title={`Delete the preview of "${p.branch}"?`}
                    description="Its version and address are removed. It comes back with the next commit on the branch."
                    confirmLabel="Delete preview"
                    destructive
                    pending={del.isPending}
                    problem={del.error ? toProblem(del.error) : null}
                    onOpenChange={(o) => !o && del.reset()}
                    onConfirm={async () => {
                      await del.mutateAsync({ id: sourceId, slug: p.slug });
                      toast({
                        title: "Preview deleted",
                        description: p.branch,
                      });
                    }}
                  />
                )}
              </div>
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
