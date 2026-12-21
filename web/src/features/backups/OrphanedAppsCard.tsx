import { Trash2 } from "lucide-react";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { formatBytes, formatDateTime } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useDeleteOrphaned, useOrphanedApps } from "./api";

/** The folders of apps a restore moved aside (with their data), until the owner deletes them. Hidden when there are none. */
export function OrphanedAppsCard() {
  const list = useOrphanedApps();
  const del = useDeleteOrphaned();
  const folders = list.data?.folders ?? [];
  if (folders.length === 0) return null;
  return (
    <Card>
      <CardHeader
        title="Moved app folders"
        description="A restore moved the folders of apps the backup did not have here, with their data, instead of deleting them. Delete a folder when you do not need its data any more."
      />
      <CardContent>
        <div className="overflow-x-auto">
          <Table>
            <THead>
              <TR>
                <TH>Folder</TH>
                <TH>Moved</TH>
                <TH className="text-right">Apps</TH>
                <TH className="text-right">Size</TH>
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              </TR>
            </THead>
            <TBody>
              {folders.map((f) => (
                <TR key={f.name}>
                  <TD className="font-mono text-xs break-all">{f.path}</TD>
                  <TD className="whitespace-nowrap">{formatDateTime(f.at)}</TD>
                  <TD className="text-right tabular-nums">{(f.apps ?? []).length}</TD>
                  <TD className="text-right whitespace-nowrap tabular-nums">
                    {formatBytes(f.size_bytes)}
                    {!f.size_complete && <span title="A part could not be measured"> or more</span>}
                  </TD>
                  <TD>
                    <div className="flex justify-end">
                      <ConfirmDialog
                        trigger={
                          <Button variant="ghost" size="sm" aria-label={`Delete ${f.name}`}>
                            <Trash2 aria-hidden />
                            Delete
                          </Button>
                        }
                        title="Delete this folder and the app data in it?"
                        description={<span className="font-mono text-xs break-all">{f.path}</span>}
                        confirmLabel="Delete folder"
                        destructive
                        pending={del.isPending}
                        problem={del.error ? toProblem(del.error) : null}
                        onConfirm={() => del.mutateAsync({ name: f.name })}
                      />
                    </div>
                  </TD>
                </TR>
              ))}
            </TBody>
          </Table>
        </div>
      </CardContent>
    </Card>
  );
}
