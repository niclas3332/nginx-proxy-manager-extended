import { ChevronRight, Download, LoaderCircle, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { SkeletonRows } from "../../components/ui/skeleton";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { toast } from "../../components/ui/toast";
import { formatDateTime, formatRelative } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { useInstancePath } from "../fleet/instance";
import { useDeleteRuntime, useInstallRuntime, useRuntimes, type AvailableRuntime, type Runtime } from "./api";
import { formatBytes, runtimeLabel } from "./model";

type Kind = "node" | "php";

const kinds: { kind: Kind; title: string; source: string }[] = [
  { kind: "node", title: "Node.js", source: "Official builds from nodejs.org, checked against their SHA-256 sums." },
  { kind: "php", title: "PHP", source: "Static PHP builds from npme's catalog (static-php), checked against pinned SHA-256 sums." },
];

const key = (r: { kind: string; version: string }) => `${r.kind}@${r.version}`;

function StatusBadge({ r }: { r: Runtime }) {
  switch (r.status) {
    case "installed":
      return (
        <Badge tone="ok" dot>
          Installed
        </Badge>
      );
    case "installing":
      return (
        <Badge tone="accent">
          <LoaderCircle className="size-3 animate-spin" aria-hidden />
          Installing
        </Badge>
      );
    case "failed":
      return (
        <Badge tone="danger" dot>
          Failed
        </Badge>
      );
    case "wrong_arch":
      return (
        <Badge tone="warn" dot title={`Installed for ${r.arch}`}>
          Other architecture
        </Badge>
      );
    default:
      return <Badge>{r.status}</Badge>;
  }
}

/** The apps that use a runtime, as links. */
function UsedBy({ names }: { names: string[] }) {
  const path = useInstancePath();
  if (names.length === 0) return <span className="text-[13px] text-muted">No app</span>;
  return (
    <span className="flex flex-wrap gap-x-2 gap-y-0.5">
      {names.map((n) => (
        <Link key={n} to={path(`/apps/${encodeURIComponent(n)}`)} className="text-[13px] text-accent underline-offset-2 hover:underline">
          {n}
        </Link>
      ))}
    </span>
  );
}

function InstalledTable({ list, onInstall, installing }: { list: Runtime[]; onInstall: (r: { kind: Kind; version: string }) => void; installing: boolean }) {
  const can = useCan();
  const del = useDeleteRuntime();
  const [deleting, setDeleting] = useState<Runtime | null>(null);
  const canWrite = can("apps:write", "app", "*");
  const canDelete = can("apps:delete", "app", "*");
  const used = deleting?.used_by ?? [];
  return (
    <>
      <Table>
        <THead>
          <tr>
            <TH>Runtime</TH>
            <TH>Status</TH>
            <TH className="hidden sm:table-cell">Size</TH>
            <TH className="hidden sm:table-cell">Used by</TH>
            <TH>
              <span className="sr-only">Actions</span>
            </TH>
          </tr>
        </THead>
        <TBody>
          {list.map((r) => (
            <TR key={key(r)}>
              <TD>
                <span className="block font-medium">{runtimeLabel(r)}</span>
                {r.installed_at && (
                  <span className="text-xs text-muted" title={formatDateTime(r.installed_at)}>
                    {r.status === "installing" ? "started" : "changed"} {formatRelative(r.installed_at)}
                  </span>
                )}
              </TD>
              <TD className="max-w-72">
                <StatusBadge r={r} />
                {r.status === "failed" && r.error && <span className="mt-1 block text-xs break-words text-danger">{r.error}</span>}
                {r.status === "wrong_arch" && <span className="mt-1 block text-xs text-muted">Installed for {r.arch}: install it again for this machine.</span>}
                {/* Narrow screens have no "Used by" column. */}
                <span className="mt-1 block sm:hidden">
                  <UsedBy names={r.used_by ?? []} />
                </span>
              </TD>
              <TD className="hidden text-[13px] whitespace-nowrap tabular-nums sm:table-cell">{r.size_bytes > 0 ? formatBytes(r.size_bytes) : "–"}</TD>
              <TD className="hidden max-w-48 sm:table-cell">
                <UsedBy names={r.used_by ?? []} />
              </TD>
              <TD className="text-right whitespace-nowrap">
                <span className="inline-flex flex-col items-end gap-1 sm:flex-row">
                  {canWrite && (r.status === "failed" || r.status === "wrong_arch") && (
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={installing}
                      aria-label={`Install ${runtimeLabel(r)} again`}
                      onClick={() => onInstall({ kind: r.kind as Kind, version: r.version })}
                    >
                      <Download aria-hidden />
                      <span className="hidden sm:inline">Install again</span>
                    </Button>
                  )}
                  {canDelete && r.status !== "installing" && (
                    <Button variant="ghost" size="icon" className="size-8 text-danger" aria-label={`Delete ${runtimeLabel(r)}`} onClick={() => setDeleting(r)}>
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
        title={`Delete ${deleting ? runtimeLabel(deleting) : "runtime"}?`}
        description={
          used.length > 0
            ? `${used.join(", ")} ${used.length === 1 ? "uses" : "use"} this version. Change ${used.length === 1 ? "that app" : "those apps"} to another version under Settings first, or delete ${used.length === 1 ? "it" : "them"}.`
            : "npme deletes the files of this version. You can install it again later."
        }
        confirmLabel="Delete runtime"
        destructive
        pending={del.isPending}
        problem={del.error ? toProblem(del.error) : null}
        onConfirm={async () => {
          if (!deleting) return;
          await del.mutateAsync({ kind: deleting.kind as Kind, version: deleting.version });
          toast({ title: "Runtime deleted", description: runtimeLabel(deleting) });
        }}
      />
    </>
  );
}

/** Newest version per major line first; the other versions of each line are folded away. */
function majorLines(list: AvailableRuntime[]): { major: string; newest: AvailableRuntime; older: AvailableRuntime[] }[] {
  const lines = new Map<string, AvailableRuntime[]>();
  for (const a of list) {
    const major = a.kind === "php" ? a.version.split(".").slice(0, 2).join(".") : a.version.split(".")[0];
    lines.set(major, [...(lines.get(major) ?? []), a]);
  }
  return [...lines.entries()].map(([major, vs]) => ({ major, newest: vs[0], older: vs.slice(1) }));
}

function AvailableRow({
  a,
  have,
  canWrite,
  pending,
  busy,
  onInstall,
}: {
  a: AvailableRuntime;
  have: Runtime | undefined;
  canWrite: boolean;
  pending: boolean;
  busy: boolean;
  onInstall: () => void;
}) {
  const installed = have?.status === "installed" || have?.status === "installing";
  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-1.5 py-2">
      <span className="font-mono text-[13px] font-medium">{a.version}</span>
      {a.lts && <Badge tone="accent">LTS {a.lts}</Badge>}
      <span className="ml-auto flex items-center gap-2">
        {installed ? (
          <span className="text-[13px] text-muted">{have?.status === "installing" ? "Installing…" : "Installed"}</span>
        ) : (
          canWrite && (
            <Button variant="secondary" size="sm" onClick={onInstall} pending={pending} disabled={busy}>
              <Download aria-hidden />
              Install
            </Button>
          )
        )}
      </span>
    </li>
  );
}

/**
 * Runtimes tab of /apps: the installed Node.js and PHP versions (status, size, the apps that use them, Delete) and the
 * versions that can be installed, grouped by kind with LTS badges. An install runs in the background; the list
 * refetches every 5 s while one runs.
 */
export function RuntimesTab() {
  const can = useCan();
  const runtimes = useRuntimes();
  const install = useInstallRuntime();
  const canWrite = can("apps:write", "app", "*");
  const have = useMemo(() => new Map((runtimes.data?.installed ?? []).map((r) => [key(r), r])), [runtimes.data]);
  const busy = install.isPending || [...have.values()].some((r) => r.status === "installing");
  const pendingKey = install.isPending && install.variables ? key(install.variables) : "";

  const run = (r: { kind: Kind; version: string }) =>
    install.mutate(r, {
      onSuccess: () => toast({ title: "Installing the runtime", description: `${runtimeLabel(r)} downloads in the background.` }),
    });

  return (
    <QueryState query={runtimes} loading={<SkeletonRows rows={4} />}>
      {(data) => {
        const installed = [...(data.installed ?? [])].sort((a, b) => a.kind.localeCompare(b.kind) || b.version.localeCompare(a.version, undefined, { numeric: true }));
        const available = data.available ?? [];
        return (
          <div className="space-y-6">
            <Card>
              <CardHeader title="Installed" description="Versions on this instance. An app uses one of them; several versions can stay side by side." />
              <CardContent>
                {installed.length === 0 ? (
                  <p className="text-sm text-muted">No runtime is installed yet. Install a Node.js or PHP version below, then create an app.</p>
                ) : (
                  <InstalledTable list={installed} onInstall={run} installing={busy} />
                )}
              </CardContent>
            </Card>
            <ProblemAlert problem={install.error ? toProblem(install.error) : null} />
            {kinds.map((k) => {
              const list = available.filter((a) => a.kind === k.kind);
              return (
                <Card key={k.kind}>
                  <CardHeader title={`Available ${k.title} versions`} description={k.source} />
                  <CardContent>
                    {k.kind === "node" && data.error ? (
                      <p className="rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-[13px] break-words">
                        The Node.js versions could not be loaded: {data.error}
                      </p>
                    ) : list.length === 0 ? (
                      <p className="text-sm text-muted">No version is available for this machine.</p>
                    ) : (
                      <ul className="divide-y divide-line">
                        {majorLines(list).map((line) => (
                          <li key={line.major} className="py-1">
                            <ul>
                              <AvailableRow
                                a={line.newest}
                                have={have.get(key(line.newest))}
                                canWrite={canWrite}
                                busy={busy}
                                pending={pendingKey === key(line.newest)}
                                onInstall={() => run({ kind: k.kind, version: line.newest.version })}
                              />
                            </ul>
                            {line.older.length > 0 && (
                              <details className="group pb-1">
                                <summary className="flex cursor-pointer list-none items-center gap-1 text-[13px] text-muted hover:text-ink [&::-webkit-details-marker]:hidden">
                                  <ChevronRight className="size-3.5 transition-transform group-open:rotate-90" aria-hidden />
                                  {line.older.length} older {k.title} {line.major} {line.older.length === 1 ? "version" : "versions"}
                                </summary>
                                <ul className="ml-5 divide-y divide-line">
                                  {line.older.map((a) => (
                                    <AvailableRow
                                      key={a.version}
                                      a={a}
                                      have={have.get(key(a))}
                                      canWrite={canWrite}
                                      busy={busy}
                                      pending={pendingKey === key(a)}
                                      onInstall={() => run({ kind: k.kind, version: a.version })}
                                    />
                                  ))}
                                </ul>
                              </details>
                            )}
                          </li>
                        ))}
                      </ul>
                    )}
                  </CardContent>
                </Card>
              );
            })}
          </div>
        );
      }}
    </QueryState>
  );
}
